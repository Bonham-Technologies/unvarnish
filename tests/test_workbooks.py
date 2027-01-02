"""Macro workbooks analysed module by module, cells kept away from every reader (UNVAR-181)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import socket
import struct
import time
import zipfile
from pathlib import Path

import pytest

from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE
from tests.test_rollup_tool import DIRECTORY, TOOL
from tests.test_verify import _unit_reply
from tests.vba_fixtures import (
    CELL_KEY,
    DB_URL,
    MARKERS,
    MODULE1,
    THIS_WORKBOOK,
    cfb,
    compress,
    vba_bin,
    write_encrypted,
    write_package,
    write_xls,
)
from unvarnish.analysis import workbooks
from unvarnish.analysis.workbooks import (
    WorkbookError,
    decompress,
    is_workbook,
    load_workbook,
    read_file_bytes,
    read_file_text,
    workbook_problem,
)
from unvarnish.artifacts import read_artifact
from unvarnish.ask.index import build_index, unit_label
from unvarnish.ask.tools import AskTools
from unvarnish.export.findings_data import csv_text, load_findings, sarif_documents
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, build_context
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.scan import ScanPhase, place_workbook_evidence
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import VerifyPhase, cited_lines, evidence_excerpt
from unvarnish.schemas.analysis import Unit, UnitsIndex
from unvarnish.schemas.finding import Evidence, Finding, Source, evidence_location
from unvarnish.schemas.inventory import Census, Metrics
from unvarnish.schemas.scan import ScannerFindings

BOOK = "book.xlsm"
SRC = Path(__file__).resolve().parents[1] / "src" / "unvarnish"


def _module_view(src: str) -> str:
    return workbooks.module_source(src)


def test_view_lines_split_into_module_spans_that_add_up():
    # UNVAR-240: a range across modules is each module's lines, in view order.
    wb = workbooks._build([("Module1", "std", "a\nb\nc\n"), ("Sheet1", "doc", ""),
                           ("Module2", "std", "d\ne\n"), ("ThisWorkbook", "doc", "f\ng\nh\n")])
    assert wb.spans(2, 8) == [("Module1", 2, 3), ("Module2", 1, 2), ("ThisWorkbook", 1, 3)]
    assert sum(b - a + 1 for _, a, b in wb.spans(2, 8)) == 7
    assert wb.spans(4) == wb.spans(4, 4) == [("Module2", 1, 1)]
    assert wb.spans(7, 20) == [("ThisWorkbook", 2, 3)]  # stops at the end of the view
    assert wb.spans(9) == []
    ev = wb.evidence("b.xlsm", 2, 8)  # the evidence is the first span
    assert (ev.vba_module, ev.line_start, ev.line_end) == ("Module1", 2, 3)


# --- the reader ----------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["book.xlsm", "book.xlsb", "report.docm", "legacy.xls",
                                  "SHOUTY.XLSM"])
def test_the_view_holds_every_module_and_no_cell(tmp_path, name):
    path = (write_xls(tmp_path / name) if name.endswith(".xls")
            else write_package(tmp_path / name, "word/vbaProject.bin"
                               if name.endswith(".docm") else "xl/vbaProject.bin"))
    wb = load_workbook(path)
    assert wb is not None
    assert [m.name for m in wb.modules] == ["Module1", "ThisWorkbook", "Sheet1"]
    assert [m.name for m in wb.code_modules] == ["Module1", "ThisWorkbook"]
    assert wb.view == _module_view(MODULE1) + _module_view(THIS_WORKBOOK)
    assert "Attribute" not in wb.view and not any(m in wb.view for m in MARKERS)
    # line N of a module is the line N the VBA editor shows: the first code line is line 1
    assert wb.module("module1").source.split("\n")[0] == "Option Explicit"
    assert wb.locate(1) == ("Module1", 1)
    assert wb.locate(10) == ("ThisWorkbook", 1)
    assert wb.locate(13) is None and wb.locate(0) is None
    assert wb.view_line("ThisWorkbook", 2) == 11 and wb.view_line("Sheet1", 1) is None
    ev = wb.evidence(name, 8, 12, note="n")
    assert (ev.vba_module, ev.line_start, ev.line_end, ev.note) == ("Module1", 8, 9, "n")
    assert read_file_text(path) == wb.view and read_file_bytes(path) == wb.view_bytes
    assert not any(m.encode() in read_file_bytes(path) for m in MARKERS)


def test_attribute_lines_are_dropped_wherever_they_are():
    src = ('Attribute VB_Name = "Class1"\r\nPublic Property Get Value()\r\n'
           "Attribute Value.VB_UserMemId = 0\r\n    Value = 1\r\nEnd Property\r\n"
           '    Attribute = "kept: not an attribute line"\r\n')
    assert workbooks.module_source(src) == (
        'Public Property Get Value()\n    Value = 1\nEnd Property\n'
        '    Attribute = "kept: not an attribute line"\n')


def test_decompress_reads_the_ms_ovba_example():
    # MS-OVBA 3.2: a compressed container with literal and overlapping copy tokens.
    data = bytes.fromhex("012FB00023616161626364658266007061676869 6A01380861 6B6C00306D6E6F70"
                         "06710270041072737475761077 78797A003C".replace(" ", ""))
    assert decompress(data, 1000) == b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
    assert decompress(compress(b"x" * 9000), 10_000) == b"x" * 9000


def test_decompress_refuses_malformed_and_oversized_input_quickly():
    with pytest.raises(WorkbookError, match="signature"):
        decompress(b"\x02\x00\x00", 100)
    with pytest.raises(WorkbookError, match="truncated"):
        decompress(b"\x01\x05", 100)
    # a chunk of copy tokens that would decompress past 4,096 bytes is refused, not expanded
    body = b"\x00abcdefgh" + (b"\xff" + b"\xff\x0f" * 8) * 200
    chunk = struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    with pytest.raises(WorkbookError, match="4,096"):
        decompress(b"\x01" + chunk, 10_000_000)
    # a module of many full chunks stops at the limit
    start = time.monotonic()
    with pytest.raises(WorkbookError, match="decompressed"):
        decompress(compress(b"a" * 1_200_000), workbooks.MAX_MODULE_BYTES)
    assert time.monotonic() - start < 5


def test_codepage_and_localised_module_names(tmp_path):
    sheet = "Лист1"  # a Russian Excel's first sheet
    mods = [(sheet, "doc", f'Attribute VB_Name = "{sheet}"\n\' Отчёт за месяц\nSub A()\nEnd Sub\n')]
    for unicode_names in (True, False):
        path = write_package(tmp_path / f"ru{unicode_names}.xlsm", modules=mods,
                             codepage=1251, unicode_names=unicode_names)
        wb = load_workbook(path)
        assert wb is not None and wb.modules[0].name == sheet
        assert wb.view.startswith("' Отчёт за месяц\n")


@pytest.mark.parametrize("bad", ["Mod‮ule", "Mod​ule", "Mod\x07ule", "1Module",
                                 "M" * 32, "Mod ule"])
def test_module_names_that_are_not_identifiers_refuse_the_workbook(tmp_path, bad):
    path = write_package(tmp_path / "bad.xlsm", modules=[(bad, "std", "Sub A()\nEnd Sub\n")])
    assert load_workbook(path) is None
    assert "not a VBA identifier" in workbook_problem(path)
    assert read_file_text(path) == "" and read_file_bytes(path) == b""


def test_module_names_differing_only_in_case_refuse_the_workbook(tmp_path):
    mods = [("Module1", "std", "Sub A()\nEnd Sub\n"), ("MODULE1", "std", "Sub B()\nEnd Sub\n")]
    path = write_package(tmp_path / "dup.xlsm", modules=mods)
    assert "same name" in workbook_problem(path)


def _unreadable(tmp_path: Path, kind: str) -> Path:
    path = tmp_path / f"{kind}.xlsm"
    if kind == "truncated":
        data = write_package(path).read_bytes()
        path.write_bytes(data[:len(data) // 2])
    elif kind == "bad-compression":
        write_package(path, sources={"Module1": b"\x01\xff\xff\xff"})
    elif kind == "encrypted":
        write_encrypted(path)
    elif kind == "elsewhere":
        write_package(path, "xl/macros/vbaProject.bin")
    elif kind == "declared":
        write_package(path, None, content_types=(
            '<Types><Override PartName="/xl/vbaProject.bin" '
            'ContentType="application/vnd.ms-office.vbaProject"/></Types>'))
    elif kind == "not-ole":
        with __import__("zipfile").ZipFile(path, "w") as z:
            z.writestr("xl/vbaProject.bin", b"not a compound file")
    elif kind == "missing-stream":
        mods = [("Module1", "std", MODULE1)]
        entries = [e for e in __import__("tests.vba_fixtures", fromlist=["x"])
                   .vba_entries(mods) if e[0][-1] != "Module1"]
        with __import__("zipfile").ZipFile(path, "w") as z:
            z.writestr("xl/vbaProject.bin", cfb(entries))
    return path


@pytest.mark.parametrize(("kind", "why"), [
    ("truncated", "corrupt"), ("bad-compression", "compressed"), ("encrypted", "encrypted"),
    ("elsewhere", "does not read"), ("declared", "does not read"), ("not-ole", "not an OLE"),
    ("missing-stream", "missing"),
])
def test_an_unreadable_vba_project_says_why_and_reads_as_nothing(tmp_path, kind, why):
    path = _unreadable(tmp_path, kind)
    assert load_workbook(path) is None
    assert why in workbook_problem(path)
    assert read_file_text(path) == "" and read_file_bytes(path) == b""


def test_a_workbook_without_macros_is_not_a_problem_and_reads_as_nothing(tmp_path):
    plain = write_package(tmp_path / "plain.xlsm", None)
    old = write_xls(tmp_path / "plain.xls", vba=False)
    text = tmp_path / "export.xls"
    text.write_text(f"<table><td>{CELL_KEY}</td></table>", encoding="utf-8")
    for path in (plain, old, text):
        assert load_workbook(path) is None and workbook_problem(path) is None
        assert read_file_text(path) == "" and read_file_bytes(path) == b""


def test_limits_refuse_the_workbook(tmp_path, monkeypatch):
    path = write_package(tmp_path / "big.xlsm")
    monkeypatch.setattr(workbooks, "MAX_WORKBOOK_BYTES", 100)
    assert "larger than 100 bytes" in workbook_problem(path)
    monkeypatch.setattr(workbooks, "MAX_WORKBOOK_BYTES", 64_000_000)
    monkeypatch.setattr(workbooks, "MAX_PROJECT_BYTES", 50)
    path2 = write_package(tmp_path / "big2.xlsm")
    assert "VBA source over 50 bytes" in workbook_problem(path2)
    monkeypatch.setattr(workbooks, "MAX_VBA_PART_BYTES", 100)
    path3 = write_package(tmp_path / "big3.xlsm")
    assert "VBA project over 100 bytes" in workbook_problem(path3)


def test_other_files_read_as_before(tmp_path):
    py = tmp_path / "a.py"
    py.write_bytes(b"x = '\xff'\n")
    assert read_file_bytes(py) == b"x = '\xff'\n"
    assert read_file_text(py) == "x = '�'\n"
    assert is_workbook("A/B.XLSB") and not is_workbook("a.xlsx")


def test_reading_a_workbook_never_touches_the_network(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network used")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    assert load_workbook(write_package(tmp_path / "offline.xlsm")) is not None
    assert load_workbook(write_xls(tmp_path / "offline.xls")) is not None


# --- the pipeline ----------------------------------------------------------------------------

def workbook_repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    write_package(root / BOOK)
    write_xls(root / "legacy.xls")
    write_package(root / "letters" / "report.docm", "word/vbaProject.bin")
    write_package(root / "plain.xlsm", None)  # cells only: stays binary, no note
    _unreadable(root, "truncated").rename(root / "broken.xlsm")
    write_package(root / "vendor" / "lib.xlsm")  # vendored: never promoted to source
    (root / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    return root


@pytest.fixture
def wb_tool(engagement, tmp_path):
    src = workbook_repo(tmp_path / "ledger")
    ingest_tool(engagement, "ledger", str(src), "files")
    return engagement, "ledger"


def _scan(eng, tool):
    ctx = build_context(eng, tool)
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase()]).run(ctx)
    return ctx


def test_inventory_reads_macro_workbooks_as_vba_source(wb_tool):
    ctx = _scan(*wb_tool)
    census = read_artifact(ctx.paths.census, Census).data
    recs = {r.path: r for r in census.files}
    book = recs[BOOK]
    assert (book.classification, book.language, book.lines) == ("source", "vba", 12)
    assert book.bytes == len(load_workbook(ctx.source_root / BOOK).view_bytes)
    assert recs["legacy.xls"].classification == "source"
    assert recs["letters/report.docm"].language == "vba"
    assert recs["plain.xlsm"].classification == "binary"
    assert recs["broken.xlsm"].classification == "binary"
    assert recs["vendor/lib.xlsm"].excluded  # vendored: excluded, never promoted
    assert recs["vendor/lib.xlsm"].classification == "binary"
    assert census.languages["vba"] == 36
    notes = "\n".join(census.notes)
    assert "broken.xlsm: VBA macros not read (corrupt" in notes
    assert "plain.xlsm" not in notes
    metrics = {m.path: m for m in read_artifact(ctx.paths.metrics, Metrics).data.files}
    assert metrics[BOOK].lines == 12 and metrics[BOOK].metrics_method == "lines"


def test_the_inventory_hash_changes_only_for_tools_with_workbooks(engagement, tmp_path):
    from unvarnish.phases.inventory import WORKBOOK_READER

    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "a.py").write_text("x = 1\n", encoding="utf-8")
    ingest_tool(engagement, "plain", str(plain), "files")
    ingest_tool(engagement, "books", str(workbook_repo(tmp_path / "books")), "files")
    phase = InventoryPhase()
    hashes = {}
    for tool in ("plain", "books"):
        ctx = build_context(engagement, tool)
        hashes[tool] = phase.inputs_hash(ctx)
        import unvarnish.phases.inventory as inv
        saved = inv.WORKBOOK_READER
        inv.WORKBOOK_READER = WORKBOOK_READER + "-changed"
        try:
            hashes[tool + "-changed"] = phase.inputs_hash(ctx)
        finally:
            inv.WORKBOOK_READER = saved
    assert hashes["plain"] == hashes["plain-changed"]
    assert hashes["books"] != hashes["books-changed"]


def test_each_module_is_a_unit(wb_tool):
    ctx = _scan(*wb_tool)
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    units = [u for u in index.units if u.path == BOOK]
    assert [(u.vba_module, u.cell_lines(), u.language) for u in units] == [
        ("Module1", (1, 9), "vba"), ("ThisWorkbook", (1, 3), "vba")]
    view = load_workbook(ctx.source_root / BOOK).view_bytes
    assert view[units[0].byte_start:units[0].byte_end].decode().startswith("Option Explicit")
    assert not any(u.path in ("plain.xlsm", "broken.xlsm") for u in index.units)
    assert "vba_module" not in next(u for u in index.units if u.path == "app.py").model_dump()
    assert not any(m in ctx.paths.units_index.read_text(encoding="utf-8") for m in MARKERS)


def test_scanners_read_the_modules_and_cite_module_lines(wb_tool):
    ctx = _scan(*wb_tool)
    findings = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    secret = [e for f in findings if f.scanner == "secrets" for e in f.evidence
              if e.path == BOOK]
    assert [(e.vba_module, e.line_start) for e in secret] == [("Module1", 2)]
    infra = [e for f in findings if f.scanner == "hardcoded_infra" for e in f.evidence
             if e.path == BOOK]
    assert ("Module1", 2) in [(e.vba_module, e.line_start) for e in infra]
    assert all(e.vba_module == "Module1" for e in infra)
    dup = [f for f in findings if f.scanner == "duplication"]
    assert not dup or all(e.vba_module for f in dup for e in f.evidence
                          if e.path.endswith((".xlsm", ".xls", ".docm")))
    text = ctx.paths.scanner_findings.read_text(encoding="utf-8")
    assert not any(m in text for m in MARKERS)
    assert evidence_location(secret[0]) == "book.xlsm, Module1, line 2"


def _raw_finding(path: str, **kw) -> Finding:
    return Finding(tool="t", category="security", severity="high", title="x", summary="s",
                   impact="i", remediation="r", source=Source.scanner, **kw,
                   evidence=[Evidence(path=path, line_start=40, line_end=41, excerpt="cells",
                                     note="n")])


def test_raw_file_lines_in_a_workbook_are_dropped_and_view_lines_become_module_lines(
        tmp_path):
    write_package(tmp_path / BOOK)
    _unreadable(tmp_path, "truncated").rename(tmp_path / "broken.xlsm")
    gitleaks = _raw_finding(BOOK, scanner="secrets", tags=["gitleaks", "aws"])
    sarif = _raw_finding(BOOK, scanner="external")
    opengrep = _raw_finding(BOOK, scanner="sast", tags=["opengrep"])
    broken = _raw_finding("broken.xlsm", scanner="hygiene")
    view = Finding(tool="t", category="security", severity="high", title="x", summary="s",
                   impact="i", remediation="r", source=Source.scanner, scanner="hygiene",
                   evidence=[Evidence(path=BOOK, line_start=11, line_end=14, excerpt="Refresh"),
                             Evidence(path=BOOK), Evidence(path="app.py", line_start=40)])
    before = view.id
    place_workbook_evidence([gitleaks, sarif, opengrep, broken, view], tmp_path)
    for f in (gitleaks, sarif, opengrep, broken):
        e = f.evidence[0]
        assert (e.line_start, e.line_end, e.excerpt, e.vba_module) == (None, None, None, None)
        assert e.note == "n"
    e = view.evidence[0]
    assert (e.vba_module, e.line_start, e.line_end, e.excerpt) == ("ThisWorkbook", 2, 3,
                                                                   "Refresh")
    assert view.evidence[1].vba_module is None and view.evidence[2].line_start == 40
    assert view.id != before  # keyed on the module, as a model finding's is


def test_gitleaks_lines_in_a_workbook_mask_nothing_raw(tmp_path):
    from unvarnish.scanners.secret_mask import load_tool_secrets

    write_package(tmp_path / BOOK)
    f = _raw_finding(BOOK, scanner="secrets", tags=["gitleaks", "aws"])
    place_workbook_evidence([f], tmp_path)
    scan = tmp_path / "scan.json"
    from unvarnish.artifacts import write_artifact
    write_artifact(scan, ScannerFindings(tool="t", findings=[f]), produced_by="scan",
                   inputs_hash="h")
    secrets = load_tool_secrets(tmp_path, None, scan)
    assert secrets.flagged == {}


def test_verify_reads_the_cited_module(tmp_path):
    write_package(tmp_path / BOOK)
    out = evidence_excerpt(tmp_path, Evidence(path=BOOK, vba_module="Module1", line_start=8,
                                              line_end=8))
    assert out.startswith("book.xlsm, Module1 lines 3-9:")
    assert "conn.Open DB_URL" in out and not any(m in out for m in MARKERS)
    whole = evidence_excerpt(tmp_path, Evidence(path=BOOK, vba_module="ThisWorkbook"))
    assert "whole module cited" in whole
    assert cited_lines(tmp_path, Evidence(path=BOOK, vba_module="Nope", line_start=1)) is None
    assert cited_lines(tmp_path, Evidence(path=BOOK, vba_module="module1"))[0] == \
        "Option Explicit"
    assert not any(m in "\n".join(cited_lines(tmp_path, Evidence(path=BOOK))) for m in MARKERS)


def test_module_findings_map_view_lines_to_modules(tmp_path):
    from unvarnish.analysis.split import vba_units
    from unvarnish.phases.rollup_modules import to_module_findings
    from unvarnish.schemas.analysis import CandidateFinding

    wb = load_workbook(write_package(tmp_path / BOOK))
    units = vba_units(wb, BOOK, 800, tool="t")

    def cand(lo, hi):
        return CandidateFinding(category="reliability", severity="medium", title="t",
                                summary="s", impact="i", remediation="r", line_start=lo,
                                line_end=hi, confidence=0.5)

    found, dropped = to_module_findings([cand(11, 12), cand(99, 99)], BOOK, 12, "t", "m",
                                        units)
    assert dropped == 1
    ev = found[0].evidence[0]
    assert (ev.vba_module, ev.line_start, ev.line_end) == ("ThisWorkbook", 2, 3)


def test_long_modules_split_into_windows_within_the_module(tmp_path):
    body = "".join(f"Sub P{i}()\n    MsgBox \"{i}\"\nEnd Sub\n" for i in range(600))
    mods = [("Big", "std", body), ("Small", "std", "Sub S()\nEnd Sub\n")]
    from unvarnish.analysis.split import vba_units

    wb = load_workbook(write_package(tmp_path / BOOK, modules=mods))
    units = vba_units(wb, BOOK, 400, tool="t")
    big = [u for u in units if u.vba_module == "Big"]
    assert len(big) > 1 and all(u.split_method == "windowed" for u in big)
    assert big[0].cell_lines()[0] == 1 and big[-1].cell_lines()[1] == 1800
    assert [u.vba_module for u in units if u.vba_module != "Big"] == ["Small"]


def _verdict(req) -> str:
    return json.dumps({"verdict": "confirmed", "reason": "checked the lines"})


def test_no_cell_reaches_any_prompt_artifact_document_or_ask(wb_tool):
    eng, tool = wb_tool
    stub = StubBackend({"UnitExtraction": _unit_reply, "ModuleRollup": MODULE,
                        "ToolRollup": TOOL, "DirectoryRollup": DIRECTORY, "Verdict": _verdict,
                        "prose": lambda req: "PROSE"})
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
                 ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
                 RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
                 RenderPhase(backend=stub)]).run(ctx)
    prompts = [m.content for r in stub.requests for m in r.messages] + \
              [r.system or "" for r in stub.requests]
    unit_prompts = [r.messages[0].content for r in stub.requests
                    if r.schema_name == "UnitExtraction"]
    assert any("Sub Refresh()" in p and "module Module1, lines 1-9 of the module" in p
               for p in unit_prompts)
    assert not any(DB_URL in p for p in prompts)  # masked as the secrets scanner found it
    for marker in MARKERS:
        assert not any(marker in p for p in prompts), marker
    assert stub.count("Verdict") >= 1

    for path in ctx.paths.root.rglob("*"):
        if path.is_file() and path.suffix in (".json", ".md", ".csv", ".sarif"):
            text = path.read_text(encoding="utf-8", errors="replace")
            assert not any(m in text for m in MARKERS), (path, text[:200])

    findings = (ctx.paths.docs / "findings.md").read_text(encoding="utf-8")
    assert "book.xlsm, Module1, line 1" in findings
    not_analysed = findings.split("## Not analysed", 1)[1].split("\n## ", 1)[0]
    notes = not_analysed.split("Measurement notes:", 1)[1]
    assert "\n- broken.xlsm: VBA macros not read (corrupt" in notes

    exported = load_findings(ctx.paths)
    rows = list(csv.DictReader(io.StringIO(csv_text(exported))))
    assert any(r["Path"] == BOOK and r["Lines"].startswith("Module1, line") for r in rows)
    sarif = json.dumps(sarif_documents(tool, exported))
    assert "book.xlsm, Module1, line 1" in sarif and '"vbaModule": "Module1"' in sarif

    tools = AskTools(eng, build_index(eng))
    hits = tools.grep_source(r"Sub Refresh", tool=tool)["matches"]
    assert {"path": BOOK, "module": "Module1", "line": 4, "text": "Sub Refresh()"} in hits
    for marker in MARKERS:
        assert tools.grep_source(re.escape(marker), tool=tool)["matches"] == []
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    unit = next(u for u in index.units if u.vba_module == "Module1")
    shown = tools.get_unit(unit.id)
    assert shown["module"] == "Module1" and shown["lines"] == [1, 9]
    assert unit_label(unit) == "book.xlsm, Module1, lines 1-9"


def test_extract_refuses_a_workbook_that_no_longer_reads(wb_tool):
    eng, tool = wb_tool
    stub = StubBackend({"UnitExtraction": _unit_reply})
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase()]).run(ctx)
    data = (ctx.source_root / BOOK).read_bytes()
    (ctx.source_root / BOOK).write_bytes(data[:len(data) // 2])
    ExtractPhase(backend=stub).run(ctx)
    assert not any(BOOK in m.content for r in stub.requests for m in r.messages)


# --- what stays as it was ----------------------------------------------------------------------

# The system prompts list the allowed CWE ids, so UNVAR-186's CWE-346 changed their hashes.
PROMPT_HASHES = {
    "system": "668c2487a3ca3abd", "module": "bbc9d9d03e8ebce3", "directory": "17701d6e5c3f3c0f",
    "tool": "0e7108c002675d06", "verify": "89de94213ea56221", "plain": "513ba0b1b546aac8",
    "plain_rollup": "c614042c092858d5", "cell": "fa96212051284a72",
    "cell_rollup": "a6cb25efcb0d623c",
}


def test_prompts_for_other_files_are_byte_identical():
    """No prompt version bump (UNVAR-181): every system prompt, and the messages of units that
    are not in a workbook, are what they were before workbooks were read."""
    from unvarnish.model.prompts.extract import build_system_prompt, build_unit_message
    from unvarnish.model.prompts.rollup import (
        build_directory_rollup_system,
        build_module_rollup_system,
        build_tool_rollup_system,
        unit_text,
    )
    from unvarnish.model.prompts.verify import build_verify_system
    from unvarnish.schemas.analysis import UnitExtraction, UnitResult
    from unvarnish.schemas.cost import Usage

    def h(s: str) -> str:
        return hashlib.sha256(s.encode()).hexdigest()[:16]

    plain = Unit(id="u1", tool="t", module_id="a.py", path="a.py", language="python",
                 kind="function", name="f", line_start=3, line_end=9, byte_start=10,
                 byte_end=90, token_estimate=20, split_method="structural")
    cell = plain.model_copy(update={"path": "n.ipynb", "module_id": "n.ipynb", "cell": 4,
                                    "cell_line": 2})
    got = {"system": h(build_system_prompt()), "module": h(build_module_rollup_system()),
           "directory": h(build_directory_rollup_system()),
           "tool": h(build_tool_rollup_system()), "verify": h(build_verify_system())}
    for name, u in (("plain", plain), ("cell", cell)):
        got[name] = h(build_unit_message(u, "def f():\n    return 1\n", frameworks=["flask"],
                                         neighbourhood=["n"], scanner_notes=["note"]))
        ex = UnitExtraction(purpose="p", confidence=0.5)
        got[name + "_rollup"] = h(unit_text(UnitResult(unit=u, extraction=ex, backend="b",
                                                       model="m", usage=Usage(),
                                                       prompt_version="p")))
    assert got == PROMPT_HASHES


def test_module_is_left_out_of_other_evidence_and_ids():
    e = Evidence(path="a.py", line_start=3)
    assert "vba_module" not in e.model_dump()
    f = _raw_finding("a.py", scanner="x")
    g = _raw_finding("a.py", scanner="x")
    g.evidence[0].vba_module = "Module1"
    from unvarnish.schemas.finding import compute_finding_id
    assert compute_finding_id("t", f.category, "x", f.evidence[0]) != \
        compute_finding_id("t", g.category, "x", g.evidence[0])
    assert f.id == compute_finding_id("t", f.category, "x", Evidence(path="a.py",
                                                                      line_start=40))


@pytest.mark.parametrize(("ev", "shown"), [
    (Evidence(path=BOOK, vba_module="Module1"), "book.xlsm, Module1"),
    (Evidence(path=BOOK, vba_module="Module1", line_start=2), "book.xlsm, Module1, line 2"),
    (Evidence(path=BOOK, vba_module="Module1", line_start=2, line_end=4),
     "book.xlsm, Module1, lines 2-4"),
])
def test_evidence_location(ev, shown):
    assert evidence_location(ev) == shown


# Reads of a census file's own bytes outside the seam. Each is a file that cannot be a macro
# workbook (a manifest, a lockfile, an ignore file, a test file parsed by its grammar) or a
# read of the analysis's own artifacts and prompts.
RAW_READS_ALLOWED = {
    "analysis/workbooks.py": 4,  # the seam itself; the 8-byte signature; the OLE header
    "analysis/notebooks.py": 1,  # a notebook's JSON, by suffix
    "analysis/workflows.py": 1,  # an n8n export, read once to build its redacted view
    "analysis/advisories.py": 1, "analysis/delta.py": 1, "analysis/eol.py": 1,
    "analysis/dependencies.py": 1,  # manifests by name
    "analysis/lockfiles.py": 1,  # lockfiles by name
    "analysis/languages.py": 2,  # .gitignore; the sample that sniffs binary files
    # project files, packages.config and shared .props files by name; the head of a .cs, script
    # or other MSBuild file, by suffix, to say that packages may be left out (UNVAR-289)
    "analysis/nuget.py": 3,
    "analysis/metrics.py": 1,  # counts newlines, never keeps a byte
    # a CSV or TSV file's first line and a SQLite file's signature, by suffix; a spreadsheet
    # is listed, never read (UNVAR-231)
    "analysis/datafiles.py": 2,
    "analysis/testquality.py": 1,  # runner files by name, never a workbook
    "scanners/dependencies.py": 2,  # manifests by name
    "scanners/opengrep.py": 2,  # rule files, bundled and the consultant's
    "phases/base.py": 2,  # artifacts
    "phases/inventory.py": 3,  # artifacts; the sample that sniffs binary files
    # a child's .git file and objects/info/alternates (UNVAR-242); a copy's .git/config that
    # was a symlink, made a file of its own (UNVAR-246); a git directory's `commondir`, by name
    # (UNVAR-251); a --files copy's `.git` file, which names its git directory (UNVAR-259)
    "phases/ingest.py": 5,
    "model/selftest.py": 1, "model/cache.py": 1,
    "model/prompts/extract.py": 1, "model/prompts/rollup.py": 1,
    "model/prompts/verify.py": 1, "model/prompts/compare.py": 1, "model/prompts/ask.py": 1,
}


def test_no_raw_read_of_a_census_file_outside_the_seam():
    """Fail closed (UNVAR-181): every reader of a census file reads it through
    read_file_text / read_file_bytes (or a notebook's read_source_*), so a macro workbook's
    cells are never read as text. A new raw read must go through the seam, or be added here
    with the reason it can never be a workbook."""
    raw = re.compile(r"\.read_(?:text|bytes)\(|(?:\.|\b)open\([^()]*[\"']rb[\"']\)")
    found: dict[str, int] = {}
    for sub in ("scanners", "analysis", "phases", "ask", "model"):
        for path in sorted((SRC / sub).rglob("*.py")):
            n = len(raw.findall(path.read_text(encoding="utf-8")))
            if n:
                found[path.relative_to(SRC).as_posix()] = n
    assert found == RAW_READS_ALLOWED


# --- review fixes ------------------------------------------------------------------------------

def test_modules_of_only_attribute_lines_count_toward_the_project_limit(tmp_path,
                                                                        monkeypatch):
    """Decompression work is bounded per project, not only per module: a module whose
    decompressed source is all `Attribute` lines leaves an empty view, yet costs its bytes,
    so many of them cannot add up to unbounded work."""
    attrs = "".join(f"Attribute VB_A{i} = {i}\n" for i in range(20))
    mods = [(f"M{i}", "std", attrs) for i in range(10)]
    path = write_package(tmp_path / "attrs.xlsm", modules=mods)
    assert load_workbook(path) is not None  # a real project of such modules still reads
    monkeypatch.setattr(workbooks, "MAX_PROJECT_BYTES", len(attrs) * 3)
    path2 = write_package(tmp_path / "attrs2.xlsm", modules=mods)
    assert "VBA source over" in workbook_problem(path2)


@pytest.mark.parametrize("cut", [600, 1200, 0.5])
def test_a_corrupt_legacy_xls_is_listed_with_its_reason(tmp_path, cut):
    """olefile raises OSError subclasses on a corrupt compound file: that is a workbook that
    cannot be read (listed under "Not analysed"), not a file that cannot be opened."""
    data = write_xls(tmp_path / "whole.xls").read_bytes()
    path = tmp_path / "cut.xls"
    path.write_bytes(data[:int(len(data) * cut) if cut < 1 else cut])
    assert load_workbook(path) is None
    assert "corrupt" in (workbook_problem(path) or "")
    assert read_file_text(path) == "" and read_file_bytes(path) == b""


def test_test_runner_scan_never_reads_a_workbook(tmp_path):
    """A workbook under a CI folder is not a runner file: its cells are never read."""
    from unvarnish.analysis.testquality import find_test_runners
    from unvarnish.schemas.inventory import CensusTotals, FileRecord

    write_xls(tmp_path / ".github" / "workflows" / "ci.xls")
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("run: pytest\n",
                                                               encoding="utf-8")
    census = Census(tool="t", totals=CensusTotals(), files=[
        FileRecord(path=".github/workflows/ci.xls", bytes=1, lines=1, language="vba",
                   classification="source", excluded=False, exclusion_reason=None),
        FileRecord(path=".github/workflows/ci.yml", bytes=1, lines=1, language="yaml",
                   classification="config", excluded=False, exclusion_reason=None)])
    out = find_test_runners(census, tmp_path)
    assert ".github/workflows/ci.xls" not in out.read
    assert not any(m in json.dumps(out.model_dump() if hasattr(out, "model_dump")
                                   else out.__dict__, default=str) for m in MARKERS)


def test_a_gitleaks_hit_in_a_workbook_is_kept_whatever_its_raw_line(engagement, tmp_path,
                                                                     monkeypatch):
    """gitleaks lines in a workbook are lines of the file, the built-in rules' are lines of
    its modules: a gitleaks hit on a raw line whose number a built-in match happens to share
    is not a duplicate of it."""
    import unvarnish.scanners.secrets as secrets

    write_package(tmp_path / "src" / BOOK)
    tree = [{"File": BOOK, "StartLine": 2, "RuleID": "generic-api-key",
             "Fingerprint": f"{BOOK}:generic-api-key:2", "Description": "key"}]
    monkeypatch.setattr(secrets, "run_gitleaks", lambda *a, **k: (tree, [], None))
    ingest_tool(engagement, "t", str(tmp_path / "src"), "files")
    ctx = build_context(engagement, "t")
    ctx.config.scanners.setdefault("secrets", {})["use_gitleaks"] = True
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    findings = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    builtin = [e for f in findings if f.scanner == "secrets" and "gitleaks" not in f.tags
               for e in f.evidence if e.path == BOOK]
    assert [(e.vba_module, e.line_start) for e in builtin] == [("Module1", 2)]
    gl = [e for f in findings if "gitleaks" in f.tags for e in f.evidence]
    assert [(e.path, e.line_start, e.excerpt) for e in gl] == [(BOOK, None, None)]


def test_a_vba_const_credential_in_a_workbook_is_reported_and_redacted(engagement, tmp_path):
    """UNVAR-235: `Private Const API_KEY As String = "..."` in a macro module is a hardcoded
    credential assignment, cited by module and line, its value never in the artifact."""
    from unvarnish.scanners.secrets import SecretsScanner

    key = "sk_" + "live_" + "51HxQ2vKq8ZrT9mPw3Lb"
    module = ('Attribute VB_Name = "Module1"\n'
              "Option Explicit\n"
              f'Private Const API_KEY As String = "{key}"\n'
              "Public Const DB_HOST As String = \"db1.corp.local\"\n")
    write_package(tmp_path / "src" / BOOK, modules=[("Module1", "std", module)])
    ingest_tool(engagement, "t", str(tmp_path / "src"), "files")
    ctx = build_context(engagement, "t")
    ctx.config.scanners.setdefault("secrets", {})["use_gitleaks"] = False
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(scanners=[SecretsScanner()])]).run(ctx)
    findings = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    found = [f for f in findings if f.scanner == "secrets"]
    assert [(f.title, f.evidence[0].vba_module, f.evidence[0].line_start) for f in found] \
        == [("Hardcoded credential assignment", "Module1", 2)]
    assert "typed_assignment" in found[0].tags
    assert key not in ctx.paths.scanner_findings.read_text(encoding="utf-8")


def test_sensitive_fields_in_a_workbook_name_their_module(tmp_path):
    """The sensitive-data inventory's rows in a workbook cite a module and a line in it, as
    findings and the AI usage rows do; the requirements document shows them so."""
    from unvarnish.phases.scan import place_workbook_rows
    from unvarnish.render.requirements import _where_fields
    from unvarnish.schemas.sensitive_data import SensitiveData, SensitiveField

    write_package(tmp_path / BOOK)
    row = SensitiveField(data_class="contact", field="email", store="t", store_kind="SQL table",
                         persistent=True, path=BOOK, line=11, matched="email")
    other = row.model_copy(update={"path": "a.sql", "line": 11})
    data = SensitiveData(tool="t", fields=[row, other])
    place_workbook_rows(data, tmp_path)
    assert (row.vba_module, row.line) == ("ThisWorkbook", 2)
    assert "vba_module" not in other.model_dump()
    assert _where_fields([row, other]) == ["book.xlsm, ThisWorkbook, line 2", "a.sql:11"]


# --- hostile compound files (QC) -----------------------------------------------------------------

def _dir_entry_offset(data: bytes, name: str) -> int:
    """The offset of the named directory entry in a fixture's compound file."""
    key = name.encode("utf-16-le") + b"\0\0"
    i = data.find(key)
    assert i >= 0 and (i - 512) % 128 == 0, name
    return i


def _fat_sector(data: bytes) -> int:
    return struct.unpack_from("<I", data, 0x4C)[0]  # DIFAT[0]: the first FAT sector


def _looped(data: bytes, entry: str, size: int) -> bytes:
    """`data` with `entry` declared `size` bytes long and starting at the FAT's own sector,
    whose FAT entry is made to point at itself: a sector chain that never ends."""
    out = bytearray(data)
    fat = _fat_sector(data)
    at = _dir_entry_offset(data, entry)
    struct.pack_into("<II", out, at + 116, fat, size)
    struct.pack_into("<I", out, (fat + 1) * 512 + 4 * fat, fat)
    return bytes(out)


def _peak_bytes(fn) -> int:
    import tracemalloc

    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("entry", ["Module1", "Root Entry"])
@pytest.mark.parametrize("container", ["xls", "xlsm"])
def test_a_looped_sector_chain_with_an_inflated_size_is_refused_cheaply(tmp_path, entry,
                                                                         container):
    """olefile only logs a stream declared larger than its file, then follows the chain round
    its loop for as many bytes as declared: the reader refuses such a stream before reading
    it, so a 17 KB workbook cannot claim 32 MB of memory."""
    declared = 32_000_000
    if container == "xls":
        data = write_xls(tmp_path / "whole.xls").read_bytes()
        path = tmp_path / "looped.xls"
        path.write_bytes(_looped(data, entry, declared))
    else:
        import zipfile

        from tests.vba_fixtures import vba_bin

        path = tmp_path / "looped.xlsm"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("xl/vbaProject.bin", _looped(vba_bin(), entry, declared))
    start = time.monotonic()
    peak = _peak_bytes(lambda: workbook_problem(path))
    assert peak < 8_000_000, peak
    assert time.monotonic() - start < 5
    assert load_workbook(path) is None
    assert "corrupt" in workbook_problem(path)
    assert read_file_text(path) == ""


def test_a_fat_larger_than_its_file_is_refused_before_olefile_reads_it(tmp_path):
    """A header may claim more FAT sectors than the file holds, with a DIFAT chain that loops:
    olefile would read and concatenate FAT sectors for every one of them."""
    data = bytearray(write_xls(tmp_path / "whole.xls").read_bytes())
    fat = _fat_sector(bytes(data))
    num_fat = 3000
    struct.pack_into("<I", data, 0x2C, num_fat)
    struct.pack_into("<II", data, 0x44, fat, (num_fat - 109 + 126) // 127)
    path = tmp_path / "bigfat.xls"
    path.write_bytes(bytes(data))
    assert "corrupt (FAT larger than the file)" == workbook_problem(path)


def test_modules_naming_one_stream_refuse_the_workbook(tmp_path):
    """Two modules whose streams are one (in any case) would read it twice: with many of them
    and a source offset at the stream's end, that is unbounded work for an empty view."""
    import zipfile

    from tests.vba_fixtures import _rec, dir_stream, vba_entries

    mods = [("Module1", "std", MODULE1), ("Module2", "std", "Sub B()\nEnd Sub\n")]
    entries = vba_entries(mods)
    d = dir_stream(mods, unicode_names=False)
    d = d.replace(_rec(0x1A, b"Module2"), _rec(0x1A, b"MODULE1"))
    entries[0] = (entries[0][0], compress(d))
    path = tmp_path / "shared.xlsm"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/vbaProject.bin", cfb(entries))
    assert "two modules with one stream" in workbook_problem(path)


def test_a_project_with_too_many_modules_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(workbooks, "MAX_MODULES", 2)
    mods = [(f"M{i}", "std", "Sub A()\nEnd Sub\n") for i in range(3)]
    path = write_package(tmp_path / "many.xlsm", modules=mods)
    assert "more than 2 modules" in workbook_problem(path)


def test_stream_reads_count_toward_a_budget_no_larger_than_the_container(tmp_path,
                                                                        monkeypatch):
    """Every stream byte read counts, whatever it decompresses to: the project cannot read
    more than its container holds."""
    mods = [(f"M{i}", "std", "Sub A()\nEnd Sub\n") for i in range(3)]
    path = write_package(tmp_path / "budget.xlsm", modules=mods)
    assert load_workbook(path) is not None
    monkeypatch.setattr(workbooks, "MAX_STREAM_READ_BYTES", 60)
    path2 = write_package(tmp_path / "budget2.xlsm", modules=mods)
    assert "VBA project streams over 60 bytes" in workbook_problem(path2)


# --- edge cases from QC (UNVAR-216) ------------------------------------------------------------

def test_a_script_named_as_a_workbook_is_never_read_as_code(tmp_path):
    """A shebang script named `*.xls` in a test folder is read as nothing by every reader, the
    test-function measure included, so the census gives it no language: it is not a Python
    suite with no tests in it."""
    from unvarnish.analysis.testquality import _read_suite_file, measure_test_functions
    from unvarnish.phases.inventory import census_files
    from unvarnish.schemas.inventory import CensusTotals

    script = "#!/usr/bin/env python3\ndef test_a():\n    assert True\n"
    (tmp_path / "tests").mkdir()
    for name in ("run.xls", "test_real.py"):
        (tmp_path / "tests" / name).write_text(script, encoding="utf-8")
    assert _read_suite_file(tmp_path, "tests/run.xls") == b""
    assert _read_suite_file(tmp_path, "tests/test_real.py") == script.encode()
    files = census_files(tmp_path)
    assert {f.path: f.language for f in files} == {"tests/run.xls": None,
                                                   "tests/test_real.py": "python"}
    suite = measure_test_functions(
        Census(tool="t", totals=CensusTotals(), files=files), tmp_path)
    assert {f.path for f in suite.functions} == {"tests/test_real.py"}


MISNAMED = {
    "html.xls": f"<html><table><td>{CELL_KEY}</td></table></html>".encode(),
    "csv.xls": f"name,key\nx,{CELL_KEY}\n".encode(),
    "unicode.xls": f"name\tkey\nx\t{CELL_KEY}\n".encode("utf-16"),  # Excel's Unicode text
    # a bare BIFF stream, as Excel 4 and some exporters write: a real workbook, no VBA in it
    "biff.xls": b"\x09\x08\x08\x00\x00\x05\x10\x00" + CELL_KEY.encode() * 20,
    "junk.XLSB": b"\x00\xff\x07" * 5000,
    "script.xlsm": b"#!/usr/bin/env python3\nprint(1)\n",
}


def test_another_format_saved_as_a_workbook_is_listed_as_not_analysed(engagement, tmp_path):
    """HTML, CSV or anything else saved under a workbook's name is read as nothing, so the
    document says so, without a byte of what the file holds. The note speaks for Unvarnish's
    own readers only: gitleaks reads the file itself and can report a secret in it."""
    src = tmp_path / "src"
    src.mkdir()
    for name, data in MISNAMED.items():
        (src / name).write_bytes(data)
    (src / "empty.xls").write_bytes(b"")
    write_xls(src / "plain.xls", vba=False)
    write_package(src / "plain.xlsm", None)
    write_package(src / BOOK)
    (src / "vendor").mkdir()
    (src / "vendor" / "html.xls").write_bytes(MISNAMED["html.xls"])
    ingest_tool(engagement, "t", str(src), "files")
    ctx = _scan(engagement, "t")
    census = read_artifact(ctx.paths.census, Census).data
    assert sorted(census.notes) == sorted(
        f"{name}: not in a format that holds VBA macros (for example HTML or CSV saved under a "
        f"workbook's name), so the built-in scanners and the models did not read the file."
        for name in MISNAMED)
    assert CELL_KEY not in ctx.paths.census.read_text(encoding="utf-8")
    for name in MISNAMED:
        assert read_file_text(ctx.source_root / name) == ""


def test_a_misnamed_file_costs_only_its_signature(tmp_path, monkeypatch):
    """However large the file, telling it from a workbook reads its first eight bytes, and one
    over the workbook limit is not opened at all."""
    path = tmp_path / "huge.xls"
    path.write_bytes(b"<table>" + b"x" * 5_000_000)
    assert _peak_bytes(lambda: workbooks.misnamed_workbook(path)) < 200_000
    assert workbooks.misnamed_workbook(path) and workbook_problem(path) is None
    monkeypatch.setattr(workbooks, "MAX_WORKBOOK_BYTES", 100)
    assert not workbooks.misnamed_workbook(path)
    assert "larger than 100 bytes" in workbook_problem(path)


@pytest.mark.filterwarnings("ignore:Duplicate name")
@pytest.mark.parametrize("second", [
    "xl/vbaProject.bin", "XL/VBAPROJECT.BIN", "xl\\vbaProject.bin", "/xl/vbaProject.bin",
    "xl/macros/vbaProject.bin"])
@pytest.mark.parametrize("first", [True, False])
def test_a_package_with_two_vba_parts_is_refused(engagement, tmp_path, second, first):
    """Excel and this reader could each pick a different one, so neither is read."""
    src = tmp_path / "src"
    path = write_package(src / BOOK, second if first else "xl/vbaProject.bin")
    other = vba_bin([("Module9", "std", "Sub Hidden()\nEnd Sub\n")])
    with zipfile.ZipFile(path, "a") as z:
        z.writestr("xl/vbaProject.bin" if first else second, other)
    assert load_workbook(path) is None
    assert workbook_problem(path) == "more than one VBA project part"
    assert read_file_text(path) == "" and read_file_bytes(path) == b""
    ingest_tool(engagement, "t", str(src), "files")
    ctx = _scan(engagement, "t")
    assert read_artifact(ctx.paths.census, Census).data.notes == [
        f"{BOOK}: VBA macros not read (more than one VBA project part), so its modules were "
        "not analysed."]
