"""The duplication scanner (UNVAR-136): clone groups within a tool from a token-window hash over
the tree-sitter tokens, normalised lines where a language has no grammar, and the hash sets
compare joins across tools."""

from __future__ import annotations

import json
import random
import shutil
import time
from array import array
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.analysis import duplication as dup
from unvarnish.analysis.delta import group_count, group_of, match_findings
from unvarnish.analysis.languages import Classification
from unvarnish.cli import app
from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.phases.inventory import census_files
from unvarnish.scanners import builtin_scanners
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.duplication import DuplicationScanner
from unvarnish.schemas.duplication import DuplicationInventory
from unvarnish.schemas.finding import Category, Effort, Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, FileRecord, Metrics

runner = CliRunner()

# About 170 tokens: one clone at the default min_tokens (100).
CLONE = '''def summarise_expenses(rows, currency="EUR", threshold=250):
    totals = {}
    flagged = []
    for row in rows:
        amount = float(row.get("amount", 0)) * RATES.get(row.get("currency"), 1.0)
        key = (row["employee"], row["category"])
        totals[key] = totals.get(key, 0.0) + amount
        if amount > threshold and not row.get("receipt"):
            flagged.append({"employee": row["employee"], "amount": round(amount, 2)})
    report = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))
    return {"currency": currency, "report": report, "flagged": flagged}
'''

# A second clone, sharing no long run with CLONE.
OTHER = CLONE.replace("summarise_expenses", "tally").replace("row", "item").replace(
    "amount", "value")


def _unique(name: str, n: int = 6) -> str:
    return "".join(f"def {name}_{i}(value):\n    return value * {i} + {len(name)}\n\n"
                   for i in range(n))


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return root


def _ctx(root: Path, records: list[FileRecord] | None = None, **options) -> ScanContext:
    files = records if records is not None else census_files(root)
    census = Census(tool="t", files=files, totals=CensusTotals())
    return ScanContext(tool="t", source_root=root, census=census,
                       metrics=Metrics(tool="t", files=[]),
                       git=GitStats(tool="t", available=False),
                       dependencies=Dependencies(tool="t", dependencies=[]),
                       options={**DEFAULT_SCANNER_OPTIONS["duplication"], **options})


def _run(root: Path, files: dict[str, str], **options):
    ctx = _ctx(_write(root, files), **options)
    return DuplicationScanner().run(ctx), ctx.inventory


# --- AC1: one grouped maintainability finding ---

def test_a_copied_function_is_one_grouped_finding_with_file_line_ranges(tmp_path):
    findings, inv = _run(tmp_path, {
        "app/a.py": _unique("alpha") + CLONE,
        "app/b.py": "import os\n\n" + CLONE + _unique("beta"),
        "app/c.py": _unique("gamma", 20),
    })
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner == "duplication" and f.category == Category.maintainability
    assert f.title == "Duplicated code"
    assert f.effort == Effort.M and "duplication.clones" in (f.effort_note or "")
    assert group_of(f) == "duplication.clones" and group_count(f) == 1
    a_start = _unique("alpha").count("\n") + 1
    places = {(e.path, e.line_start, e.line_end) for e in f.evidence}
    assert places == {("app/a.py", a_start, a_start + 10), ("app/b.py", 3, 13)}
    assert all(e.excerpt is None for e in f.evidence)  # ranges, never code
    assert "11 lines" in f.evidence[0].note
    # The share is the duplicated lines over the lines compared.
    assert inv.duplicated_lines == 22 and inv.clone_groups == 1
    # Lines of code: blank lines and comments hold no token.
    assert inv.lines == sum(len([ln for ln in b.splitlines() if ln.strip()]) for b in (
        _unique("alpha") + CLONE, "import os\n\n" + CLONE + _unique("beta"),
        _unique("gamma", 20)))
    assert f"{inv.duplicated_lines / inv.lines:.1%}" in f.summary
    assert "app/a.py" in f.summary and "app/b.py" in f.summary


def test_no_clone_no_finding_but_the_hash_set_is_kept(tmp_path):
    findings, inv = _run(tmp_path, {"a.py": CLONE, "b.py": _unique("beta", 20)})
    assert findings == []
    assert isinstance(inv, DuplicationInventory) and inv.clone_groups == 0
    assert inv.files and all(f.fingerprints for f in inv.files)


def test_three_copies_are_one_group_of_three_places(tmp_path):
    findings, _ = _run(tmp_path, {f"m{i}.py": _unique(f"u{i}") + CLONE for i in range(3)})
    (f,) = findings
    assert group_count(f) == 1 and len(f.evidence) == 3
    assert "3 places" in f.evidence[0].note


def test_a_clone_below_min_tokens_is_not_reported(tmp_path):
    findings, _ = _run(tmp_path, {"a.py": CLONE, "b.py": CLONE}, min_tokens=400)
    assert findings == []


def test_severity_follows_the_share(tmp_path):
    files = {"a.py": CLONE, "b.py": CLONE}
    (medium,), _ = _run(tmp_path / "m", files)
    assert medium.severity == Severity.medium  # 100% of the lines compared
    (low,), _ = _run(tmp_path / "l", {**files, "big.py": _unique("pad", 400)})
    assert low.severity == Severity.low


def test_groups_are_ranked_and_capped(tmp_path):
    other = OTHER
    files = {"a.py": CLONE + "\n" + _unique("x"), "b.py": CLONE, "c.py": other,
             "d.py": _unique("y") + other, "e.py": other}
    (f,), _ = _run(tmp_path, files, max_evidence=2)
    assert group_count(f) == 2 and len(f.evidence) == 2
    assert {e.path for e in f.evidence} <= {"c.py", "d.py", "e.py"}  # three places first


def test_a_repeated_block_inside_one_file_is_found(tmp_path):
    findings, _ = _run(tmp_path, {"a.py": CLONE + "\n\n" + CLONE.replace("def summarise_",
                                                                          "def other_")})
    (f,) = findings
    assert {e.path for e in f.evidence} == {"a.py"} and len(f.evidence) == 2


ONE_LINE_JS = "".join(f"var v{i} = g({i}, 'k{i}'); " for i in range(20))


@pytest.mark.parametrize("files", [
    {"a.py": "x = [" + ", ".join(["f(0)"] * 300) + "]\n"},  # a line that repeats itself
    {"a.py": "f(1); g(2); " * 60 + "\n"},  # a block repeated back to back on one line
    {"a.html": f"<p>\n<script>{ONE_LINE_JS}</script><script>{ONE_LINE_JS}</script>\n"},
], ids=["list", "back to back", "two scripts on one line"])
def test_a_clone_group_cites_each_range_once(tmp_path, files):
    """UNVAR-169: a self-overlapping repeat inside one line matched itself shifted, and both
    places cited the same `file:line` range."""
    (f,), inv = _run(tmp_path, files)
    ranges = [(e.path, e.cell, e.line_start, e.line_end) for e in f.evidence]
    assert len(ranges) == len(set(ranges)), ranges
    assert all("1 place:" in e.note for e in f.evidence)
    assert inv.duplicated_lines == inv.lines  # every line compared is in the group


def test_clone_groups_hold_distinct_ranges():
    seg = dup.Segment(path="a.py", cell=None, language="python", method="tokens")
    seg.values.extend(array("q", [1, 2, 3]) * 100)
    seg.lines.extend([1] * 150 + [2] * 150)
    for g in dup.find_clones([seg], {"tokens": 100, "lines": 10}).groups:
        ranges = [(p.segment, p.line_start, p.line_end) for p in g.places]
        assert len(ranges) == len(set(ranges)), ranges


def test_comments_and_whitespace_are_ignored(tmp_path):
    spaced = CLONE.replace("    totals = {}\n", "    # running totals\n    totals   =   {}\n\n")
    findings, _ = _run(tmp_path, {"a.py": CLONE, "b.py": spaced})
    assert len(findings) == 1


@pytest.mark.parametrize(("option", "value"), [
    ("min_tokens", 3), ("min_lines", 1), ("medium_share", 1.5), ("max_evidence", 0)])
def test_bad_options_fail_the_scanner_not_the_run(tmp_path, option, value):
    with pytest.raises(ValueError, match=option):
        _run(tmp_path, {"a.py": CLONE}, **{option: value})


def test_unreadable_and_oversized_files_are_skipped(tmp_path, monkeypatch):
    from unvarnish.scanners import duplication as scanner

    root = _write(tmp_path, {"a.py": CLONE, "b.py": CLONE})
    ctx = _ctx(root)
    (root / "b.py").unlink()  # listed in the census, gone from disk
    monkeypatch.setattr(scanner, "MAX_PARSE_BYTES", 10_000)
    (root / "big.py").write_text(CLONE * 100, encoding="utf-8")
    ctx.census.files.append(FileRecord(path="big.py", bytes=1, lines=1, language="python",
                                       classification=Classification.source, excluded=False,
                                       exclusion_reason=None))
    assert DuplicationScanner().run(ctx) == []
    assert [f.path for f in ctx.inventory.files] == ["a.py"]


# --- AC2: what is compared ---

def test_vendored_generated_excluded_and_tests_are_left_out(tmp_path):
    files = {"a.py": CLONE, "node_modules/x/index.py": CLONE, "gen/b.min.js": "x",
             "dist/c.py": CLONE, "tests/test_d.py": CLONE}
    root = _write(tmp_path, files)
    records = census_files(root)
    by_path = {r.path: r for r in records}
    assert by_path["node_modules/x/index.py"].classification == Classification.vendored
    assert by_path["tests/test_d.py"].classification == Classification.test
    records.append(FileRecord(path="gen/e.py", bytes=1, lines=11, language="python",
                              classification=Classification.generated, excluded=False,
                              exclusion_reason=None))
    (root / "gen" / "e.py").write_text(CLONE, encoding="utf-8")
    assert by_path["dist/c.py"].excluded
    ctx = _ctx(root, records)
    assert DuplicationScanner().run(ctx) == []
    assert [f.path for f in ctx.inventory.files] == ["a.py"]
    ctx = _ctx(root, records, include_tests=True)
    (f,) = DuplicationScanner().run(ctx)
    assert {e.path for e in f.evidence} == {"a.py", "tests/test_d.py"}


def test_scanners_list_shows_the_thresholds():
    r = runner.invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    line = next(ln for ln in r.output.splitlines() if "duplication" in ln)
    for option in ("min_tokens=100", "min_lines=10", "medium_share=0.05", "max_evidence=25",
                   "include_tests=False"):
        assert option in line, line


def test_registered_and_the_scan_reruns():
    from unvarnish.phases.scan import INVENTORIES, SCANNER_TEXT_VERSION

    assert "duplication" in [s.name for s in builtin_scanners()]
    assert INVENTORIES["duplication"] == "duplication"
    assert SCANNER_TEXT_VERSION == "2026-12-24.2"


# --- the hash set: hashes, never code ---

def test_the_hash_set_holds_hashes_and_line_ranges_only(tmp_path):
    _, inv = _run(tmp_path, {"a.py": CLONE, "b.py": _unique("b", 30)})
    blob = json.dumps(inv.model_dump(mode="json"))
    for word in ("summarise_expenses", "flagged", "threshold", "return value"):
        assert word not in blob
    entry = inv.files[0]
    first = entry.fingerprints.split()[0]
    digest, lines = first.split(":")
    int(digest, 16)
    start, _, end = lines.partition("-")
    assert 1 <= int(start) <= int(end or start)


def test_fingerprints_are_stable_across_runs_and_positions(tmp_path):
    _, one = _run(tmp_path / "1", {"a.py": CLONE})
    _, two = _run(tmp_path / "2", {"z.py": "x = 1\n" * 40 + CLONE})
    hashes = [{fp.split(":")[0] for fp in inv.files[0].fingerprints.split()}
              for inv in (one, two)]
    assert hashes[0] and hashes[0] <= hashes[1]


# --- AC5: languages without a grammar ---

LINES_ONLY = "".join(f"      MOVE WS-AMOUNT-{i} TO WS-TOTAL-{i % 7}.\n" for i in range(14))


def test_a_language_without_a_grammar_is_compared_by_normalised_lines(tmp_path):
    root = _write(tmp_path, {"a.cbl": LINES_ONLY, "b.cbl": "\n".join(
        "   " + ln.strip() + "   " for ln in LINES_ONLY.splitlines()) + "\n"})
    records = [FileRecord(path=p, bytes=1, lines=14, language="cobol",
                          classification=Classification.source, excluded=False,
                          exclusion_reason=None) for p in ("a.cbl", "b.cbl")]
    ctx = _ctx(root, records)
    (f,) = DuplicationScanner().run(ctx)
    assert "normalised lines" in f.summary and "cobol" in f.summary
    assert all("normalised lines" in e.note for e in f.evidence)
    assert ctx.inventory.line_hashed_languages == ["cobol"]
    assert {e.method for e in ctx.inventory.files} == {"lines"}


def test_a_grammar_that_failed_to_load_falls_back_to_lines(tmp_path):
    root = _write(tmp_path, {"a.py": CLONE, "b.py": CLONE})
    ctx = _ctx(root)
    ctx.census.grammars_unavailable = ["python"]
    (f,) = DuplicationScanner().run(ctx)
    assert ctx.inventory.line_hashed_languages == ["python"]
    assert "normalised lines" in f.summary


# --- notebooks and HTML ---

def test_notebook_cells_are_compared_and_cited_by_cell(tmp_path):
    cell = {"cell_type": "code", "metadata": {}, "execution_count": 1, "outputs": [],
            "source": CLONE.splitlines(keepends=True)}
    nb = {"nbformat": 4, "nbformat_minor": 5, "metadata": {
        "kernelspec": {"language": "python", "name": "python3"}},
        "cells": [{"cell_type": "markdown", "metadata": {}, "source": ["# x\n"]}, cell,
                  {**cell, "source": ["x = 1\n"]}, cell]}
    (f,), _ = _run(tmp_path, {"n.ipynb": json.dumps(nb)})
    assert {(e.path, e.cell, e.line_start, e.line_end) for e in f.evidence} == {
        ("n.ipynb", 2, 1, 11), ("n.ipynb", 4, 1, 11)}


# Two VBA modules whose code runs on from one into the other: 9 lines, then 3.
VBA_MODULE1 = 'Attribute VB_Name = "Module1"\n' + "".join(
    f"    Range(\"A{i}\").Value = Range(\"B{i}\").Value * {i} + Total{i}\n" for i in range(1, 10))
VBA_THIS = ('Attribute VB_Name = "ThisWorkbook"\n'
            "    Totals.Refresh Sheet1, Sheet2, Sheet3\n"
            "    Application.StatusBar = \"Totals refreshed\"\n"
            "    ActiveWorkbook.Save\n")


def test_a_workbook_clone_is_cited_by_module_in_the_summary_and_the_evidence(tmp_path):
    from tests.vba_fixtures import write_package, write_xls
    from unvarnish.schemas.finding import evidence_location

    modules = [("Module1", "std", VBA_MODULE1), ("ThisWorkbook", "doc", VBA_THIS)]
    write_package(tmp_path / "Letter.docm", "word/vbaProject.bin", modules=modules)
    write_xls(tmp_path / "old.xls", modules=modules)
    (f,) = DuplicationScanner().run(_ctx(tmp_path, min_lines=10))
    # The evidence and the summary use one location system: module and lines in it.
    assert [(e.path, e.vba_module, e.line_start, e.line_end) for e in f.evidence] == [
        ("Letter.docm", "Module1", 1, 9), ("old.xls", "Module1", 1, 9)]
    # The clone runs on into ThisWorkbook: both say so, and 9 + 3 is the 12 lines stated.
    for e in f.evidence:
        assert "12 lines: these 9 and ThisWorkbook, lines 1-3" in e.note
    assert ("the largest is 12 lines in 2 places: "
            "`Letter.docm, Module1, lines 1-9, and ThisWorkbook, lines 1-3`, "
            "`old.xls, Module1, lines 1-9, and ThisWorkbook, lines 1-3`.") in f.summary
    assert "Letter.docm:1-12" not in f.summary
    assert evidence_location(f.evidence[0]) == "Letter.docm, Module1, lines 1-9"


def test_a_workbook_clone_within_one_module_names_no_other(tmp_path):
    from tests.vba_fixtures import write_package

    body = VBA_MODULE1 + "".join(f"    Cells({i}, 3).Value = Tax{i}\n" for i in range(1, 4))
    other = 'Attribute VB_Name = "ThisWorkbook"\n    MsgBox "Ready"\n'
    for name, this in (("a.xlsm", VBA_THIS), ("b.xlsm", other)):
        write_package(tmp_path / name, modules=[("Module1", "std", body),
                                                ("ThisWorkbook", "doc", this)])
    (f,) = DuplicationScanner().run(_ctx(tmp_path, min_lines=10))
    assert {(e.vba_module, e.line_start, e.line_end) for e in f.evidence} == {
        ("Module1", 1, 12)}
    assert all(e.note.endswith(": 12 lines; compared by normalised lines")
               for e in f.evidence)
    assert "`a.xlsm, Module1, lines 1-12`, `b.xlsm, Module1, lines 1-12`." in f.summary


def test_a_workbook_clone_from_a_module_s_last_line_says_this_one(tmp_path):
    from tests.vba_fixtures import write_package

    # The clone starts on Module1's last line and runs 11 lines into ThisWorkbook.
    shared = "    Totals.Refresh Sheet1, Sheet2, Sheet3, Grand\n"
    this = 'Attribute VB_Name = "ThisWorkbook"\n' + "".join(
        f"    Range(\"C{i}\").Value = Range(\"D{i}\").Value * {i} + Sum{i}\n" for i in range(1, 12))
    for name, own in (("a.xlsm", "    MsgBox \"Ready for A\"\n"),
                      ("b.xlsm", "    Debug.Print \"Started B now\"\n")):
        write_package(tmp_path / name, modules=[
            ("Module1", "std", 'Attribute VB_Name = "Module1"\n' + own + shared),
            ("ThisWorkbook", "doc", this)])
    (f,) = DuplicationScanner().run(_ctx(tmp_path, min_lines=10))
    assert {(e.vba_module, e.line_start, e.line_end) for e in f.evidence} == {
        ("Module1", 2, 2)}
    for e in f.evidence:
        assert "12 lines: this one and ThisWorkbook, lines 1-11" in e.note
    assert "`a.xlsm, Module1, line 2, and ThisWorkbook, lines 1-11`" in f.summary


def test_html_inline_scripts_are_compared_as_javascript(tmp_path):
    script = "".join(f"  const total{i} = items.filter(x => x.ok).map(x => x.v * {i});\n"
                     for i in range(12))
    page = f"<html><body>\n<p>a</p>\n<script>\nfunction run() {{\n{script}}}\n</script>\n</body>"
    (f,), _ = _run(tmp_path, {"a.html": page, "b.html": "<div>\n</div>\n" + page})
    lines = {e.path: (e.line_start, e.line_end) for e in f.evidence}
    assert lines["a.html"][0] in (3, 4) and lines["b.html"][0] == lines["a.html"][0] + 2


# --- AC6: the 70K-line pathological fixture ---

BOUND_SECONDS = 30


def test_the_70k_line_fixture_and_a_copy_finish_within_the_bound(tmp_path, huge_html):
    root = tmp_path / "huge"
    root.mkdir()
    shutil.copy(huge_html, root / "dashboard.html")
    shutil.copy(huge_html, root / "copy.html")
    ctx = _ctx(root)
    t0 = time.monotonic()
    (f,) = DuplicationScanner().run(ctx)
    elapsed = time.monotonic() - t0
    assert elapsed < BOUND_SECONDS, f"{elapsed:.1f} s"
    assert group_count(f) == 50  # each script block is one clone of its copy
    assert ctx.inventory.lines > 120_000
    assert ctx.inventory.duplicated_lines == ctx.inventory.lines
    # A small artifact: a fraction of the lines, no code.
    size = len(json.dumps(ctx.inventory.model_dump(mode="json")))
    assert size < 40 * ctx.inventory.lines


def test_a_long_repeated_pattern_stays_linear(tmp_path):
    body = "print('-' * 40)\n" * 20_000
    t0 = time.monotonic()
    findings, _ = _run(tmp_path, {"a.py": body, "b.py": body})
    assert time.monotonic() - t0 < BOUND_SECONDS
    assert findings and findings[0].evidence


@pytest.mark.parametrize("layout", ["files", "one file"])
def test_many_copies_of_one_block_stay_linear(layout):
    """Thousands of copies of one block, as files or inside one file: each copy's pairs must
    not be checked against every match found before it (quadratic)."""
    block = array("q", range(1_000, 1_150))
    segments = []
    for n in range(20_000 if layout == "files" else 1):
        seg = dup.Segment(path=f"f{n}.py", cell=None, language="python", method="tokens")
        for c in range(1 if layout == "files" else 20_000):
            seg.values.extend(block)
            seg.values.append(10_000_000 + c)  # a unique token between copies
        seg.lines.extend(range(1, len(seg.values) + 1))
        segments.append(seg)
    t0 = time.monotonic()
    clones = dup.find_clones(segments, {"tokens": 100, "lines": 10})
    elapsed = time.monotonic() - t0
    assert elapsed < 12, f"{elapsed:.1f} s"  # about 3 s; 19 s when it was quadratic
    assert len(clones.groups) == 1 and len(clones.groups[0].places) == 20_000


def test_window_hash_collisions_are_verified_and_stay_within_the_bound(monkeypatch):
    """UNVAR-169: window hashes are unkeyed, because `compare` joins them across tools, so
    crafted input could make them collide. The worst it can reach is every window hash equal:
    every position is a fingerprint in one bucket. Each is paired with the first occurrence
    only and the pair is verified by comparing the tokens, so the cost stays linear and no
    false clone is reported."""
    monkeypatch.setattr(dup, "gram_hashes", lambda values, gram: array(
        "q", [7]) * max(0, len(values) - gram + 1))
    rng = random.Random(169)
    segments = []
    for n in range(50):
        seg = dup.Segment(path=f"f{n}.py", cell=None, language="python", method="tokens")
        seg.values.extend(rng.getrandbits(60) for _ in range(20_000))
        seg.lines.extend(i // 8 + 1 for i in range(20_000))
        segments.append(seg)
    t0 = time.monotonic()
    clones = dup.find_clones(segments, {"tokens": 100, "lines": 10})
    elapsed = time.monotonic() - t0
    assert elapsed < BOUND_SECONDS, f"{elapsed:.1f} s"
    assert clones.groups == [] and clones.duplicated_lines == 0
    assert all(len(fp.split()) == 20_000 - 100 + 1 for fp in clones.fingerprints)


def test_the_documented_bound_on_missed_clones():
    """UNVAR-169, docs/decisions.md: each fingerprint is paired with its first occurrence, so
    a clone whose fingerprints all sit in a core shorter than the threshold that appears
    earlier elsewhere is missed. Winnowing keeps one fingerprint in every `window` grams, so
    that happens only up to `threshold - 1 + 2 * (window - 1)` units: 161 at the default."""
    threshold = 100
    gram, window = dup.window_sizes(threshold)
    bound = threshold - 1 + 2 * (window - 1)
    assert bound == 161
    rng = random.Random(169)

    def tokens(n):
        return [rng.getrandbits(60) for _ in range(n)]

    def segment(n, values):
        seg = dup.Segment(path=f"f{n}.py", cell=None, language="python", method="tokens")
        seg.values.extend(values)
        seg.lines.extend(range(1, len(values) + 1))
        return seg

    missed = []
    for _ in range(400):
        size = rng.randrange(threshold, bound + 40)
        left = rng.randrange(0, size - (threshold - 1) + 1)
        core = tokens(threshold - 1)
        clone = tokens(left) + core + tokens(size - (threshold - 1) - left)
        segments = [segment(0, tokens(50) + core + tokens(50)),
                    segment(1, tokens(50) + clone + tokens(50)),
                    segment(2, tokens(50) + clone + tokens(50))]
        groups = dup.find_clones(segments, {"tokens": threshold, "lines": 10}).groups
        if not any(g.units >= size and {p.segment for p in g.places} == {1, 2}
                   for g in groups):
            missed.append(size)
    assert missed, "no clone was missed: update the bound in docs/decisions.md"
    assert max(missed) <= bound, sorted(missed)


# --- AC7: the re-audit delta treats it as a grouped finding ---

def test_delta_matches_by_group_and_reports_the_count_change(tmp_path):
    other = OTHER
    (before,), _ = _run(tmp_path / "1", {"a.py": CLONE, "b.py": CLONE})
    (after,), _ = _run(tmp_path / "2", {"z.py": "x = 1\n" + CLONE, "b.py": CLONE,
                                        "c.py": other, "d.py": other})
    assert before.id != after.id
    (entry,) = match_findings([before], [after], drift=50)
    assert entry.status == "changed" and entry.matched_by == "group"
    assert (entry.previous_count, entry.count) == (1, 2)


# --- the join compare makes ---

def test_shared_code_is_a_pure_join_of_two_hash_sets(tmp_path):
    _, a = _run(tmp_path / "a", {"x.py": CLONE + _unique("a", 30)})
    _, b = _run(tmp_path / "b", {"y.py": _unique("b", 4) + CLONE})
    _, c = _run(tmp_path / "c", {"z.py": _unique("c", 30)})
    a.tool, b.tool, c.tool = "a", "b", "c"
    rows = {tuple(r.tools): r for r in dup.shared_code([a, b, c])}
    assert set(rows) == {("a", "b"), ("a", "c"), ("b", "c")}
    ab = rows[("a", "b")]
    assert ab.smaller == "b" and ab.lines is not None and 5 <= ab.lines <= 11
    assert ab.share == pytest.approx(ab.lines / b.lines)
    assert rows[("a", "c")].lines == 0 and rows[("a", "c")].share == 0


def test_shared_lines_are_lines_of_code_not_blank_or_comment_lines(tmp_path):
    """The share's numerator counts lines of code, like its denominator: blank and comment
    lines inside a shared run are not shared code."""
    spaced = "".join(ln + "\n\n# a note\n\n" if ln.strip() else ln + "\n"
                     for ln in CLONE.splitlines())
    _, a = _run(tmp_path / "a", {"x.py": spaced + _unique("a", 40)})
    _, b = _run(tmp_path / "b", {"y.py": spaced + _unique("b", 20)})
    a.tool, b.tool = "a", "b"
    (row,) = dup.shared_code([a, b])
    assert row.smaller == "b"
    clone_loc = len([ln for ln in CLONE.splitlines() if ln.strip()])
    assert row.lines is not None and 0 < row.lines <= clone_loc


def test_a_grammar_not_on_disk_is_never_downloaded(tmp_path, monkeypatch):
    """Air-gapped: a grammar missing from the pack's cache falls back to normalised lines
    instead of being fetched."""
    from unvarnish.scanners import duplication as scanner

    def no_download(language):
        raise AssertionError(f"tried to load {language}")

    monkeypatch.setattr(scanner, "grammar_cached", lambda language: False)
    monkeypatch.setattr(scanner, "get_parser", no_download)
    (f,), inv = _run(tmp_path, {"a.py": CLONE, "b.py": CLONE})
    assert inv.line_hashed_languages == ["python"] and "normalised lines" in f.summary


def test_hash_sets_made_with_other_thresholds_are_not_compared(tmp_path):
    _, a = _run(tmp_path / "a", {"x.py": CLONE})
    _, b = _run(tmp_path / "b", {"y.py": CLONE}, min_tokens=60)
    a.tool, b.tool = "a", "b"
    (row,) = dup.shared_code([a, b])
    assert row.lines is None and row.share is None


# --- UNVAR-213: literal data is not duplicated code; copies on one line are counted ----------

ROW = '    ("alpha-{0}", 12, 3.5, True, None, -1, {{"k": "v", "n": [1, 2]}}),\n'
TABLE = "ROWS = [\n" + "".join(ROW.format(i % 3) for i in range(60)) + "]\n"
JS_TABLE = "export const ROWS = [\n" + "".join(
    f'  ["beta", {i % 2}, 0.25, false, null, "x"],\n' for i in range(60)) + "];\n"


@pytest.mark.parametrize("files", [
    {"data.py": TABLE},                                    # rows repeating inside one file
    {"a.py": TABLE, "b.py": TABLE.replace("ROWS", "MORE")},  # one table in two files
    {"a.py": "x = [" + ", ".join(['"a", 0, None'] * 300) + "]\n"},  # a long one-line array
    {"rows.js": JS_TABLE, "copy.js": JS_TABLE},
], ids=["rows", "two files", "one line", "javascript"])
def test_literal_data_gives_no_duplication_finding(tmp_path, files):
    findings, inv = _run(tmp_path, files)
    assert findings == []
    assert inv.duplicated_lines == 0 and inv.clone_groups == 0


def test_real_code_beside_a_literal_table_is_still_reported(tmp_path):
    (f,), inv = _run(tmp_path, {"data.py": TABLE, "a.py": CLONE,
                                "b.py": CLONE.replace("summarise_", "sum_")})
    assert {e.path for e in f.evidence} == {"a.py", "b.py"}
    assert inv.clone_groups == 1


def test_literal_lines_are_marked_for_languages_without_a_grammar():
    seg = dup.Segment(path="t.txt", cell=None, language=None, method="lines")
    dup.line_segment(seg, '"a", 1, 2.5, true, null,\n  [3, -4],\nfoo(1)\nx = 2\n', {})
    assert list(seg.literal) == [1, 1, 0, 0]


def test_two_copies_on_one_line_say_so(tmp_path):
    files = {"a.html": f"<p>\n<script>{ONE_LINE_JS}</script><script>{ONE_LINE_JS}</script>\n"}
    (f,), _ = _run(tmp_path, files)
    assert all("2 copies in 1 place:" in e.note for e in f.evidence), [e.note for e in f.evidence]
    assert "the largest is 1 line, 2 copies in 1 place: `a.html:2`." in f.summary


def test_a_function_copied_with_a_table_is_still_reported(tmp_path):
    # the table's share must not hide the code copied with it (review of UNVAR-213)
    big = "ROWS = [\n" + "".join(ROW.format(i % 3) for i in range(400)) + "]\n\n\n"
    (f,), inv = _run(tmp_path, {"a.py": big + CLONE, "b.py": big + CLONE})
    assert inv.clone_groups == 1
    clone_start = big.count("\n") + 1
    assert {e.path for e in f.evidence} == {"a.py", "b.py"}
    assert all(e.line_start >= clone_start - 2 for e in f.evidence), [
        (e.path, e.line_start, e.line_end) for e in f.evidence]


@pytest.mark.parametrize("files", [
    {"a.py": "x = [" + ", ".join(["f(0)"] * 300) + "]\n"},
    {"a.py": "f(1); g(2); " * 60 + "\n"},
], ids=["list", "back to back"])
def test_a_line_that_repeats_itself_is_one_copy(tmp_path, files):
    (f,), _ = _run(tmp_path, files)
    assert not any("copies" in e.note for e in f.evidence), [e.note for e in f.evidence]
    assert "copies" not in f.summary


def test_a_long_numeric_line_is_marked_quickly():
    seg = dup.Segment(path="t.txt", cell=None, language=None, method="lines")
    line = "    " + ", ".join(str(10 + i) for i in range(40)) + ", MAX_VALUE,\n"
    started = time.perf_counter()
    dup.line_segment(seg, line + "x" * 64 + "\n" + "1" * 64 + "zz!\n", {})
    assert time.perf_counter() - started < 1
    assert list(seg.literal) == [0, 0, 0]


VALIDATE = (
    "def validate_code(record, strict=True):\n"
    "    code = record.get(\"code\", \"\").strip().upper()\n"
    "    if not code and strict:\n"
    "        raise ValueError(record)\n"
    "    region = lookup_region(record.get(\"site\"), default=record.get(\"owner\"))\n"
    "    allowed = [" + ", ".join(f'"C{i:03d}"' for i in range(40)) + "]\n"
    "    if code not in allowed:\n"
    "        record[\"warnings\"].append((code, len(allowed)))\n"
    "        return False\n"
    "    record[\"checked\"] = True\n"
    "    record[\"region\"] = normalise(region, strict=strict)\n"
    "    return code in allowed and strict\n")


def test_a_function_copied_with_a_list_inside_is_reported_whole(tmp_path):
    # the list splits the function in two pieces each under the threshold (review of UNVAR-213)
    (f,), _ = _run(tmp_path, {"a.py": VALIDATE, "b.py": VALIDATE})
    assert sorted((e.path, e.line_start, e.line_end) for e in f.evidence) == [
        ("a.py", 1, 12), ("b.py", 1, 12)]


def test_a_clone_with_a_list_inside_keeps_its_full_range(tmp_path):
    lst = "    allowed = [" + ", ".join(f'"C{i:03d}"' for i in range(40)) + "]\n"
    body = CLONE.replace("    flagged = []\n", "    flagged = []\n" + lst)
    (f,), _ = _run(tmp_path, {"a.py": body, "b.py": body})
    n = body.count("\n")
    assert sorted((e.path, e.line_start, e.line_end) for e in f.evidence) == [
        ("a.py", 1, n), ("b.py", 1, n)]
