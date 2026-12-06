"""Jupyter notebooks analysed cell by cell, outputs kept away from the model (UNVAR-133)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from tests.conftest import LEAKED_KEY
from tests.notebook_fixtures import (
    IMAGE_B64,
    MARKERS,
    OUTPUT_HOST,
    STREAM_MARKER,
    TABLE_VALUE,
    V3_NOTEBOOK,
    WIDGET_MARKER,
    churn_notebook,
    notebook_repo,
    write_notebook,
)
from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE
from tests.test_rollup_tool import DIRECTORY, TOOL
from tests.test_verify import _unit_reply
from unvarnish.analysis.notebooks import (
    NotebookError,
    kernel_language,
    load_notebook,
    notebook_problem,
    parse_notebook,
    pip_packages,
    table_columns,
)
from unvarnish.analysis.split import split_file
from unvarnish.analysis.tokens import estimate_tokens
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
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import VerifyPhase
from unvarnish.schemas.analysis import UnitsIndex
from unvarnish.schemas.finding import Evidence, evidence_location
from unvarnish.schemas.inventory import Census, Metrics
from unvarnish.schemas.scan import ScannerFindings

NB = "analysis.ipynb"


def _nb_bytes(doc: dict | None = None) -> bytes:
    return json.dumps(doc if doc is not None else churn_notebook(), indent=1).encode()


# --- the reader --------------------------------------------------------------------------------

def test_the_view_holds_every_cell_source_and_no_output():
    nb = parse_notebook(_nb_bytes())
    assert nb.language == "python"
    assert [c.number for c in nb.code_cells] == [2, 3, 4, 5, 6]
    assert nb.view.startswith("# Churn report\n")
    assert "def load(path):" in nb.view
    for marker in MARKERS[:4]:
        assert marker not in nb.view
    assert nb.widget_state_bytes > 0
    # view line -> (cell, line in cell) and back
    first = nb.cell(3).first_line
    assert nb.locate(first) == (3, 1) and nb.locate(first + 5) == (3, 6)
    assert nb.view_line(3, 6) == first + 5
    assert nb.locate(0) is None and nb.locate(10_000) is None


def test_outputs_are_read_as_text_without_images_or_widgets():
    nb = parse_notebook(_nb_bytes())
    texts = "\n".join(o.text for _, o in nb.outputs())
    assert STREAM_MARKER in texts and LEAKED_KEY in texts
    assert IMAGE_B64[:40] not in texts and "model_id" not in texts
    cols = [o.columns for c, o in nb.outputs() if c.number == 4 and o.columns]
    assert cols == [("customer_id", "email", "date_of_birth", "churned")]
    assert TABLE_VALUE not in cols[0]


@pytest.mark.parametrize(("meta", "language"), [
    ({}, "python"),
    ({"kernelspec": {"language": "R"}}, "r"),
    ({"language_info": {"name": "julia"}}, "julia"),
    ({"kernelspec": {"name": "x"}, "language_info": {"name": "python3"}}, "python"),
])
def test_kernel_language(meta, language):
    assert kernel_language(meta) == language


@pytest.mark.parametrize("data", [
    b'{"cells": [', b"[]", json.dumps(V3_NOTEBOOK).encode(),
    json.dumps({"nbformat": 4, "cells": [{"cell_type": "code", "source": 3}]}).encode(),
])
def test_malformed_and_v3_notebooks_are_refused(data):
    with pytest.raises(NotebookError):
        parse_notebook(data)


def test_table_headers_are_found_in_linear_time():
    hostile = "<thead>" + "<th " * 50_000  # never closes
    assert table_columns(hostile) == ()
    assert table_columns("<thead><tr><th>a&amp;b</th></tr></thead><tbody><th>v</th>") == ("a&b",)


@pytest.mark.parametrize(("args", "packages"), [
    (" lifelines==0.27.0", [("lifelines", "==0.27.0")]),
    (' -q "xgboost>=1.7" pandas', [("xgboost", ">=1.7"), ("pandas", None)]),
    (" -r requirements.txt -e . --index-url https://x/simple", []),
    (" requests[socks]>=2 > /dev/null 2>&1", [("requests", ">=2")]),
    (" git+https://user:pw@github.com/a/b.git {pkg} ./wheel.whl", []),
])
def test_pip_packages(args, packages):
    assert pip_packages(args) == packages


# --- inventory, split and metrics ---------------------------------------------------------------

@pytest.fixture
def nb_tool(engagement, tmp_path):
    src = notebook_repo(tmp_path / "churn")
    ingest_tool(engagement, "churn", str(src), "files")
    return engagement, "churn"


def _scan(eng, tool):
    ctx = build_context(eng, tool)
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase()]).run(ctx)
    return ctx


def test_each_code_cell_is_a_unit_in_the_kernel_language(nb_tool):
    ctx = _scan(*nb_tool)
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    units = [u for u in index.units if u.path == NB]
    assert sorted({u.cell for u in units}) == [2, 3, 4, 5, 6]
    assert {u.language for u in units} == {"python"}
    load = next(u for u in units if u.name == "load")
    assert load.cell == 3 and load.cell_lines() == (1, 6)
    view = load_notebook(ctx.source_root / NB).view_bytes
    for u in units:
        text = view[u.byte_start:u.byte_end].decode()
        assert not any(m in text for m in MARKERS[:4])
    metrics = {m.path: m for m in read_artifact(ctx.paths.metrics, Metrics).data.files}
    m = metrics[NB]
    assert m.metrics_method == "treesitter" and m.functions == 1
    assert (m.max_function_cell, m.max_function_start, m.max_function_end) == (3, 1, 6)
    census = {r.path: r for r in read_artifact(ctx.paths.census, Census).data.files}
    assert census[NB].lines < 40  # the cells' lines, not the JSON's thousands


def test_malformed_and_v3_notebooks_fall_back_to_text_and_are_noted(nb_tool):
    ctx = _scan(*nb_tool)
    census = read_artifact(ctx.paths.census, Census).data
    notes = "\n".join(census.notes)
    assert "broken.ipynb" in notes and "old/legacy.ipynb" in notes and "nbformat 3" in notes
    assert "read as text" in notes
    assert notebook_problem(ctx.source_root / "old" / "legacy.ipynb")
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    legacy = [u for u in index.units if u.path == "old/legacy.ipynb"]
    assert legacy and all(u.cell is None and u.language == "jupyter" for u in legacy)


def test_split_file_is_unchanged_for_other_files():
    units = split_file(b"def f():\n    return 1\n", "a.py", "python", 800, tool="t")
    assert units[0].cell is None and "cell" not in units[0].model_dump()


# --- scanners ---------------------------------------------------------------------------------

def _findings(ctx):
    return read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings


def test_secrets_are_found_in_sources_and_outputs_by_cell(nb_tool):
    ctx = _scan(*nb_tool)
    secrets = [f for f in _findings(ctx) if f.scanner == "secrets"]
    evidence = [e for f in secrets for e in f.evidence if e.path == NB]
    output = [e for e in evidence if "in cell output" in (e.note or "")]
    assert output and output[0].cell == 6 and output[0].line_start is None
    assert all(LEAKED_KEY not in (e.excerpt or "") for e in evidence)
    source = [e for e in evidence if e not in output]
    assert source and (source[0].cell, source[0].line_start) == (6, 1)


def test_hardcoded_infra_reads_outputs_and_says_so(nb_tool):
    ctx = _scan(*nb_tool)
    hosts = [e for f in _findings(ctx) if f.scanner == "hardcoded_infra" for e in f.evidence
             if e.path == NB and OUTPUT_HOST in (e.note or "")]
    assert hosts and all(e.cell == 6 and "in cell output" in e.note for e in hosts)


def test_notebook_committed_with_outputs_names_sensitive_columns_only(nb_tool):
    ctx = _scan(*nb_tool)
    found = [f for f in _findings(ctx) if f.title == "Notebook committed with outputs"]
    assert len(found) == 1
    f = found[0]
    text = json.dumps(f.model_dump(mode="json"))
    assert "email" in text and "date_of_birth" in text
    assert TABLE_VALUE not in text and "z.quux" not in text and STREAM_MARKER not in text
    ev = f.evidence[0]
    assert ev.path == NB and "5 outputs" in ev.note and "KB" in ev.note
    assert "cell 4" in ev.note and "widget state" in ev.note


def test_inline_installs_are_listed_as_undeclared_dependencies(nb_tool):
    ctx = _scan(*nb_tool)
    found = [f for f in _findings(ctx)
             if f.title == "Undeclared dependencies installed in notebooks"]
    assert len(found) == 1
    f = found[0]
    assert "lifelines" in f.summary and "xgboost" in f.summary
    assert "pandas" not in f.summary  # declared in requirements.txt
    assert [(e.cell, e.line_start) for e in f.evidence] == [(2, 1), (2, 2)]


def test_hygiene_cites_cells(tmp_path, engagement):
    doc = churn_notebook()
    doc["cells"][2]["source"] = ["x = 1\n", "# TODO: fix\n"] * 3
    write_notebook(tmp_path / "src" / NB, doc)
    ingest_tool(engagement, "t", str(tmp_path / "src"), "files")
    ctx = _scan(engagement, "t")
    todo = [f for f in _findings(ctx) if "TODO" in f.title]
    assert todo and todo[0].evidence[0].cell == 3 and todo[0].evidence[0].line_start == 2


# --- locations in documents and exports ----------------------------------------------------------

@pytest.mark.parametrize(("ev", "shown"), [
    (Evidence(path=NB, cell=3, line_start=2), "analysis.ipynb, cell 3, line 2"),
    (Evidence(path=NB, cell=3, line_start=2, line_end=4), "analysis.ipynb, cell 3, lines 2-4"),
    (Evidence(path=NB, cell=3), "analysis.ipynb, cell 3"),
    (Evidence(path="a.py", line_start=5), "a.py:5"),
    (Evidence(path="a.py", line_start=5, line_end=7), "a.py:5-7"),
    (Evidence(path="a.py"), "a.py"),
])
def test_evidence_location(ev, shown):
    assert evidence_location(ev) == shown


def test_cell_is_left_out_of_other_evidence():
    assert "cell" not in Evidence(path="a.py", line_start=1).model_dump()


# --- the full pipeline: nothing stored in a notebook reaches a model ---------------------------

def _verdict(req) -> str:
    return json.dumps({"verdict": "confirmed", "reason": "checked the lines"})


def test_no_output_image_or_widget_state_reaches_any_prompt(nb_tool):
    eng, tool = nb_tool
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
    assert any("def load(path):" in p for p in unit_prompts)
    assert any("cell 3" in p for p in unit_prompts)
    for marker in (*MARKERS, WIDGET_MARKER):
        assert not any(marker in p for p in prompts), marker
    assert stub.count("Verdict") >= 1  # verify read the cited cell lines

    findings = (ctx.paths.docs / "findings.md").read_text(encoding="utf-8")
    assert "analysis.ipynb, cell 3, line 1" in findings
    assert "Not analysed" in findings and "old/legacy.ipynb" in findings

    exported = load_findings(ctx.paths)
    text = csv_text(exported)
    rows = list(csv.DictReader(io.StringIO(text)))
    assert any(r["Path"] == NB and r["Lines"].startswith("cell ") for r in rows)
    assert "cell 3, line 1" in text
    sarif = json.dumps(sarif_documents(tool, exported))
    assert "analysis.ipynb, cell 3, line 1" in sarif

    # ask: grep reads cells, never outputs, and names the cell; a unit names its cell
    tools = AskTools(eng, build_index(eng))
    hits = tools.grep_source(r"def load", tool=tool)["matches"]
    assert hits == [{"path": NB, "cell": 3, "line": 1, "text": "def load(path):"}]
    assert tools.grep_source(STREAM_MARKER, tool=tool)["matches"] == []
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    load = next(u for u in index.units if u.name == "load")
    shown = tools.get_unit(load.id)
    assert shown["cell"] == 3 and shown["lines"] == [1, 6]
    assert unit_label(load) == "analysis.ipynb, cell 3, lines 1-6"
    assert tools.search_index("thing", tool=tool)["hits"]
    # the dry run after a full run: every notebook unit's extraction is kept
    from unvarnish.model.estimate import extracted_units
    assert {u.id for u in index.units if u.path == NB} <= extracted_units(ctx, index)


# --- the dry-run estimate ---------------------------------------------------------------------

def test_dry_run_estimate_counts_the_cells_not_the_outputs(nb_tool):
    from unvarnish.model.estimate import planned_units

    eng, tool = nb_tool
    ctx = build_context(eng, tool)
    index = planned_units(ctx, ["inventory", "split", "extract"])
    nb_tokens = sum(u.token_estimate for u in index.units if u.path == NB)
    raw = (Path(ctx.source_root) / NB).read_bytes()
    assert 0 < nb_tokens < estimate_tokens(raw) / 50


# --- module findings and verify excerpts --------------------------------------------------------

def test_module_findings_map_view_lines_to_cells():
    from unvarnish.phases.rollup_modules import cell_spans, to_module_findings
    from unvarnish.schemas.analysis import CandidateFinding

    nb = parse_notebook(_nb_bytes())
    units = notebook_units_of(nb)
    spans = cell_spans(units)
    assert [c for _, _, c in spans] == [2, 3, 4, 5, 6]
    first = nb.cell(3).first_line

    def cand(lo, hi):
        return CandidateFinding(category="reliability", severity="medium", title="t",
                                summary="s", impact="i", remediation="r", line_start=lo,
                                line_end=hi, confidence=0.5)

    found, dropped = to_module_findings([cand(first + 1, first + 8), cand(1, 1)], NB,
                                        nb.view.count("\n"), "t", "m", units)
    assert dropped == 1  # line 1 is the markdown cell
    ev = found[0].evidence[0]
    assert (ev.cell, ev.line_start, ev.line_end) == (3, 2, 6)


def notebook_units_of(nb):
    from unvarnish.analysis.split import notebook_units

    return notebook_units(nb, NB, 800, tool="t")


def test_verify_excerpt_reads_the_cited_cell(tmp_path):
    from unvarnish.phases.verify import cited_lines, evidence_excerpt

    write_notebook(tmp_path / NB)
    out = evidence_excerpt(tmp_path, Evidence(path=NB, cell=3, line_start=2, line_end=2))
    assert out.startswith("analysis.ipynb, cell 3 lines 1-")
    assert "df = pd.read_csv(path)" in out and STREAM_MARKER not in out
    whole = evidence_excerpt(tmp_path, Evidence(path=NB, cell=6))
    assert "whole cell cited" in whole
    assert cited_lines(tmp_path, Evidence(path=NB, cell=99, line_start=1)) is None
    assert cited_lines(tmp_path, Evidence(path="missing.py", line_start=1)) is None
    assert STREAM_MARKER not in "\n".join(cited_lines(tmp_path, Evidence(path=NB)))


def test_long_cells_split_without_crossing_cells():
    doc = churn_notebook()
    doc["cells"][2]["source"] = [f"def f{i}():\n    return {i}\n\n" for i in range(400)]
    nb = parse_notebook(_nb_bytes(doc))
    units = notebook_units_of(nb)
    long = [u for u in units if u.cell == 3]
    assert len(long) > 1 and all(u.kind.value == "group" for u in long)
    cell = nb.cell(3)
    assert all(cell.first_line <= u.line_start <= u.line_end < cell.first_line + cell.lines
               for u in long)


def test_unknown_kernel_without_grammar_is_still_one_unit_per_cell():
    nb = parse_notebook(_nb_bytes(churn_notebook(language="nosuchlang")))
    units = notebook_units_of(nb)
    assert {u.language for u in units} == {"nosuchlang"}
    assert sorted(u.cell for u in units) == [2, 3, 4, 5, 6]
