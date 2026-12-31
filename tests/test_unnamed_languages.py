"""UNVAR-280: code in a language the census had no name for (batch, VBScript, Visual Basic,
Razor, PowerShell modules, Perl ...) and server templates are read like any other source, and
a text file no phase reads is listed instead of being counted as analysed."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.analysis.languages import (
    DATA_EXTS,
    EXTENSION_MAP,
    NAMED_BY_EXTENSION,
    WINDOWED_LANGUAGES,
    Classification,
)
from unvarnish.analysis.treesitter import grammar_languages, pack_name
from unvarnish.artifacts import read_artifact
from unvarnish.cli import app
from unvarnish.engagement import Engagement
from unvarnish.model.estimate import estimate_extract, planned_units
from unvarnish.phases.base import PhaseStatus, build_context, is_fresh
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase, census_files
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.schemas.analysis import UnitsIndex
from unvarnish.schemas.inventory import Census, Metrics

runner = CliRunner()

SIX = {
    "nightly.bat": "@echo off\r\ncopy report.csv out.csv\r\n",
    "load.vbs": "Dim conn\nSet conn = CreateObject(\"ADODB.Connection\")\n",
    "Billing.vb": "Module Billing\n  Sub Main()\n  End Sub\nEnd Module\n",
    "Views/Index.cshtml": "@model Order\n<h1>@Model.Id</h1>\n",
    "Tools.psm1": "function Get-Order { param($Id) return $Id }\n",
    "report.pl": "use strict;\nsub total { return 1; }\nprint total();\n",
}
LANGUAGES = {"nightly.bat": "batch", "load.vbs": "vbscript", "Billing.vb": "visual_basic",
             "Views/Index.cshtml": "razor", "Tools.psm1": "powershell", "report.pl": "perl"}


def _pile(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root


def _split(engagement: Engagement, root: Path, name: str = "t"):
    ingest_tool(engagement, name, str(root), "files")
    ctx = build_context(engagement, name)
    assert InventoryPhase().run(ctx).status == PhaseStatus.ok
    assert SplitPhase().run(ctx).status == PhaseStatus.ok
    return ctx, read_artifact(ctx.paths.units_index, UnitsIndex).data


def _findings_doc(engagement: Engagement, name: str = "t") -> str:
    r = runner.invoke(app, ["run", "--no-model", "-e", str(engagement.root)])
    assert r.exit_code == 0, r.output
    return (engagement.root / "tools" / name / "docs" / "findings.md").read_text(
        encoding="utf-8")


def test_each_language_is_source_with_units(engagement: Engagement, tmp_path: Path):
    ctx, index = _split(engagement, _pile(tmp_path / "t", SIX))
    census = read_artifact(ctx.paths.census, Census).data
    assert {f.path: f.language for f in census.files} == LANGUAGES
    assert {f.classification for f in census.files} == {Classification.source}
    methods = {p: {u.split_method for u in index.units if u.path == p} for p in SIX}
    assert all(methods.values())  # at least one unit each
    for path, language in LANGUAGES.items():
        if language in WINDOWED_LANGUAGES:
            assert methods[path] == {"windowed"}, path
    metrics = {m.path: m for m in read_artifact(ctx.paths.metrics, Metrics).data.files}
    assert metrics["nightly.bat"].metrics_method == "lines"
    assert all(census.languages[lang] > 0 for lang in LANGUAGES.values())


@pytest.mark.parametrize("name", ["index.html.erb", "page.ejs", "config.yaml.j2", "mail.hbs",
                                  "base.html.twig"])
def test_server_templates_are_read_the_same_way(engagement: Engagement, tmp_path: Path,
                                                name: str):
    _, index = _split(engagement, _pile(tmp_path / "t", {name: "<p>{{ user.name }}</p>\n"}))
    assert [(u.path, u.split_method) for u in index.units] == [(name, "windowed")]


def test_a_data_file_never_becomes_a_unit(engagement: Engagement, tmp_path: Path):
    files = {f"rows{ext}": "id,email\n1,x\n" for ext in sorted(DATA_EXTS)}
    _, index = _split(engagement, _pile(tmp_path / "t", files | {"run.bat": "echo hi\n"}))
    assert {u.path for u in index.units} == {"run.bat"}
    assert not DATA_EXTS & set(NAMED_BY_EXTENSION)


def test_no_new_grammar_is_wired_in():
    """A windowed language has no grammar to fetch; the others were already named."""
    named = set(NAMED_BY_EXTENSION.values()) - WINDOWED_LANGUAGES
    assert {pack_name(lang) for lang in named} <= set(grammar_languages())
    assert not {pack_name(lang) for lang in WINDOWED_LANGUAGES} & set(grammar_languages())
    assert not set(EXTENSION_MAP) & set(NAMED_BY_EXTENSION)


def test_the_languages_row_says_which_were_measured_by_lines(engagement: Engagement,
                                                             tmp_path: Path):
    ingest_tool(engagement, "t", str(_pile(tmp_path / "t", SIX)), "files")
    doc = _findings_doc(engagement)
    row = next(ln for ln in doc.splitlines() if ln.startswith("| Languages (source lines) |"))
    cells = row.split("|")[2].split(";")
    marked = {c.split()[0]: "(lines only)" in c for c in cells}
    assert marked == {lang: lang in WINDOWED_LANGUAGES for lang in LANGUAGES.values()}
    assert "| Files analysed / total | 6 / 6 |" in doc
    assert "| Source lines | 14 |" in doc
    assert "Text files no scanner or model analysed" not in doc


def test_a_text_file_no_phase_reads_is_listed_and_not_counted(engagement: Engagement,
                                                              tmp_path: Path):
    files = {"app.py": "x = 1\n", "a.weird": "one\n", "b.weird": "two\n", "Procfile": "web: x\n",
             "rows.csv": "id,total\n1,2\n", "tests/fixture.csv": "id\n1\n",
             "docs/table.csv": "id\n1\n"}
    ingest_tool(engagement, "t", str(_pile(tmp_path / "t", files)), "files")
    doc = _findings_doc(engagement)
    assert "| Files analysed / total | 1 / 7 |" in doc
    section = doc.split("## Not analysed", 1)[1]
    assert "- `.weird`: 2 files, e.g. `a.weird`, `b.weird`" in section
    assert "- `.csv`: 3 files, e.g. " in section
    assert "- no extension: 1 file, e.g. `Procfile`" in section


def test_the_comparison_counts_the_same_files(engagement: Engagement, tmp_path: Path):
    files = {"app.py": "x = 1\n", "a.weird": "one\n", "rows.csv": "id\n1\n"}
    ingest_tool(engagement, "t", str(_pile(tmp_path / "t", files)), "files")
    _findings_doc(engagement)
    r = runner.invoke(app, ["compare", "--no-model", "-e", str(engagement.root)])
    assert r.exit_code == 0, r.output
    data = json.loads((engagement.root / "comparison" / "comparison.json")
                      .read_text(encoding="utf-8"))["data"]
    assert [row["files_analysed"] for row in data["risk_table"]] == [1]


def test_the_dry_run_estimate_includes_the_new_units(engagement: Engagement, tmp_path: Path):
    root = _pile(tmp_path / "t", {"run.bat": "echo hi\n" * 500, "rows.csv": "id\n1\n"})
    ingest_tool(engagement, "t", str(root), "files")
    index = planned_units(build_context(engagement, "t"), ["inventory", "split"])
    assert [u.path for u in index.units] == ["run.bat"]
    assert estimate_extract(index).input_tokens > 1000


@pytest.mark.parametrize("name", ["Index.cshtml", "nightly.bat", "Orders.cs"])
def test_hardcoded_infra_reports_a_host(engagement: Engagement, tmp_path: Path, name: str):
    text = 'var h = "orders-db.corp.internal";\n' if name != "nightly.bat" else \
        "ping orders-db.corp.internal\n"
    ctx, _ = _split(engagement, _pile(tmp_path / "t", {name: text}))
    assert GitPhase().run(ctx).status == PhaseStatus.ok
    assert ScanPhase().run(ctx).status == PhaseStatus.ok
    found = json.loads(ctx.paths.scanner_findings.read_text(encoding="utf-8"))["data"]["findings"]
    host = next(f for f in found if f["title"] == "Hardcoded internal hostnames")
    assert [(e["path"], e["line_start"]) for e in host["evidence"]] == [(name, 1)]


def test_a_url_path_in_a_server_template_is_not_a_file_path(engagement: Engagement,
                                                            tmp_path: Path):
    """As in HTML and JavaScript: `/data/orders` in markup is a route."""
    files = {"Index.cshtml": '<a href="/data/orders/list">x</a>\n',
             "page.ejs": '<a href="/data/orders/list">x</a>\n'}
    ctx, _ = _split(engagement, _pile(tmp_path / "t", files))
    assert GitPhase().run(ctx).status == PhaseStatus.ok
    assert ScanPhase().run(ctx).status == PhaseStatus.ok
    found = json.loads(ctx.paths.scanner_findings.read_text(encoding="utf-8"))["data"]["findings"]
    assert "Hardcoded absolute file paths" not in {f["title"] for f in found}


def test_only_a_tool_with_such_files_is_read_again(engagement: Engagement, tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch):
    from unvarnish.phases import inventory

    batch, _ = _split(engagement, _pile(tmp_path / "a", {"run.bat": "echo hi\n"}), "a")
    plain, _ = _split(engagement, _pile(tmp_path / "b", {"app.py": "x = 1\n"}), "b")
    phase = InventoryPhase()
    assert is_fresh(phase, batch) and is_fresh(phase, plain)
    monkeypatch.setattr(inventory, "NAMED_LANGUAGES", "before")
    assert not is_fresh(phase, batch) and is_fresh(phase, plain)


def test_every_extension_is_named(tmp_path: Path):
    for ext in NAMED_BY_EXTENSION:
        (tmp_path / f"f{ext}").write_text("x\n", encoding="utf-8")
    records = census_files(tmp_path)
    assert len(records) == len(NAMED_BY_EXTENSION)
    assert all(r.classification == Classification.source and r.language for r in records)
