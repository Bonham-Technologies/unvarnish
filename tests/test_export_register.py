"""`unvarnish export --format register`: one row per tool as CSV and JSON (UNVAR-257)."""

import csv
import io
import json
import shutil
from datetime import UTC, datetime

import pytest
from typer.testing import CliRunner

from tests.test_brief import _change_source, _fresh_pair
from tests.test_compare_phase import _compare_stub, _two_tools
from unvarnish.artifacts import read_artifact, write_artifact
from unvarnish.cli import app, complete_format
from unvarnish.config import EngagementConfig, ToolBusinessContext
from unvarnish.engagement import Engagement
from unvarnish.export import exporter as exporter_module
from unvarnish.export.exporter import FORMATS, export_engagement
from unvarnish.export.register import (
    CSV_COLUMNS,
    RegisterRow,
    register_csv,
    register_json,
    register_rows,
)
from unvarnish.phases.compare import load_tool_inputs, run_comparison
from unvarnish.phases.ingest import ingest_tool, load_tool_meta
from unvarnish.render.brief import build_brief_context
from unvarnish.schemas.analysis import ExtractState, FailureRecord, Failures
from unvarnish.schemas.comparison import Comparison
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.rollup import ModulesIndex
from unvarnish.schemas.scan import ScannerFindings, SkippedScanner
from unvarnish.schemas.sensitive_data import DataColumn, DataFile, SensitiveData
from unvarnish.schemas.verify import ModelFindings

runner = CliRunner()
# Built at runtime so no secret-shaped literal sits in the repository.
TOKEN = "ghp_" + "k3Jx8QvR2mZt7LwYb5Nc9HdFs1GpUa4EiKo0"
PASSWORD = "hunter" + "2-tr0ub4dor"


@pytest.fixture(scope="module")
def analysed(tmp_path_factory, synthetic_repo):
    """alpha analysed with a model, beta by the scanners alone, both compared: once."""
    eng = Engagement.create(tmp_path_factory.mktemp("register") / "acme", client="Acme",
                            consultant="Bonham Technologies")
    stub = _compare_stub()
    _two_tools(eng, synthetic_repo, stub, model_for=("alpha",))
    run_comparison(eng, backend=stub)
    return eng.root


@pytest.fixture
def pair(analysed, tmp_path):
    """A copy of the analysed engagement for one test to change."""
    return Engagement.load(shutil.copytree(analysed, tmp_path / "acme", symlinks=True))


def _configure(eng, **over):
    eng.config = EngagementConfig.model_validate({**eng.config.model_dump(), **over})
    eng.save_config()


def _export(eng, tools=None, formats=("register",), **kw):
    return export_engagement(eng, formats=list(formats), docs=kw.pop("docs", None), tools=tools,
                             template=None, **kw)


def _files(eng, report) -> tuple[list[dict], dict]:
    paths = {i.path.rsplit(".", 1)[1]: eng.root / i.path for i in report.ok
             if i.doc == "register"}
    assert set(paths) == {"csv", "json"}
    text = paths["csv"].read_text(encoding="utf-8")
    return (list(csv.DictReader(io.StringIO(text))),
            json.loads(paths["json"].read_text(encoding="utf-8")))


# --- criteria 1 and 2: the two files, a row per tool, the columns --------------------------

def test_the_register_is_a_csv_and_a_json_with_one_row_per_tool(pair, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the register needs neither pandoc nor a model")

    monkeypatch.setattr(exporter_module, "run_pandoc", refuse)
    monkeypatch.setattr(exporter_module, "check_toolchain", refuse)
    monkeypatch.setattr("unvarnish.phases.compare.resolve_backend", refuse)
    monkeypatch.setattr("unvarnish.phases.compare.call_structured", refuse)
    report = _export(pair, timestamp="T")
    assert [(i.doc, i.tool, i.fmt, i.status, i.path) for i in report.items] == [
        ("register", "engagement", "register", "ok", "exports/register-engagement-T.csv"),
        ("register", "engagement", "register", "ok", "exports/register-engagement-T.json")]
    rows, doc = _files(pair, report)
    assert [r["Tool"] for r in rows] == ["alpha", "beta"] == [t["tool"] for t in doc["tools"]]
    assert tuple(rows[0]) == CSV_COLUMNS
    assert doc["client"] == pair.config.client and doc["unvarnish_version"]


def test_the_columns_are_the_contract():
    """An import maps these by name or position: append, never rename or reorder."""
    assert CSV_COLUMNS == (
        "Tool", "Origin", "Commit", "ReviewDate", "ModelAnalysed", "Owner", "Team", "Users",
        "Criticality", "Status", "MainLanguages", "SourceLines", "CandidateVerdict",
        "FindingsCritical", "FindingsHigh", "FindingsMedium", "FindingsLow", "FindingsInfo",
        "EffortS", "EffortM", "EffortL", "EffortXL", "EffortNotEstimated",
        "SecretsInTree", "SecretsInHistory", "EndOfLife", "KnownExploited", "AIProviders",
        "SensitiveData", "BusFactor", "ReviewedShare", "TestsPresent")
    assert tuple(RegisterRow.model_fields) == (
        "tool", "origin", "commit", "review_date", "model_analysed", "owner", "team", "users",
        "criticality", "status", "main_languages", "source_lines", "candidate_verdict",
        "merge_into", "findings_by_severity", "findings_by_effort", "secrets_in_tree",
        "secrets_in_history", "end_of_life", "known_exploited", "ai_providers",
        "sensitive_data", "bus_factor", "reviewed_share", "tests_present")
    assert len(next(csv.reader(io.StringIO(register_csv([])))) ) == len(CSV_COLUMNS)


def test_every_number_is_the_brief_s_and_the_comparison_s(pair):
    rows, doc = _files(pair, _export(pair))
    inputs = [load_tool_inputs(pair, t) for t in ("alpha", "beta")]
    brief = build_brief_context(pair, inputs, [])["rows"]
    risk = read_artifact(pair.comparison_file, Comparison).data
    for row, item, b, r, v in zip(rows, doc["tools"], brief, risk.risk_table, risk.verdicts,
                                  strict=True):
        assert item["findings_by_severity"] == b["by_severity"]
        assert sum(item["findings_by_severity"].values()) == b["total"] > 0
        bands = {**b["effort"], "not_estimated": b["effort"]["none"]}
        del bands["none"]
        assert item["findings_by_effort"] == bands
        assert (item["secrets_in_tree"], item["secrets_in_history"]) == (
            b["secrets_current"], b["secrets_history"])
        assert item["source_lines"] == r.source_lines > 0
        assert item["bus_factor"] == r.bus_factor and item["tests_present"] == r.tests_present
        assert item["candidate_verdict"] == (v.verdict or "not enough evidence")
        for s in Severity:
            assert row[f"Findings{s.value.capitalize()}"] == str(b["by_severity"][s.value])
        assert row["SecretsInHistory"] == str(b["secrets_history"])
    alpha, beta = rows
    assert (alpha["ModelAnalysed"], beta["ModelAnalysed"]) == ("yes", "no")
    meta = load_tool_meta(pair.tool_paths("alpha"))
    assert alpha["Commit"] == meta.commit and len(meta.commit) == 40
    assert alpha["Origin"] == meta.origin
    assert "python" in alpha["MainLanguages"].split("; ")
    assert alpha["ReviewDate"] == datetime.now(UTC).date().isoformat()


def test_a_merge_verdict_names_the_tool_to_merge_into(pair):
    art = read_artifact(pair.comparison_file, Comparison)
    art.data.verdicts[1].verdict, art.data.verdicts[1].merge_into = "merge", "alpha"
    write_artifact(pair.comparison_file, art.data, produced_by="compare", inputs_hash="x")
    rows, doc = _files(pair, _export(pair))
    assert rows[1]["CandidateVerdict"] == "merge into alpha"
    assert (doc["tools"][1]["candidate_verdict"], doc["tools"][1]["merge_into"]) == (
        "merge", "alpha")


def test_a_measure_nobody_took_is_never_a_zero(pair):
    """End of life and known exploits need data bundles the tests don't have."""
    rows, doc = _files(pair, _export(pair))
    assert doc["tools"][0]["end_of_life"] is None and rows[0]["EndOfLife"] == "not checked"
    assert doc["tools"][0]["known_exploited"] is None
    pair.tool_paths("alpha").ai_usage.unlink(missing_ok=True)
    pair.tool_paths("alpha").sensitive_data.unlink(missing_ok=True)
    pair.comparison_file.unlink()
    rows, doc = _files(pair, _export(pair))
    assert (rows[0]["AIProviders"], rows[0]["SensitiveData"], rows[0]["CandidateVerdict"]) == (
        "not checked", "not checked", "not compared")
    assert doc["tools"][0]["ai_providers"] is None
    assert doc["tools"][1]["ai_providers"] == [] and rows[1]["AIProviders"] == "none"


def test_a_failed_scanner_or_no_git_history_is_not_checked(pair):
    """`scanners_run` names a scanner that failed as well, so its 0 is no measure."""
    p = pair.tool_paths("alpha")
    scan = read_artifact(p.scanner_findings, ScannerFindings).data
    assert "secrets" in scan.scanners_run
    scan.skipped = [SkippedScanner(name="secrets", error="boom")]
    write_artifact(p.scanner_findings, scan, produced_by="scan", inputs_hash="x")
    write_artifact(pair.tool_paths("beta").git,
                   GitStats(tool="beta", available=False, reason="not a git repository"),
                   produced_by="git", inputs_hash="x")
    rows, doc = _files(pair, _export(pair))
    assert (rows[0]["SecretsInTree"], rows[0]["SecretsInHistory"]) == ("not checked",) * 2
    assert rows[1]["SecretsInTree"].isdigit() and rows[1]["SecretsInHistory"] == "not checked"
    assert doc["tools"][0]["secrets_in_tree"] is None


def test_a_committed_data_file_s_headers_count_as_sensitive_data(pair):
    write_artifact(pair.tool_paths("alpha").sensitive_data, SensitiveData(
        tool="alpha", classes={"contact": "Contact details", "health": "Health"},
        data_files=[DataFile(path="patients.csv", kind="csv", header=True, matches=[
            DataColumn(data_class="health", matched="diagnosis")])]),
        produced_by="scan", inputs_hash="x")
    assert _files(pair, _export(pair))[0][0]["SensitiveData"] == "Health"


# --- criterion 3: the business context and the triage --------------------------------------

def test_unset_context_reads_not_recorded_and_set_context_is_there(pair):
    rows, doc = _files(pair, _export(pair))
    for key in ("Owner", "Team", "Users", "Criticality", "Status"):
        assert rows[0][key] == "not recorded" == doc["tools"][0][key.lower()]
    _configure(pair, context={"alpha": {"owner": "Dana Smith", "users": "10-50",
                                        "criticality": "high"},
                              "beta": {"team": "Finance", "users": 1200, "status": "pilot"}})
    rows, doc = _files(pair, _export(pair))
    assert [rows[0][k] for k in ("Owner", "Team", "Users", "Criticality", "Status")] == [
        "Dana Smith", "not recorded", "10 to 50", "high", "not recorded"]  # 10-50 is a date
    assert [rows[1][k] for k in ("Owner", "Team", "Users", "Criticality", "Status")] == [
        "not recorded", "Finance", "1200", "not recorded", "pilot"]
    assert (doc["tools"][0]["users"], doc["tools"][1]["users"]) == ("10-50", 1200)


def test_findings_dismissed_in_triage_are_left_out(pair):
    before = _files(pair, _export(pair))[1]["tools"][1]
    scan = read_artifact(pair.tool_paths("beta").scanner_findings, ScannerFindings).data
    gone = next(f for f in scan.findings if f.severity == Severity.high)
    _configure(pair, consultant="Rae", triage={"findings": {
        gone.id: {"status": "false_positive", "reason": "a sample value"}}})
    after = _files(pair, _export(pair))[1]["tools"][1]
    assert after["findings_by_severity"]["high"] == (
        before["findings_by_severity"]["high"] - 1)


# --- criterion 4: redaction and formula cells ----------------------------------------------

def _set_origin(eng, tool: str, origin: str) -> None:
    path = eng.tool_paths(tool).meta_file
    text = path.read_text(encoding="utf-8")
    old = load_tool_meta(eng.tool_paths(tool)).origin
    assert old in text
    path.write_text(text.replace(old, origin), encoding="utf-8")


def test_no_credential_reaches_either_file(pair):
    _set_origin(pair, "alpha", f"https://svc:{PASSWORD}@git.example.com/acme/alpha.git")
    _set_origin(pair, "beta", f"https://{TOKEN}@github.com/acme/beta.git")
    _configure(pair, client=f"Acme {TOKEN}",
               context={"alpha": {"owner": f"Dana, token {TOKEN}", "team": f"{TOKEN}"}})
    report = _export(pair)
    for item in report.ok:
        text = (pair.root / item.path).read_text(encoding="utf-8")
        assert PASSWORD not in text and TOKEN not in text
        assert "git.example.com/acme/alpha.git" in text  # the rest of the origin stays


def test_the_notes_on_unreadable_artifacts_quote_nothing_from_them(pair):
    """A validation error quotes its input, cut short, where no redactor recognises it."""
    bad = json.dumps({"meta": TOKEN, "data": TOKEN})
    pair.comparison_file.write_text(bad, encoding="utf-8")
    for path in (pair.tool_paths("alpha").sensitive_data, pair.tool_paths("alpha").ai_usage,
                 pair.tool_paths("beta").census):
        path.write_text(bad, encoding="utf-8")
    detail = _export(pair).items[0].detail
    assert TOKEN[:12] not in detail and TOKEN[-8:] not in detail
    for name in ("comparison.json", "sensitive-data.json", "ai-usage.json", "Census"):
        assert name in detail


@pytest.mark.parametrize("start", ["=", "+", "-", "@"])
def test_a_cell_that_starts_a_formula_is_neutralised(pair, start):
    payload = f'{start}HYPERLINK("http://x.example","open")'
    _configure(pair, context={"alpha": {"owner": payload, "team": payload}})
    rows, doc = _files(pair, _export(pair))
    assert rows[0]["Owner"] == f"'{payload}" == rows[0]["Team"]
    assert doc["tools"][0]["owner"] == payload  # JSON is data: nothing evaluates it
    every = RegisterRow(tool=payload, origin=payload, commit=payload, candidate_verdict=payload,
                        main_languages=[payload], ai_providers=[payload],
                        sensitive_data=[payload], status=payload, criticality=payload,
                        users=payload, owner=payload, team=payload, review_date=payload)
    cells = list(csv.reader(io.StringIO(register_csv([every]))))[1]
    assert not [c for c in cells if c.startswith(("=", "+", "-", "@"))]


# --- criterion 5: a stale comparison -------------------------------------------------------

def test_a_stale_comparison_warns_as_for_the_brief(tmp_path, synthetic_repo, fake_llm):
    eng, repo = _fresh_pair(tmp_path, synthetic_repo, fake_llm)
    args = ["export", "--format", "register", "-e", str(eng.root)]
    fresh = runner.invoke(app, args)
    assert fresh.exit_code == 0 and "out of date" not in fresh.output, fresh.output
    _change_source(eng, repo)
    assert runner.invoke(app, ["run", "-e", str(eng.root)]).exit_code == 0
    stale = runner.invoke(app, args)
    assert stale.exit_code == 0, stale.output
    said = " ".join(stale.output.split())
    assert said.count("the comparison is out of date") == 1 and "unvarnish compare" in said
    # even without its Markdown, which the register does not read
    eng.comparison_doc.unlink()
    assert "the comparison is out of date" in " ".join(runner.invoke(app, args).output.split())


def test_the_stale_warning_is_given_once_and_a_failing_check_never_fails_it(pair, monkeypatch):
    monkeypatch.setattr(exporter_module, "stale_comparison_docs",
                        lambda eng: ["comparison", "brief"])
    report = _export(pair)
    assert [w for w in report.warnings if "out of date" in w] == [
        exporter_module.stale_comparison_warning(["comparison"])]

    def broken(eng):
        raise ValueError("unreadable artifact")

    monkeypatch.setattr(exporter_module, "stale_comparison_docs", broken)
    report = _export(pair)
    assert len(report.ok) == 2 and report.warnings == []


# --- criterion 6: opt-in, and the edges ----------------------------------------------------

def test_all_and_the_default_leave_the_register_out(pair, monkeypatch):
    seen = {}

    def spy(eng, *, formats, **kw):
        seen["formats"] = formats
        raise ValueError("stop here")

    monkeypatch.setattr("unvarnish.cli.export_engagement", spy)
    for args, want in (([], list(FORMATS)), (["--format", "all"], list(FORMATS)),
                       (["--format", "all", "--format", "register"], [*FORMATS, "register"])):
        assert runner.invoke(app, ["export", *args, "-e", str(pair.root)]).exit_code == 2
        assert seen["formats"] == want
    assert complete_format("reg") == ["register"]


def test_a_tool_never_run_is_listed_without_measures(pair, synthetic_repo):
    ingest_tool(pair, "gamma", str(synthetic_repo), "repo")
    _configure(pair, context={"gamma": {"owner": "Lee"}})
    report = _export(pair)
    assert "not analysed" in report.items[0].detail and "gamma" in report.items[0].detail
    rows, doc = _files(pair, report)
    gamma = rows[2]
    assert (gamma["Tool"], gamma["Owner"], gamma["ReviewDate"], gamma["FindingsCritical"],
            gamma["SourceLines"], gamma["TestsPresent"], gamma["CandidateVerdict"]) == (
        "gamma", "Lee", "not reviewed", "not checked", "not checked", "not checked",
        "not compared")
    assert doc["tools"][2]["findings_by_severity"] is None


def test_named_tools_limit_the_rows_and_doc_does_not_matter(pair):
    rows, _ = _files(pair, _export(pair, tools=["beta"], docs=["architecture"]))
    assert [r["Tool"] for r in rows] == ["beta"]


def test_nothing_analysed_is_skipped_and_the_command_says_so(engagement, synthetic_repo):
    ingest_tool(engagement, "alpha", str(synthetic_repo), "repo")
    out = runner.invoke(app, ["export", "--format", "register", "-e", str(engagement.root)])
    assert out.exit_code == 1 and "Nothing to export" in out.output
    assert list(engagement.exports_dir.iterdir()) == []


def test_unreadable_artifacts_cost_their_cells_and_are_named(pair):
    pair.tool_paths("alpha").sensitive_data.write_text("{", encoding="utf-8")
    pair.comparison_file.write_text("{", encoding="utf-8")
    report = _export(pair)
    rows, _ = _files(pair, report)
    assert rows[0]["SensitiveData"] == "not checked"
    assert rows[0]["CandidateVerdict"] == "not compared"
    detail = report.items[0].detail
    assert "alpha: sensitive-data.json unreadable" in detail
    assert "comparison.json unreadable" in detail
    assert report.items[1].detail == ""  # said once


def test_one_unreadable_tool_keeps_its_row_and_the_others_their_numbers(pair):
    pair.tool_paths("alpha").census.write_text("{", encoding="utf-8")
    report = _export(pair)
    rows, _ = _files(pair, report)
    assert rows[0]["FindingsHigh"] == "not checked" != rows[1]["FindingsHigh"]
    assert "alpha: its artifacts are unreadable" in report.items[0].detail


@pytest.mark.parametrize("name, model, change", [
    ("extract_state", ExtractState, {"units_failed": 1}),
    ("extract_state", ExtractState, {"backend_unreachable": True}),
    ("modules_index", ModulesIndex, {"stopped_for_budget": True}),
    ("model_findings", ModelFindings, {"stopped_for_budget": True}),
    ("model_findings", ModelFindings, {}),  # the model server went away during verification
])
def test_an_analysis_that_stopped_does_not_read_as_complete(pair, name, model, change):
    """As the phases write a stop or a failure, with no inputs hash; the older tool model and
    findings are still there."""
    assert _files(pair, _export(pair))[0][0]["ModelAnalysed"] == "yes"
    path = getattr(pair.tool_paths("alpha"), name)
    art = read_artifact(path, model)
    write_artifact(path, art.data.model_copy(update=change), produced_by=art.meta.produced_by,
                   inputs_hash="")
    shutil.rmtree(pair.exports_dir)
    assert _files(pair, _export(pair))[0][0]["ModelAnalysed"] == "no"


def test_a_tool_model_older_than_its_modules_is_not_complete(pair):
    """A budget stop before the tool rollup writes nothing: only the older model shows it."""
    path = pair.tool_paths("alpha").modules_index
    art = read_artifact(path, ModulesIndex)
    write_artifact(path, art.data.model_copy(update={"skipped": ["later.py"]}),
                   produced_by=art.meta.produced_by, inputs_hash=art.meta.inputs_hash)
    assert _files(pair, _export(pair))[0][0]["ModelAnalysed"] == "no"


@pytest.mark.parametrize("phase, said", [
    ("rollup_modules", "no"), ("verify", "no"), ("render", "yes")])
def test_a_failed_request_of_an_analysis_phase_is_not_complete(pair, phase, said):
    """A verification that failed leaves its finding in the counts with no ruling; the prose of
    a document changes no number."""
    write_artifact(pair.tool_paths("alpha").failures,
                   Failures(tool="alpha", items=[FailureRecord(phase=phase, error="refused")]),
                   produced_by=phase, inputs_hash="")
    assert _files(pair, _export(pair))[0][0]["ModelAnalysed"] == said


def test_secrets_are_not_checked_when_the_scanner_is_not_in_the_scan(pair):
    path = pair.tool_paths("alpha").scanner_findings
    scan = read_artifact(path, ScannerFindings).data
    scan.scanners_run = [s for s in scan.scanners_run if s != "secrets"]
    write_artifact(path, scan, produced_by="scan", inputs_hash="x")
    row = _files(pair, _export(pair))[0][0]
    assert row["SecretsInTree"] == row["SecretsInHistory"] == "not checked"


def test_an_unreadable_failures_file_is_named_and_not_complete(pair):
    pair.tool_paths("alpha").failures.write_text("{", encoding="utf-8")
    report = _export(pair)
    assert _files(pair, report)[0][0]["ModelAnalysed"] == "no"
    assert "alpha: model analysis not confirmed" in report.items[0].detail


def test_a_failure_leaves_no_half_written_register(pair, monkeypatch):
    def broken(*a, **k):
        raise ValueError("disk full")

    monkeypatch.setattr(exporter_module, "register_json", broken)
    report = _export(pair)
    assert [(i.status, i.detail) for i in report.items] == [("failed", "disk full")]
    assert list(pair.exports_dir.iterdir()) == []


def test_the_command_writes_both_and_a_template_is_refused(pair):
    out = runner.invoke(app, ["export", "--format", "register", "-e", str(pair.root)])
    assert out.exit_code == 0 and "2 files written" in out.output, out.output
    style = pair.root / "x.css"
    style.write_text("p{}", encoding="utf-8")
    out = runner.invoke(app, ["export", "--format", "register", "--template", str(style),
                              "-e", str(pair.root)])
    assert out.exit_code == 2 and "register" in out.output
    out = runner.invoke(app, ["export", "--format", "xlsx", "-e", str(pair.root)])
    assert out.exit_code == 2 and "register" in out.output


def test_rows_and_json_are_stable(pair):
    rows, notes = register_rows(pair, ["alpha", "beta"])
    at = datetime(2026, 12, 25, tzinfo=UTC)
    assert notes == [] and register_json(rows, client="Acme", at=at) == register_json(
        register_rows(pair, ["alpha", "beta"])[0], client="Acme", at=at)
    assert ToolBusinessContext.model_fields.keys() - {"notes"} == {
        "owner", "team", "users", "criticality", "status"}
