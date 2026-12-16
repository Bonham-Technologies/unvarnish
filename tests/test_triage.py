"""The reviewer's triage of findings (UNVAR-132): dismissals, severity overrides and
reviewer-added findings, kept in engagement.yaml and applied at render and export time."""

from __future__ import annotations

import csv
import json
import logging

import pytest
import yaml
from typer.testing import CliRunner

from tests.test_compare_phase import _compare_stub, _two_tools
from tests.test_export_sarif_csv import SCHEMA, schema_errors
from tests.test_render_documents import _phases, _stub
from unvarnish.analysis.delta import compute_delta
from unvarnish.analysis.grouping import group_root_causes
from unvarnish.analysis.triage import same_severity_warnings, triage_findings, triage_warnings
from unvarnish.artifacts import read_artifact, write_artifact
from unvarnish.cli import app
from unvarnish.config import ConfigError, EngagementConfig, TriageConfig, load_config
from unvarnish.export.exporter import export_engagement
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.compare import load_tool_inputs, run_comparison
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.schemas.comparison import Comparison
from unvarnish.schemas.delta import BaselineInfo, BaselineSnapshot
from unvarnish.schemas.finding import Evidence, Finding, Severity, Source
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.verify import ModelFindings

cli = CliRunner()


LABEL = "Credential-like values (secrets scanner; current / history only)"


def _f(title: str, path: str, line: int | None, *, severity: str = "medium",
       source: str = "scanner", tool: str = "t") -> Finding:
    return Finding(tool=tool, category="security", severity=severity, title=title,
                   summary="s", impact="i", remediation="r", source=source,
                   evidence=[Evidence(path=path, line_start=line)])


def _triage(**data) -> TriageConfig:
    return TriageConfig.model_validate(data)


def _config(tmp_path, triage: dict, **extra):
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump({"consultant": "Bonham Technologies", **extra,
                                    "triage": triage}), encoding="utf-8")
    return path


def _scanner_only(engagement, synthetic_repo, tool: str = "alpha"):
    ingest_tool(engagement, tool, str(synthetic_repo), "repo")
    ctx = build_context(engagement, tool, budget=BudgetTracker(None))
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), results
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    return ctx, scan


def _rerender(ctx):
    return PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)


def _secret(scan: list[Finding]) -> Finding:
    """The synthetic repo's leaked AWS key, a high finding."""
    return next(f for f in scan if f.scanner == "secrets" and "AWS" in f.title)


# --- configuration ---------------------------------------------------------------------------

def test_triage_config_shape(tmp_path):
    cfg = load_config(_config(tmp_path, {
        "reviewer": "J. Reviewer",
        "findings": {
            "aaaaaaaaaaaaaaaa": {"status": "false_positive", "reason": "A published test key."},
            "bbbbbbbbbbbbbbbb": {"severity": "low", "reason": "Behind the VPN.", "by": "K. Lead"},
        },
        "added": [{"tool": "alpha", "title": "Shared admin password", "severity": "high",
                   "summary": "Everyone logs in as admin.", "note": "interview, 2026-11-30"},
                  {"tool": "alpha", "title": "No backups", "severity": "medium",
                   "summary": "Nothing restores the database.",
                   "evidence": ["ops/cron.sh:12", "ops/backup.sh:3-9", "README.md"]}],
    }))
    t = cfg.triage
    assert t.findings["aaaaaaaaaaaaaaaa"].status == "false_positive"
    assert t.findings["bbbbbbbbbbbbbbbb"].severity == Severity.low
    assert [a.title for a in t.added] == ["Shared admin password", "No backups"]
    assert not t.is_empty() and TriageConfig().is_empty()


@pytest.mark.parametrize("entry", [
    {"status": "false_positive"},
    {"status": "false_positive", "reason": "   "},
    {"severity": "low"},
])
def test_dismissal_or_override_without_a_reason_names_the_id(tmp_path, entry):
    with pytest.raises(ConfigError) as exc:
        load_config(_config(tmp_path, {"findings": {"3f9c0a1b2c3d4e5f": entry}}))
    [problem] = exc.value.problems
    assert "triage.findings.3f9c0a1b2c3d4e5f" in problem and "reason" in problem


@pytest.mark.parametrize("entry, words", [
    ({"reason": "nothing to do"}, "status: false_positive or a severity"),
    ({"status": "false_positive", "severity": "low", "reason": "x"}, "not both"),
    ({"status": "wontfix", "reason": "x"}, "false_positive"),
])
def test_triage_entry_must_say_what_it_does(tmp_path, entry, words):
    with pytest.raises(ConfigError) as exc:
        load_config(_config(tmp_path, {"findings": {"3f9c0a1b2c3d4e5f": entry}}))
    assert "triage.findings.3f9c0a1b2c3d4e5f" in str(exc.value) and words in str(exc.value)


@pytest.mark.parametrize("added, words", [
    ({"tool": "alpha", "title": "T", "severity": "high", "summary": "S"},
     "at least one file:line in evidence, or a note"),
    ({"tool": "alpha", "title": "T", "severity": "high", "summary": "S",
      "evidence": ["/etc/passwd:1"]}, "relative"),
    ({"tool": "alpha", "title": "T", "severity": "high", "summary": "S",
      "evidence": ["app.py:x"]}, "file:line"),
    ({"tool": "alpha", "title": "T", "summary": "S", "note": "n"}, "severity"),
])
def test_reviewer_finding_validation(tmp_path, added, words):
    with pytest.raises(ConfigError) as exc:
        load_config(_config(tmp_path, {"added": [added]}))
    assert "triage.added.0" in str(exc.value) and words in str(exc.value)


def test_triage_needs_a_reviewer_name(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump({"triage": {"findings": {
        "3f9c0a1b2c3d4e5f": {"status": "false_positive", "reason": "x"}}}}), encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config(path)
    assert "triage" in str(exc.value) and "reviewer" in str(exc.value)
    # `by` on the entry, triage.reviewer or consultant each names one.
    path.write_text(yaml.safe_dump({"triage": {"findings": {
        "3f9c0a1b2c3d4e5f": {"status": "false_positive", "reason": "x", "by": "K"}}}}),
        encoding="utf-8")
    assert load_config(path).triage.findings["3f9c0a1b2c3d4e5f"].by == "K"


def test_an_engagement_without_triage_writes_no_triage_block(engagement):
    engagement.save_config()
    assert "triage" not in yaml.safe_load(engagement.config_file.read_text(encoding="utf-8"))


def test_triage_survives_save_config(engagement):
    engagement.config = EngagementConfig.model_validate({
        **engagement.config.model_dump(mode="json"),
        "triage": {"findings": {"3f9c0a1b2c3d4e5f": {"severity": "low", "reason": "x"}},
                   "added": [{"tool": "a", "title": "T", "severity": "high", "summary": "S",
                              "evidence": ["a.py:3"]}]}})
    engagement.save_config()
    again = load_config(engagement.config_file)
    assert again.triage == engagement.config.triage


# --- applying it -----------------------------------------------------------------------------

def test_triage_findings_dismisses_rerates_and_adds():
    high, med, low = _f("High", "a.py", 1, severity="high"), _f("Med", "b.py", 1), \
        _f("Low", "c.py", 1, severity="low")
    t = _triage(reviewer="R", findings={
        high.id: {"status": "false_positive", "reason": "test fixture"},
        low.id: {"severity": "critical", "reason": "reachable from the internet"}},
        added=[{"tool": "t", "title": "Interview", "severity": "medium", "summary": "S",
                "note": "interview"},
               {"tool": "other", "title": "Elsewhere", "severity": "high", "summary": "S",
                "note": "n"}])
    out = triage_findings("t", [high, med], [low], t)
    assert [f.title for f in out.findings] == ["Low", "Med", "Interview"]  # re-sorted
    rerated = out.findings[0]
    assert rerated.severity == Severity.critical and rerated.id == low.id
    assert rerated.triage.original_severity == Severity.low
    assert rerated.triage.reason == "reachable from the internet" and rerated.triage.by == "R"
    added = out.findings[2]
    assert added.source == Source.reviewer and added.triage.by == "R"
    assert added.evidence[0].path == "." and added.evidence[0].note == "interview"
    [gone] = out.dismissed
    assert gone.id == high.id and gone.triage.reason == "test fixture"
    assert gone.triage.status == "false_positive" and gone.severity == Severity.high
    # Without triage: the merged findings, untouched.
    plain = triage_findings("t", [high, med], [low], None)
    assert [f.title for f in plain.findings] == ["High", "Med", "Low"] and not plain.dismissed


def test_reviewer_evidence_parses_file_and_lines():
    t = _triage(reviewer="R", added=[{"tool": "t", "title": "T", "severity": "low",
                                      "summary": "S", "evidence": ["a.py:3", "b.py:4-9", "c.md"],
                                      "note": "walkthrough"}])
    [f] = triage_findings("t", [], [], t).findings
    assert [(e.path, e.line_start, e.line_end) for e in f.evidence] == [
        ("a.py", 3, None), ("b.py", 4, 9), ("c.md", None, None)]
    assert f.evidence[0].note == "walkthrough"


# --- findings.md -----------------------------------------------------------------------------

def test_dismissal_leaves_the_counts_and_is_listed_with_reason_and_reviewer(
        engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    before = ctx.paths.findings_doc.read_text(encoding="utf-8")
    crit = _secret(scan)
    n_high = sum(1 for f in scan if f.severity == Severity.high)
    engagement.config.triage = _triage(findings={
        crit.id: {"status": "false_positive", "reason": "A revoked test key | not live."}})
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert doc != before
    assert f"{len(scan) - 1} findings" in doc and f"{len(scan)} findings" not in doc
    assert f"{n_high - 1} high" in doc and f"{n_high} high" not in doc
    assert LABEL + " | 0 / 1 |" in doc  # one of the two left
    findings_part = doc.split("## Findings")[1].split("## Dismissed by the reviewer")[0]
    assert f"`{crit.id}`" not in findings_part
    dismissed = doc.split("## Dismissed by the reviewer")[1].split("## Not analysed")[0]
    assert crit.title in dismissed and f"`{crit.id}`" in dismissed
    assert "A revoked test key \\| not live." in dismissed  # table-safe
    assert "Bonham Technologies" in dismissed  # the consultant, the default reviewer


def test_severity_override_resorts_and_shows_both_severities(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    target = next(f for f in scan if f.severity in (Severity.medium, Severity.low))
    engagement.config.report.detail_from = "info"  # every finding in full
    engagement.config.triage = _triage(reviewer="K. Lead", findings={
        target.id: {"severity": "critical", "reason": "Exposed to every customer."}})
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    critical = doc.split("### Critical (")[1].split("\n### ")[0]
    assert target.title in critical
    assert (f"**Re-rated.** {target.severity.value} → critical by K. Lead: Exposed to every "
            "customer.") in critical


def test_override_in_a_compact_row_shows_the_original_severity(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    target = _secret(scan)
    engagement.config.triage = _triage(findings={target.id: {"severity": "low",
                                                              "reason": "Test data only."}})
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    low = doc.split("### Low (")[1].split("\n## ")[0]
    assert f"{target.title} (re-rated from high)" in low


def test_reviewer_finding_renders_with_source_reviewer(engagement, synthetic_repo):
    ctx, _ = _scanner_only(engagement, synthetic_repo)
    engagement.config.triage = _triage(reviewer="J. Reviewer", added=[
        {"tool": "alpha", "title": "Shared admin password", "severity": "high",
         "summary": "Everyone signs in as admin.", "note": "interview with the ops lead"},
        {"tool": "beta", "title": "Not this tool", "severity": "high", "summary": "S",
         "note": "n"}])
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "#### Shared admin password" in doc and "Not this tool" not in doc
    assert "source: reviewer (J. Reviewer)" in doc
    assert "interview with the ops lead" in doc
    assert "1 added by the reviewer" in doc


def test_reviewer_finding_survives_run_force_and_unknown_ids_warn(tmp_path, synthetic_repo):
    eng = tmp_path / "acme"
    assert cli.invoke(app, ["init", str(eng), "--client", "Acme"]).exit_code == 0
    r = cli.invoke(app, ["add", "expense-bot", "--repo", str(synthetic_repo), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    cfg = yaml.safe_load((eng / "engagement.yaml").read_text(encoding="utf-8"))
    cfg["triage"] = {"reviewer": "J. Reviewer",
                     "findings": {"0123456789abcdef": {"status": "false_positive",
                                                       "reason": "x"}},
                     "added": [{"tool": "expense-bot", "title": "No backups",
                                "severity": "high", "summary": "Nothing restores the data.",
                                "evidence": ["app.py:1"]},
                               {"tool": "expense-bot", "title": "Stale cron",
                                "severity": "low", "summary": "S",
                                "evidence": ["nosuch.py:3"]},
                               {"tool": "ghost", "title": "G", "severity": "low",
                                "summary": "S", "note": "n"}]}
    (eng / "engagement.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    for args in (["run"], ["run", "--force"]):
        r = cli.invoke(app, [*args, "-e", str(eng)])
        assert r.exit_code == 0, r.output
        doc = (eng / "tools" / "expense-bot" / "docs" / "findings.md").read_text(
            encoding="utf-8")
        assert "#### No backups" in doc and "source: reviewer (J. Reviewer)" in doc
        assert "0123456789abcdef" in r.output and "warning" in r.output
        assert "ghost" in r.output
        assert "Stale cron" in r.output and "nosuch.py:3" in r.output  # UNVAR-196
        assert "app.py:1" not in r.output


def test_triage_warnings_list_unknown_ids_and_tools(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    engagement.config.triage = _triage(reviewer="R", findings={
        scan[0].id: {"status": "false_positive", "reason": "x"},
        "ffffffffffffffff": {"severity": "low", "reason": "x"},
        "eeeeeeeeeeeeeeee": {"status": "false_positive", "reason": "x"}},
        added=[{"tool": "ghost", "title": "T", "severity": "low", "summary": "S",
                "note": "n"}])
    warnings = triage_warnings(engagement)
    assert len(warnings) == 2
    assert "eeeeeeeeeeeeeeee, ffffffffffffffff" in warnings[0] and scan[0].id not in warnings[0]
    assert "ghost" in warnings[1]
    engagement.config.triage = TriageConfig()
    assert triage_warnings(engagement) == []


def test_triage_warnings_name_added_evidence_the_census_does_not_hold(engagement,
                                                                      synthetic_repo):
    """UNVAR-196: a reviewer's evidence on a missing file, or past the end of a file, warns,
    naming the finding and the entry; evidence that resolves (or a folder) does not."""
    _scanner_only(engagement, synthetic_repo)
    engagement.config.triage = _triage(reviewer="R", added=[
        {"tool": "alpha", "title": "No backups", "severity": "high", "summary": "S",
         "evidence": ["app.py:2", "app.py:1-3", "README.md", "nosuch.py:3"]},
        {"tool": "alpha", "title": "Shared login", "severity": "low", "summary": "S",
         "evidence": ["requirements.txt:999", "requirements.txt:1-3"]},
        {"tool": "alpha", "title": "Fine", "severity": "low", "summary": "S",
         "evidence": ["requirements.txt:2", "app.py:3000", "node_modules", "."]}])
    warnings = triage_warnings(engagement)
    assert len(warnings) == 3, warnings
    assert '"No backups"' in warnings[0] and "nosuch.py:3" in warnings[0]
    assert "not in the tool's census" in warnings[0]
    assert '"Shared login"' in warnings[1] and "requirements.txt:999" in warnings[1]
    assert "past the end" in warnings[1] and "2 lines" in warnings[1]
    assert "requirements.txt:1-3" in warnings[2]
    assert not any("Fine" in w for w in warnings)
    engagement.config.triage = _triage(reviewer="R", added=[
        {"tool": "alpha", "title": "Fine", "severity": "low", "summary": "S",
         "evidence": ["requirements.txt:1-2"]}])
    assert triage_warnings(engagement) == []


# --- root-cause groups (UNVAR-185) -----------------------------------------------------------

def _group() -> tuple[Finding, Finding, Finding]:
    """A code finding with a test and a README member: one finding after grouping."""
    code = _f("Editor posts messages to any origin", "src/editor.js", 4, source="model")
    test = _f("Editor posts messages to any origin", "tests/editor.test.js", 2,
              source="model")
    doc = _f("Editor posts messages to any origin", "README.md", 9, severity="high",
             source="model")
    (group,) = group_root_causes([doc, test, code], None)
    return group, test, doc


def test_triage_of_the_primary_applies_to_the_whole_group():
    group, test, _ = _group()
    t = triage_findings("t", [], [group], _triage(reviewer="R", findings={
        group.id: {"status": "false_positive", "reason": "Sandboxed."}}))
    assert t.findings == [] and [f.id for f in t.dismissed] == [group.id]
    assert len(t.dismissed[0].also_seen_at) == 2
    t = triage_findings("t", [], [group], _triage(reviewer="R", findings={
        group.id: {"severity": "low", "reason": "Internal only."}}))
    assert [(f.id, f.severity) for f in t.findings] == [(group.id, Severity.low)]


def test_a_member_ids_triage_changes_nothing():
    group, test, _ = _group()
    t = triage_findings("t", [], [group], _triage(reviewer="R", findings={
        test.id: {"status": "false_positive", "reason": "Only a test."}}))
    assert [f.id for f in t.findings] == [group.id] and t.dismissed == []


def _grouped_tool(engagement, synthetic_repo):
    ctx, _ = _scanner_only(engagement, synthetic_repo)
    group, test, doc = _group()
    group = group.model_copy(update={"tool": "alpha"})
    write_artifact(ctx.paths.model_findings, ModelFindings(tool="alpha", findings=[group]),
                   produced_by="test", inputs_hash="x")
    return group, test, doc


def test_triage_warnings_name_the_primary_for_a_member_id(engagement, synthetic_repo):
    group, test, _ = _grouped_tool(engagement, synthetic_repo)
    engagement.config.triage = _triage(reviewer="R", findings={
        test.id: {"status": "false_positive", "reason": "Only a test."}})
    warnings = triage_warnings(engagement)
    assert len(warnings) == 1, warnings
    assert test.id in warnings[0] and group.id in warnings[0]
    assert "no finding has the id" not in warnings[0]


def test_triage_warnings_say_how_many_locations_a_triaged_primary_covers(engagement,
                                                                         synthetic_repo):
    group, _, _ = _grouped_tool(engagement, synthetic_repo)
    engagement.config.triage = _triage(reviewer="R", findings={
        group.id: {"severity": "low", "reason": "Internal only."}})
    assert triage_warnings(engagement) == [
        f"triage.findings: {group.id} now covers 3 locations (findings that share its root "
        "cause are grouped under it); the entry applies to all of them"]


# --- exports ---------------------------------------------------------------------------------

def _export(eng, fmt):
    export_engagement(eng, formats=[fmt], docs=None, tools=["alpha"], template=None,
                      timestamp="20261206-120000")
    return next(eng.exports_dir.glob(f"*.{fmt}"))


def test_sarif_carries_dismissals_as_suppressions(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    crit, other = _secret(scan), next(f for f in scan if f.severity == Severity.medium)
    engagement.config.triage = _triage(reviewer="J. Reviewer", findings={
        crit.id: {"status": "false_positive", "reason": "A revoked test key."},
        other.id: {"severity": "critical", "reason": "Customer data."}},
        added=[{"tool": "alpha", "title": "No backups", "severity": "high", "summary": "S",
                "evidence": ["app.py:2"]}])
    doc = json.loads(_export(engagement, "sarif").read_text(encoding="utf-8"))
    assert schema_errors(doc, SCHEMA) == []
    results = {r["partialFingerprints"]["unvarnishFindingId"]: r for r in doc["runs"][0]["results"]}
    assert results[crit.id]["suppressions"] == [{
        "kind": "external", "status": "accepted", "justification": "A revoked test key.",
        "properties": {"reviewer": "J. Reviewer"}}]
    # SARIF 2.1.0 §3.27.23: in a run with any suppressions, every result has the property
    assert all(r["suppressions"] == [] for i, r in results.items() if i != crit.id)
    assert results[other.id]["level"] == "error"
    assert results[other.id]["properties"]["severity"] == "critical"
    assert results[other.id]["properties"]["originalSeverity"] == other.severity.value
    added = next(r for r in results.values() if r["properties"]["source"] == "reviewer")
    assert added["locations"][0]["physicalLocation"]["region"]["startLine"] == 2


def test_sarif_without_dismissals_omits_suppressions(engagement, synthetic_repo):
    _scanner_only(engagement, synthetic_repo)
    doc = json.loads(_export(engagement, "sarif").read_text(encoding="utf-8"))
    assert schema_errors(doc, SCHEMA) == []
    assert doc["runs"][0]["results"]
    assert all("suppressions" not in r for r in doc["runs"][0]["results"])


def test_csv_gains_a_trailing_triage_column(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    plain = _export(engagement, "csv").read_text(encoding="utf-8")
    header = plain.splitlines()[0]
    assert header == ("Summary,Description,Severity,Tool,Category,Source,Path,Lines,FindingId,"
                      "Verification,Triage,CWE,AlsoSeenAt")  # CWE (UNVAR-95), AlsoSeenAt
    # (UNVAR-185) appended after Triage
    rows = list(csv.DictReader(plain.splitlines(keepends=True)))
    assert len(rows) == len(scan) and all(r["Triage"] == "" for r in rows)
    for p in engagement.exports_dir.iterdir():
        p.unlink()
    crit, other = _secret(scan), next(f for f in scan if f.severity == Severity.medium)
    engagement.config.triage = _triage(reviewer="J. Reviewer", findings={
        crit.id: {"status": "false_positive", "reason": "A revoked test key."},
        other.id: {"severity": "critical", "reason": "Customer data."}},
        added=[{"tool": "alpha", "title": "No backups", "severity": "high", "summary": "S",
                "note": "interview"}])
    rows = list(csv.DictReader(_export(engagement, "csv").read_text(encoding="utf-8")
                               .splitlines(keepends=True)))
    by_id = {r["FindingId"]: r for r in rows}
    assert by_id[crit.id]["Triage"] == ("dismissed as a false positive by J. Reviewer: "
                                        "A revoked test key.")
    assert rows[-1]["FindingId"] == crit.id  # dismissed rows last
    assert by_id[other.id]["Severity"] == "critical"
    assert by_id[other.id]["Triage"] == (f"re-rated from {other.severity.value} by "
                                         "J. Reviewer: Customer data.")
    added = next(r for r in rows if r["Source"] == "reviewer")
    assert added["Triage"] == "added by J. Reviewer"


# --- re-audit delta --------------------------------------------------------------------------

def _snap(findings) -> BaselineSnapshot:
    return BaselineSnapshot(tool="t", info=BaselineInfo(source="prior"), findings=findings)


def test_finding_dismissed_in_both_reviews_is_neither_resolved_nor_new():
    fp, keep = _f("FP", "a.py", 1), _f("Keep", "b.py", 1)
    moved_before, moved_now = _f("Moved", "c.py", 10), _f("Moved", "c.py", 14)
    t = _triage(reviewer="R", findings={
        fp.id: {"status": "false_positive", "reason": "x"},
        moved_now.id: {"status": "false_positive", "reason": "x"},
        keep.id: {"severity": "low", "reason": "x"}})
    delta = compute_delta("t", _snap([fp, keep, moved_before]),
                          ScannerFindings(tool="t", findings=[fp, keep, moved_now]), None,
                          accepted=[], drift=50, triage=t)
    assert delta.counts()["resolved"] == 0 and delta.counts()["new"] == 0
    assert [e.finding.title for e in delta.entries] == ["Keep"]
    [e] = delta.entries
    assert e.status.value == "persistent" and e.finding.severity == Severity.low
    # Dismissed only now, and gone from the code: not "resolved" either.
    gone = compute_delta("t", _snap([fp]), ScannerFindings(tool="t", findings=[]), None,
                         accepted=[], drift=50, triage=t)
    assert gone.entries == []
    # Without triage, as before.
    plain = compute_delta("t", _snap([fp]), ScannerFindings(tool="t", findings=[]), None,
                          accepted=[], drift=50)
    assert plain.counts()["resolved"] == 1


# --- what reruns -----------------------------------------------------------------------------

def test_triage_change_rerenders_documents_comparison_and_brief_without_model_phases(
        engagement, synthetic_repo, caplog):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    assert all(r.status == PhaseStatus.ok for r in run_comparison(engagement, backend=stub))
    model_calls = {k: stub.count(k) for k in ("UnitExtraction", "ModuleRollup", "Verdict")}
    inputs = load_tool_inputs(engagement, "alpha")
    assert inputs is not None
    model = inputs.model_findings.findings if inputs.model_findings else []
    severe = [f for f in triage_findings("alpha", inputs.scan.findings, model, None).findings
              if f.severity in (Severity.critical, Severity.high)]
    before = read_artifact(engagement.comparison_file, Comparison).data
    risk_before = next(r for r in before.risk_table if r.tool == "alpha")
    brief_before = engagement.brief_doc.read_text(encoding="utf-8")

    engagement.config.triage = _triage(reviewer="R", findings={
        f.id: {"status": "false_positive", "reason": "x"} for f in severe})
    for tool in ("alpha", "beta"):
        ctx = build_context(engagement, tool, budget=BudgetTracker(None))
        results = PhaseRunner(_phases(_stub())).run(ctx)
        assert {r.phase for r in results if r.status != PhaseStatus.skipped} == {"render"}
    assert {k: stub.count(k) for k in model_calls} == model_calls
    with caplog.at_level(logging.INFO):
        results = run_comparison(engagement, backend=stub)
    assert [(r.phase, r.status) for r in results] == [
        ("compare", PhaseStatus.ok), ("render_comparison", PhaseStatus.ok),
        ("render_brief", PhaseStatus.ok)]
    after = read_artifact(engagement.comparison_file, Comparison).data
    risk = next(r for r in after.risk_table if r.tool == "alpha")
    assert risk.critical_or_high == risk_before.critical_or_high - len(severe) == 0
    assert next(v for v in after.verdicts if v.tool == "alpha").facts != next(
        v for v in before.verdicts if v.tool == "alpha").facts
    assert engagement.brief_doc.read_text(encoding="utf-8") != brief_before
    # Fresh again: nothing reruns.
    assert all(r.status == PhaseStatus.skipped for r in run_comparison(engagement, backend=stub))


# --- known-exploited advisories ----------------------------------------------------------------

def test_dismissed_advisory_leaves_the_known_exploited_count():
    """A dismissed advisory finding's CISA KEV entries leave the verdict facts and the brief's
    known-exploited count, as a dismissed end-of-life finding leaves its count."""
    from unvarnish.analysis.verdict import exposure_checks
    from unvarnish.schemas.finding import AdvisoryExploit
    from unvarnish.schemas.inventory import Dependencies

    def adv(pkg: str, ids: list[tuple[str, bool]]) -> Finding:
        f = _f(f"Known vulnerabilities in {pkg} 1.0", "package.json", None)
        return f.model_copy(update={"scanner": "dependencies", "exploits": [
            AdvisoryExploit(advisory=i, kev=k) for i, k in ids]})

    lodash = adv("lodash", [("GHSA-1", True), ("GHSA-2", True), ("GHSA-3", False)])
    left = adv("leftpad", [("GHSA-4", True)])
    deps = Dependencies(tool="t", dependencies=[], advisories_checked=True,
                        exploit_data_date="2026-12-01",
                        advisories=[{"id": "GHSA-1", "kev": True}, {"id": "GHSA-2", "kev": True},
                                    {"id": "GHSA-3", "kev": False},
                                    {"id": "GHSA-4", "kev": True}])
    scan = ScannerFindings(tool="t", findings=[lodash, left], scanners_run=["dependencies"])
    assert exposure_checks(scan, deps)[1] == 3
    t = _triage(reviewer="R", findings={lodash.id: {"status": "false_positive",
                                                    "reason": "Not reachable."}})
    assert exposure_checks(scan, deps, t)[1] == 1


def test_dismissed_advisory_leaves_the_findings_documents_known_exploited_row(
        engagement, monkeypatch, tmp_path):
    from tests.test_vulndata import FETCHED, _bundle, _engagement_run
    from unvarnish.analysis import vulndata

    _bundle(tmp_path / "vulndata")
    monkeypatch.setenv(vulndata.DIR_ENV, str(tmp_path / "vulndata"))
    ctx = _engagement_run(engagement, monkeypatch, tmp_path)
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    log4j = next(f for f in scan if "log4j-core" in f.title)
    engagement.config.triage = _triage(reviewer="R", findings={
        log4j.id: {"status": "false_positive", "reason": "JNDI lookups are disabled."}})
    assert all(r.status in (PhaseStatus.ok, PhaseStatus.skipped)
               for r in PhaseRunner([RenderPhase()]).run(ctx))
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert ("| Known exploited | 0 of 4 advisories in the CISA KEV catalog; exploit data "
            f"dated {FETCHED.isoformat()} |") in doc


def test_triage_change_sends_compare_no_new_model_request(engagement, synthetic_repo):
    """Criterion 7: compare reruns for the risk table and verdicts, but every model request it
    makes is one it made before, so the response cache answers it: a dismissal never asks for
    a new consolidation proposal."""
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    assert all(r.status == PhaseStatus.ok for r in run_comparison(engagement, backend=stub))
    compare_schemas = ("CapabilityNormalisation", "IntegrationGrouping", "Consolidation")
    sent = {r.model_dump_json() for r in stub.requests if r.schema_name in compare_schemas}
    assert any('"Consolidation"' in s for s in sent)
    inputs = load_tool_inputs(engagement, "alpha")
    assert inputs is not None
    with_effort = [f for f in inputs.scan.findings if f.effort is not None]
    assert with_effort  # so the effort counts move
    engagement.config.triage = _triage(reviewer="R", findings={
        f.id: {"status": "false_positive", "reason": "x"} for f in with_effort},
        added=[{"tool": "alpha", "title": "No backups", "severity": "critical",
                "summary": "S", "effort": "XL", "note": "interview"}])
    stub.requests.clear()
    results = run_comparison(engagement, backend=stub)
    assert results[0].phase == "compare" and results[0].status == PhaseStatus.ok
    again = [r.model_dump_json() for r in stub.requests if r.schema_name in compare_schemas]
    assert again and all(r in sent for r in again)
    risk = next(r for r in read_artifact(engagement.comparison_file, Comparison).data.risk_table
                if r.tool == "alpha")
    assert risk.findings_by_effort.get("XL") == 1  # the documents still count the triage


# --- a reviewer note without a dismissal or re-rating (UNVAR-187) ----------------------------

def test_accepted_entry_loads_and_needs_a_reason(tmp_path):
    cfg = load_config(_config(tmp_path, {"findings": {"3f9c0a1b2c3d4e5f": {
        "status": "accepted", "reason": "Accepted by design.", "by": "K. Lead"}}}))
    entry = cfg.triage.findings["3f9c0a1b2c3d4e5f"]
    assert entry.status == "accepted" and entry.by == "K. Lead"
    with pytest.raises(ConfigError) as exc:
        load_config(_config(tmp_path, {"findings": {"3f9c0a1b2c3d4e5f": {"status": "accepted"}}}))
    assert "triage.findings.3f9c0a1b2c3d4e5f" in str(exc.value) and "reason" in str(exc.value)
    with pytest.raises(ConfigError) as exc:
        load_config(_config(tmp_path, {"findings": {"3f9c0a1b2c3d4e5f": {
            "status": "accepted", "severity": "low", "reason": "x"}}}))
    assert "keeps its severity" in str(exc.value)


def test_accepted_finding_keeps_its_severity_and_is_not_dismissed():
    high, med = _f("High", "a.py", 1, severity="high"), _f("Med", "b.py", 1)
    t = _triage(reviewer="R", findings={high.id: {"status": "accepted",
                                                  "reason": "Accepted by design."}})
    out = triage_findings("t", [high, med], [], t)
    assert [f.title for f in out.findings] == ["High", "Med"] and not out.dismissed
    accepted = out.findings[0]
    assert accepted.severity == Severity.high and accepted.id == high.id
    assert accepted.triage.status == "accepted" and accepted.triage.by == "R"
    assert accepted.triage.reason == "Accepted by design."
    assert accepted.triage.original_severity is None


def test_same_severity_override_is_refused_and_changes_nothing(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    target = _secret(scan)
    engagement.config.report.detail_from = "info"  # every finding in full
    engagement.config.triage = _triage(reviewer="R", findings={
        target.id: {"severity": target.severity.value, "reason": "Accepted by design."}})
    [f] = [f for f in triage_findings("alpha", scan, [], engagement.config.triage).findings
           if f.id == target.id]
    assert f.triage is None and f.severity == target.severity  # not a re-rating
    warnings = same_severity_warnings(engagement)
    assert len(warnings) == 1
    assert target.id in warnings[0] and "status: accepted" in warnings[0]
    assert f"already {target.severity.value}" in warnings[0]
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "**Re-rated.**" not in doc and "Reviewer's triage" not in doc  # nothing changed
    # The command line prints it as a warning.
    engagement.save_config()
    res = cli.invoke(app, ["run", "-e", str(engagement.root)])
    assert "status: accepted" in res.output


def test_accepted_finding_shows_a_reviewer_note_and_keeps_the_counts(engagement,
                                                                       synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    target = _secret(scan)
    engagement.config.report.detail_from = "info"  # every finding in full
    _rerender(ctx)
    before = ctx.paths.findings_doc.read_text(encoding="utf-8")
    n_high = sum(1 for f in scan if f.severity == Severity.high)
    assert f"{n_high} high" in before
    engagement.config.triage = _triage(reviewer="K. Lead", findings={
        target.id: {"status": "accepted", "reason": "Accepted by design: a demo key."}})
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert f"{len(scan)} findings" in doc and f"{n_high} high" in doc
    high = doc.split("### High (")[1].split("\n### ")[0]
    part = high.split(f"`{target.id}`")[1].split("\n#### ")[0]
    assert "**Reviewer note:** Accepted by design: a demo key, by K. Lead" in part
    assert "**Re-rated.**" not in doc
    assert "0 re-rated" in doc and "1 accepted with a reviewer note" in doc
    assert "Dismissed by the reviewer" not in doc


def test_accepted_finding_in_a_compact_row_shows_the_note(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    target = _secret(scan)
    engagement.config.report.detail_from = "critical"  # high is a compact row
    engagement.config.triage = _triage(findings={target.id: {
        "status": "accepted", "reason": "A demo key | by design."}})
    _rerender(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    high = doc.split("### High (")[1].split("\n## ")[0]
    assert (f"{target.title} (reviewer note: A demo key \\| by design, by "
            "Bonham Technologies)") in high


def test_csv_and_sarif_carry_an_accepted_finding_as_found(engagement, synthetic_repo):
    ctx, scan = _scanner_only(engagement, synthetic_repo)
    target = _secret(scan)
    engagement.config.triage = _triage(reviewer="J. Reviewer", findings={
        target.id: {"status": "accepted", "reason": "Accepted by design."}})
    rows = list(csv.DictReader(_export(engagement, "csv").read_text(encoding="utf-8")
                               .splitlines(keepends=True)))
    row = next(r for r in rows if r["FindingId"] == target.id)
    assert row["Triage"] == "accepted by J. Reviewer: Accepted by design."
    assert row["Severity"] == target.severity.value
    assert rows[-1]["FindingId"] != target.id or len(rows) == 1  # not listed with dismissals
    for p in engagement.exports_dir.iterdir():
        p.unlink()
    doc = json.loads(_export(engagement, "sarif").read_text(encoding="utf-8"))
    assert schema_errors(doc, SCHEMA) == []
    results = {r["partialFingerprints"]["unvarnishFindingId"]: r for r in doc["runs"][0]["results"]}
    r = results[target.id]
    assert "suppressions" not in r  # visible as found in every viewer
    assert r["level"] == "error" and r["properties"]["severity"] == target.severity.value
    assert r["properties"]["triage"] == "accepted by J. Reviewer: Accepted by design."
    assert "originalSeverity" not in r["properties"]
