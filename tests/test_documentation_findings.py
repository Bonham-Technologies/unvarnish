"""Findings that cite only documentation (UNVAR-184): design specs, plans, READMEs and
changelogs describe intent, not shipped code, so a model finding resting on them alone is
labelled and capped at low, and never reaches the verifier."""

from __future__ import annotations

import json

from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE
from tests.test_rollup_tool import DIRECTORY, TOOL
from unvarnish.analysis.triage import triage_findings
from unvarnish.artifacts import read_artifact
from unvarnish.config import TriageConfig
from unvarnish.export import findings_data
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import (
    VERIFY_LOGIC_VERSION,
    VerifyPhase,
    cap_documentation_findings,
    is_documentation_only,
)
from unvarnish.schemas.finding import (
    Category,
    Evidence,
    Finding,
    Severity,
    Source,
    Verification,
    compute_finding_id,
)
from unvarnish.schemas.verify import ModelFindings

PLAN = "docs/superpowers/plans/2026-11-01-jobs.md"
SEVERITIES = (Severity.critical, Severity.high, Severity.medium)


def _f(title: str = "jobId passed to the shell unsanitized", *paths: str,
       severity: Severity = Severity.high, category: Category = Category.security,
       source: Source = Source.model, lines: bool = True) -> Finding:
    paths = paths or (PLAN,)
    return Finding(tool="t", category=category, severity=severity, title=title, summary="s",
                   impact="i", remediation="r", source=source, model="m",
                   scanner="hygiene" if source == Source.scanner else None,
                   evidence=[Evidence(path=p, line_start=3 if lines and p != "." else None)
                             for p in paths])


# --- the cap ---------------------------------------------------------------------------------

def test_a_documentation_only_finding_is_capped_at_low_and_labelled():
    for sev in SEVERITIES:
        f = _f(severity=sev)
        fid = f.id
        findings = [f]
        assert cap_documentation_findings(findings) == 1
        assert findings[0].severity == Severity.low
        assert findings[0].basis == "documentation"
        assert f"capped-from:{sev.value}" in findings[0].tags
        assert findings[0].id == fid  # the id is unchanged, so triage entries still match


def test_low_and_info_documentation_findings_are_labelled_but_keep_their_severity():
    for sev in (Severity.low, Severity.info):
        findings = [_f(severity=sev)]
        assert cap_documentation_findings(findings) == 1
        assert findings[0].severity == sev and findings[0].basis == "documentation"
        assert not any(t.startswith("capped-from:") for t in findings[0].tags)


def test_a_finding_with_code_evidence_keeps_its_severity():
    findings = [_f("t", PLAN, "app.py")]
    assert cap_documentation_findings(findings) == 0
    assert findings[0].severity == Severity.high and findings[0].basis is None
    assert not any(t.startswith("capped-from:") for t in findings[0].tags)


def test_a_documentation_finding_merges_into_the_same_issue_in_code():
    code = _f("Unsanitised jobId", "app.py")
    doc = _f(" unsanitised  JOBID ", PLAN, severity=Severity.critical)
    findings = [code, doc]
    assert cap_documentation_findings(findings) == 0
    assert len(findings) == 1
    kept = findings[0]
    assert kept.id == code.id and kept.severity == Severity.high and kept.basis is None
    assert [e.path for e in kept.evidence] == ["app.py", PLAN]
    assert "occurrences:2" in kept.tags


def test_a_folded_documentation_finding_lifts_no_confidence_or_cwe_onto_the_code():
    """The document only repeats the claim: the code finding keeps its own confidence and CWE
    ids, so a plan's wording never strengthens what the code shows."""
    code = _f("Unsanitised jobId", "app.py").model_copy(update={"confidence": 0.5})
    doc = _f("Unsanitised jobId", PLAN).model_copy(update={"confidence": 0.95,
                                                           "cwe": ["CWE-78"]})
    findings = [code, doc]
    cap_documentation_findings(findings)
    assert findings == [code]
    assert code.confidence == 0.5 and code.cwe == []
    assert [e.path for e in code.evidence] == ["app.py", PLAN]


def test_a_triage_entry_on_a_folded_documentation_finding_is_a_stale_id_warning(
        engagement, tmp_path):
    from unvarnish.analysis.triage import triage_warnings
    from unvarnish.artifacts import write_artifact

    ingest_tool(engagement, "jobs", str(_repo(tmp_path)), "files")
    ctx = build_context(engagement, "jobs", budget=BudgetTracker(None))
    code = _f("Unsanitised jobId", "app.py")
    doc = _f("Unsanitised jobId", PLAN)
    findings = [code, doc]
    cap_documentation_findings(findings)
    write_artifact(ctx.paths.model_findings, ModelFindings(tool="jobs", findings=findings),
                   produced_by="verify", inputs_hash="")
    engagement.config.triage = TriageConfig.model_validate({"reviewer": "K. Lead", "findings": {
        doc.id: {"status": "false_positive", "reason": "Plan only."},
        code.id: {"severity": "medium", "reason": "Internal only."}}})
    warnings = triage_warnings(engagement)
    assert len(warnings) == 1 and doc.id in warnings[0] and code.id not in warnings[0]


def test_a_documentation_finding_in_another_category_is_capped_not_merged():
    code = _f("Unsanitised jobId", "app.py")
    doc = _f("Unsanitised jobId", PLAN, category=Category.reliability)
    findings = [code, doc]
    assert cap_documentation_findings(findings) == 1
    assert len(findings) == 2 and findings[1].severity == Severity.low


def test_whole_tool_evidence_is_neither_documentation_nor_code():
    """`.` (the tool as a whole) never makes a finding documentation-only on its own, and
    never lifts the cap off a finding whose only other evidence is documentation."""
    whole = _f("No owner", ".", lines=False)
    assert not is_documentation_only(whole)
    plan_and_whole = _f("No owner", PLAN, ".", lines=False)
    assert is_documentation_only(plan_and_whole)
    findings = [whole, plan_and_whole]
    assert cap_documentation_findings(findings) == 1
    assert findings[0].severity == Severity.high and findings[0].basis is None
    assert findings[1].severity == Severity.low and findings[1].basis == "documentation"


def test_a_rollup_finding_citing_only_a_plan_is_capped():
    rollup = _f("No auth anywhere", PLAN, "docs/superpowers/specs/design.md", lines=False)
    findings = [rollup]
    assert cap_documentation_findings(findings) == 1
    assert findings[0].severity == Severity.low


def test_a_rollup_finding_citing_a_plan_and_one_code_path_escapes_the_cap():
    """The known gap (docs/decisions.md): any one code path lifts the cap."""
    rollup = _f("No auth anywhere", PLAN, "app.py", lines=False)
    findings = [rollup]
    assert cap_documentation_findings(findings) == 0
    assert findings[0].severity == Severity.high


def test_scanner_findings_are_never_capped():
    findings = [_f("Secret in docs", PLAN, source=Source.scanner)]
    assert cap_documentation_findings(findings) == 0
    assert findings[0].severity == Severity.high and findings[0].basis is None


def test_basis_is_left_out_of_the_artifact_and_the_id():
    plain = _f("t", "app.py")
    assert "basis" not in plain.model_dump()
    doc = _f()
    cap_documentation_findings([doc])
    assert doc.model_dump()["basis"] == "documentation"
    assert doc.id == compute_finding_id("t", doc.category, doc.title, doc.evidence[0])


def test_a_capped_finding_rerated_to_high_counts_as_high_and_keeps_its_label():
    doc = _f()
    cap_documentation_findings([doc])
    triage = TriageConfig.model_validate({"reviewer": "K. Lead", "findings": {
        doc.id: {"severity": "high", "reason": "The plan is what shipped."}}})
    live = triage_findings("t", [], [doc], triage).findings
    assert len(live) == 1
    got = live[0]
    assert got.severity == Severity.high and got.basis == "documentation"
    assert got.triage is not None and got.triage.original_severity == Severity.low


def test_the_verify_logic_version_was_bumped():
    assert VERIFY_LOGIC_VERSION >= "2026-12-13.3"


# --- the fixture repo, through the pipeline -----------------------------------------------

PLAN_TEXT = (
    "# Job runner plan\n\n"
    "The handler passes `jobId` straight to the shell, unsanitized:\n\n"
    "    subprocess.run(f\"run-job {jobId}\", shell=True)\n\n"
    "We will validate it later.\n"
)
APP_TEXT = (
    "import re\n"
    "import subprocess\n"
    "\n"
    "JOB_ID = re.compile(r\"^[a-z0-9-]{1,64}$\")\n"
    "\n"
    "\n"
    "def run(job_id: str) -> None:\n"
    "    if not JOB_ID.match(job_id):\n"
    "        raise ValueError(\"bad job id\")\n"
    "    subprocess.run([\"run-job\", job_id], check=True)\n"
)
PLAN_TITLE = "jobId passed to the shell unsanitized"
NO_FINDINGS_MODULE = json.dumps({**json.loads(MODULE), "candidate_findings": []})


def _unit(req) -> str:
    """A high finding only for the plan's units; nothing for the code, which is fixed."""
    user = req.messages[0].content
    findings = []
    if "File: docs/" in user:
        findings.append({"category": "security", "severity": "high", "title": PLAN_TITLE,
                         "summary": "The handler runs `jobId` through the shell.",
                         "impact": "Command injection.", "remediation": "Validate jobId.",
                         "line_start": 3, "line_end": 5, "excerpt": "unsanitized",
                         "confidence": 0.9})
    return json.dumps({
        "purpose": "p", "interface": [], "external_calls": [], "data_read": [],
        "data_written": [], "auth_behaviour": None, "error_handling": None, "risks": [],
        "candidate_findings": findings, "confidence": 0.8})


def _repo(tmp_path):
    root = tmp_path / "jobs"
    (root / "docs" / "superpowers" / "plans").mkdir(parents=True)
    (root / PLAN).write_text(PLAN_TEXT, encoding="utf-8")
    (root / "app.py").write_text(APP_TEXT, encoding="utf-8")
    return root


def _run(engagement, tmp_path):
    ingest_tool(engagement, "jobs", str(_repo(tmp_path)), "files")
    stub = StubBackend({
        "UnitExtraction": _unit, "ModuleRollup": NO_FINDINGS_MODULE, "ToolRollup": TOOL,
        "DirectoryRollup": DIRECTORY,
        "Verdict": json.dumps({"verdict": "confirmed", "reason": "checked the lines"}),
        "prose": "PROSE"})
    ctx = build_context(engagement, "jobs", budget=BudgetTracker(None))
    phases = [InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
              ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
              RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
              RenderPhase(backend=stub)]
    results = PhaseRunner(phases).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    return ctx, stub, results


def test_a_plan_describing_a_fixed_pattern_yields_no_medium_or_higher_code_finding(
        engagement, tmp_path):
    ctx, stub, results = _run(engagement, tmp_path)
    mf = read_artifact(ctx.paths.model_findings, ModelFindings).data
    plan = [f for f in mf.findings if f.title == PLAN_TITLE]
    assert len(plan) == 1
    got = plan[0]
    assert got.severity == Severity.low and got.basis == "documentation"
    assert "capped-from:high" in got.tags and got.verification == Verification.not_required
    assert mf.documentation_only == 1
    assert not [f for f in mf.findings if f.severity in SEVERITIES
                and all(e.path == PLAN for e in f.evidence)]
    verify_bodies = [r.messages[0].content for r in stub.requests if r.schema_name == "Verdict"]
    assert not any(PLAN_TITLE in b for b in verify_bodies)  # never sent to the verifier
    verify = next(r for r in results if r.phase == "verify")
    assert "1 high or critical" in verify.message  # only the tool-level finding

    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert ("1 model finding rests only on documentation (design specs, plans, READMEs or "
            "changelogs), not on code" in doc)
    low = doc.split("### Low (")[1].split("\n## ")[0]
    assert f"| {PLAN_TITLE} | security | model (documentation) |" in low


def test_findings_document_details_a_documentation_finding(engagement, tmp_path):
    ingest_tool(engagement, "jobs", str(_repo(tmp_path)), "files")
    ctx, _, _ = _run_detailed(engagement)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    section = doc.split(f"#### {PLAN_TITLE}")[1].split("\n#### ")[0]
    assert "source: model (documentation)" in section
    assert ("**Documentation only.** Every piece of evidence is documentation, so this "
            "describes a plan or a document, not shipped code; capped at low from high."
            in section)


def _run_detailed(engagement):
    engagement.config.report.detail_from = "info"
    stub = StubBackend({
        "UnitExtraction": _unit, "ModuleRollup": NO_FINDINGS_MODULE, "ToolRollup": TOOL,
        "DirectoryRollup": DIRECTORY,
        "Verdict": json.dumps({"verdict": "confirmed", "reason": "checked the lines"}),
        "prose": "PROSE"})
    ctx = build_context(engagement, "jobs", budget=BudgetTracker(None))
    phases = [InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
              ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
              RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
              RenderPhase(backend=stub)]
    results = PhaseRunner(phases).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results)
    return ctx, stub, results


def test_a_rerated_documentation_finding_counts_as_high_in_the_document(engagement, tmp_path):
    ctx, stub, _ = _run(engagement, tmp_path)
    mf = read_artifact(ctx.paths.model_findings, ModelFindings).data
    plan = next(f for f in mf.findings if f.title == PLAN_TITLE)
    engagement.config.triage = TriageConfig.model_validate({"reviewer": "K. Lead", "findings": {
        plan.id: {"severity": "high", "reason": "The plan is what shipped."}}})
    assert RenderPhase(backend=stub).run(ctx).status == PhaseStatus.ok
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    high = doc.split("### High (")[1].split("\n### ")[0]
    assert PLAN_TITLE in high and "source: model (documentation)" in high
    assert "**Re-rated.** low → high by K. Lead" in high
    assert ("1 model finding rests only on documentation" in doc)
    # the summary sentence stays true of a finding no longer at low
    assert ('so verification capped it at low and marked it "model (documentation)"; the '
            "reviewer has since re-rated it." in doc)


def test_documents_without_documentation_findings_say_nothing_new(ingested):
    """No sentence, label or count appears when no finding rests on documentation."""
    from tests.test_render_documents import _run_all, _stub

    eng, tool = ingested
    ctx, _ = _run_all(eng, tool, _stub())
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "documentation" not in doc.lower().replace("documentation, configuration", "")


# --- exports and the brief -------------------------------------------------------------------

def test_sarif_and_csv_say_a_finding_rests_on_documentation():
    doc = _f()
    cap_documentation_findings([doc])
    code = _f("t", "app.py")
    sarif = findings_data.sarif_documents("t", [doc, code])[0]
    results = sarif["runs"][0]["results"]
    assert results[0]["properties"]["basis"] == "documentation"
    assert "basis" not in results[1]["properties"]
    text = findings_data.csv_text([doc, code])
    assert text.splitlines()[0].split(",") == list(findings_data.CSV_COLUMNS)
    assert "Documentation only: every piece of evidence is documentation" in text
    assert text.count("Documentation only") == 1


def test_brief_counts_documentation_findings_per_tool_and_in_total(engagement, synthetic_repo):
    from tests.test_compare_phase import _compare_stub, _two_tools
    from unvarnish.phases.compare import load_tool_inputs
    from unvarnish.render.brief import build_brief_context
    from unvarnish.render.markdown import make_env, render_document

    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    alpha, beta = (load_tool_inputs(engagement, t) for t in ("alpha", "beta"))
    plain = build_brief_context(engagement, [alpha, beta], [])
    assert plain["totals"]["documentation"] == 0
    plain_doc = render_document(make_env(), "brief.md.j2",
                                {**plain, "prose": {"portfolio_summary": "Summary."}})
    assert "documentation" not in plain_doc.lower()

    capped = [_f(f"Plan issue {n}") for n in range(2)]
    cap_documentation_findings(capped)
    alpha.model_findings = ModelFindings(tool="alpha", findings=capped)
    beta.model_findings = ModelFindings(tool="beta", findings=[capped[0].model_copy(
        update={"tool": "beta"})])
    ctx = build_brief_context(engagement, [alpha, beta], [])
    assert [r["documentation"] for r in ctx["rows"]] == [2, 1]
    assert ctx["totals"]["documentation"] == 3
    doc = render_document(make_env(), "brief.md.j2",
                          {**ctx, "prose": {"portfolio_summary": "Summary."}})
    assert ("3 of these findings (`alpha` 2, `beta` 1) rest only on documentation (design "
            "specs, plans, READMEs or changelogs), not on code, and verification capped them "
            "at low." in doc)

    # one re-rated by the reviewer: the sentence says so rather than calling it low, and the
    # top-findings table, which it now heads, still marks it
    alpha.triage = TriageConfig.model_validate({"reviewer": "K. Lead", "findings": {
        capped[0].id: {"severity": "critical", "reason": "The plan is what shipped."}}})
    ctx = build_brief_context(engagement, [alpha, beta], [])
    doc = render_document(make_env(), "brief.md.j2",
                          {**ctx, "prose": {"portfolio_summary": "Summary."}})
    assert ("not on code, and verification capped them at low (the reviewer has since "
            "re-rated 1)." in doc)
    top = doc.split("| # | Severity | Finding |")[1].split("\n\n")[0]
    assert "| 1 | critical | Plan issue 0 (documentation) | `alpha` |" in top
    assert "Plan issue 1" not in top and "(documentation)" not in top.replace(
        "Plan issue 0 (documentation)", "")


def test_status_cell_counts_documentation_only_findings(engagement, tmp_path):
    from unvarnish.cli import _phase_cell

    ctx, _, _ = _run(engagement, tmp_path)
    cell = _phase_cell(VerifyPhase(), ctx)
    assert ", 1 on documentation only" in cell


def test_the_verifier_is_shown_code_evidence_only():
    from unvarnish.phases.verify import for_verifier

    mixed = _f("t", PLAN, "app.py", ".")
    assert [e.path for e in for_verifier(mixed).evidence] == ["app.py", "."]
    assert [e.path for e in mixed.evidence] == [PLAN, "app.py", "."]  # the finding keeps all
    code = _f("t", "app.py", ".")
    assert for_verifier(code) is code
    doc_only = _f()
    assert for_verifier(doc_only) is doc_only


def test_documentation_only_counts_a_root_cause_group_once(engagement, tmp_path):
    """Two documents stating one claim are capped, then grouped by root cause (UNVAR-185)
    into one finding: `unvarnish status` must count it once, as findings.md does, not once
    per document beside a findings count that already counts the group once."""
    from unvarnish.cli import _phase_cell

    root = _repo(tmp_path)
    (root / "docs" / "runner.md").write_text(PLAN_TEXT, encoding="utf-8")
    ingest_tool(engagement, "jobs", str(root), "files")
    stub = StubBackend({
        "UnitExtraction": _unit, "ModuleRollup": NO_FINDINGS_MODULE, "ToolRollup": TOOL,
        "DirectoryRollup": DIRECTORY,
        "Verdict": json.dumps({"verdict": "confirmed", "reason": "checked the lines"}),
        "prose": "PROSE"})
    ctx = build_context(engagement, "jobs", budget=BudgetTracker(None))
    phases = [InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
              ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
              RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
              RenderPhase(backend=stub)]
    results = PhaseRunner(phases).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    mf = read_artifact(ctx.paths.model_findings, ModelFindings).data
    capped = [f for f in mf.findings if f.basis == "documentation"]
    assert len(capped) == 1 and len(capped[0].also_seen_at) == 1  # one group of two
    assert mf.documentation_only == 1
    verify = next(r for r in results if r.phase == "verify")
    # the message counts findings as reported, as its other counts do
    assert "2 on documentation only (capped at low)" in verify.message
    assert ", 1 on documentation only" in _phase_cell(VerifyPhase(), ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "1 model finding rests only on documentation" in doc
