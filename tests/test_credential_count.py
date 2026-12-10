""""Credential-like values" count credential matches only (UNVAR-188): gitleaks results and
the built-in credential rules, never the scanner-suppression finding, which reports a
`.gitleaksignore` in the source, not a secret."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import LEAKED_KEY, _commit, _git
from tests.stub_backend import StubBackend
from unvarnish.analysis.comparison import risk_row
from unvarnish.config import TriageConfig
from unvarnish.engagement import Engagement
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.compare import EngagementContext, RenderBriefPhase, load_tool_inputs
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.render.prose import BLOCKS, CREDENTIAL_COUNT_RULE
from unvarnish.scanners.secrets import RULES, credential_counts, is_credential_finding
from unvarnish.schemas.finding import Evidence, Finding

TOOL = "vault"
IGNORE = "# confirmed false positives\nabc123def456:config/settings.py:generic-api-key:4\n"


def _repo(root: Path, *, key: bool) -> Path:
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / ".gitleaksignore").write_text(IGNORE, encoding="utf-8")
    body = f'AWS_ACCESS_KEY_ID = "{LEAKED_KEY}"\n' if key else 'REGION = "eu-west-2"\n'
    (root / "app.py").write_text(f"import os\n{body}\n\ndef main():\n    return 1\n",
                                 encoding="utf-8")
    _commit(root, "initial", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    return root


def _scan(engagement: Engagement, repo: Path, backend=None):
    ingest_tool(engagement, TOOL, str(repo), "repo")
    ctx = build_context(engagement, TOOL, budget=BudgetTracker(None))
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(),
                           RenderPhase(backend=backend)]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    return ctx


def _rerender(ctx) -> None:
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)


def _risk(engagement: Engagement) -> tuple[int, int]:
    i = load_tool_inputs(engagement, TOOL)
    row = risk_row(i.tool, i.census, i.metrics, i.git, i.scan, i.model_findings, i.deps,
                   triage=i.triage, extra=i.extra)
    return row.secrets_current, row.secrets_history


def _secrets_row(ctx) -> str:
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    return next(line for line in doc.splitlines()
                if line.startswith("| Secrets (current / history only) |"))


def _facts(stub: StubBackend, instruction: str) -> tuple[str, dict]:
    req = next(r for r in stub.requests
               if r.schema_name == "prose" and r.messages[0].content.startswith(instruction))
    body = req.messages[0].content
    return body, json.loads(body.split("Facts (JSON):\n", 1)[1])


# --- acceptance criterion 3: the count in the risk row and findings.md -------------------------

def test_a_suppression_file_alone_counts_no_credential(engagement, tmp_path):
    ctx = _scan(engagement, _repo(tmp_path / "repo", key=False))
    scan = load_tool_inputs(engagement, TOOL).scan.findings
    # the suppression file is still reported, as a finding of the secrets scanner...
    assert [f.tags for f in scan if f.scanner == "secrets"] == [["suppression"]]
    # ...but it is not a credential-like value
    assert _risk(engagement) == (0, 0)
    assert _secrets_row(ctx) == "| Secrets (current / history only) | 0 / 0 |"


def test_one_credential_beside_a_suppression_file_counts_one(engagement, tmp_path):
    ctx = _scan(engagement, _repo(tmp_path / "repo", key=True))
    scan = load_tool_inputs(engagement, TOOL).scan.findings
    assert any("suppression" in f.tags for f in scan)
    assert _risk(engagement) == (1, 0)
    assert _secrets_row(ctx) == "| Secrets (current / history only) | 1 / 0 |"


def test_dismissing_the_credential_counts_zero(engagement, tmp_path):
    ctx = _scan(engagement, _repo(tmp_path / "repo", key=True))
    scan = load_tool_inputs(engagement, TOOL).scan.findings
    key = next(f for f in scan if "aws_access_key" in f.tags)
    engagement.config.triage = TriageConfig.model_validate({"findings": {
        key.id: {"status": "false_positive", "reason": "A revoked test key."}}})
    _rerender(ctx)
    assert _risk(engagement) == (0, 0)
    assert _secrets_row(ctx) == "| Secrets (current / history only) | 0 / 0 |"


# --- acceptance criterion 2: the prose prompts get the corrected count --------------------------

def test_executive_summary_and_brief_prompts_carry_zero_and_the_rule(engagement, tmp_path):
    stub = StubBackend({"prose": "Summary."})
    _scan(engagement, _repo(tmp_path / "repo", key=False), backend=stub)
    body, facts = _facts(stub, BLOCKS["executive_summary"].instruction)
    assert facts["secrets"] == {"current": 0, "in_history": 0}
    assert CREDENTIAL_COUNT_RULE in body

    res = RenderBriefPhase(backend=stub).run(
        EngagementContext(engagement=engagement, budget=BudgetTracker(None)))
    assert res.status == PhaseStatus.ok, res
    body, facts = _facts(stub, BLOCKS["portfolio_summary"].instruction)
    assert facts["credential_like_values"] == {
        "working_tree": 0, "git_history_only": 0}
    assert CREDENTIAL_COUNT_RULE in body
    assert "| Credential-like values (secrets scanner) | 0 in the working tree, 0 only in " \
           "git history |" in engagement.brief_doc.read_text(encoding="utf-8")


def test_the_rule_says_secrets_are_present_only_above_zero():
    text = CREDENTIAL_COUNT_RULE.lower()
    assert "zero" in text and "present" in text
    for name in ("executive_summary", "portfolio_summary"):
        assert CREDENTIAL_COUNT_RULE in BLOCKS[name].instruction, name


def test_the_rule_still_lets_a_listed_finding_name_a_credential():
    # The count is the secrets scanner's; a live finding from elsewhere (a model finding of a
    # hardcoded password, or one the scanner's rules missed) is a headline risk, and a zero
    # count must not tell the summary to leave it out.
    text = CREDENTIAL_COUNT_RULE.lower()
    assert "secrets scanner" in text
    assert "except where a listed finding itself reports one" in text


# --- the shared helper ----------------------------------------------------------------------------

def _secrets(*tags: str, title: str = "T", scanner: str = "secrets") -> Finding:
    return Finding(tool="t", category="security", severity="high", title=title, summary="s",
                   impact="i", remediation="r", source="scanner", scanner=scanner,
                   tags=list(tags), evidence=[Evidence(path="a.py", line_start=1)])


def test_is_credential_finding_over_every_kind_of_secrets_finding():
    gitleaks = _secrets("gitleaks", "aws-access-token")
    gitleaks_history = _secrets("gitleaks", "generic-api-key", "history")
    gitleaks_listed = _secrets("gitleaks", "generic-api-key", "suppressed")  # rated low, kept
    builtin = _secrets("aws_access_key")
    builtin_history = _secrets("connection_string", "history")
    rated = _secrets("generic_assignment", "test-credential")
    old_history = _secrets("private_key", title="Private key in git history")  # older artifact
    suppression = _secrets("suppression")
    unknown = _secrets("something-new")
    untagged = _secrets()
    other_scanner = _secrets("aws_access_key", scanner="client_exposure")
    for f in (gitleaks, gitleaks_history, gitleaks_listed, builtin, builtin_history, rated,
              old_history):
        assert is_credential_finding(f), f.tags
    for f in (suppression, unknown, untagged, other_scanner):
        assert not is_credential_finding(f), f.tags
    every = [gitleaks, gitleaks_history, gitleaks_listed, builtin, builtin_history, rated,
             old_history, suppression, unknown, untagged, other_scanner]
    assert credential_counts(every) == (4, 3)
    assert credential_counts([suppression]) == (0, 0)
    assert credential_counts([unknown]) == (0, 0)


@pytest.mark.parametrize("name", [r.name for r in RULES])
def test_every_built_in_rule_counts_as_a_credential(name):
    assert is_credential_finding(_secrets(name))
    assert credential_counts([_secrets(name), _secrets(name, "history")]) == (1, 1)


def test_the_suppression_finding_counts_zero():
    assert not is_credential_finding(_secrets("suppression"))
    assert credential_counts([_secrets("suppression")]) == (0, 0)


def test_risk_row_version_is_part_of_the_compare_hash(engagement, monkeypatch):
    from unvarnish.phases import compare

    ectx = EngagementContext(engagement=engagement, budget=BudgetTracker(None))
    before = compare.ComparePhase().inputs_hash(ectx)
    monkeypatch.setattr(compare, "RISK_ROW_VERSION", "1999-01-01.1")
    assert compare.ComparePhase().inputs_hash(ectx) != before
