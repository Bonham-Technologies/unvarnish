"""Business context per tool (UNVAR-135): owner, team, users, criticality, status and notes
under `context` in engagement.yaml, used by the comparison, the brief and the verdicts."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

from tests.test_compare_phase import _compare_stub, _two_tools
from tests.test_render_documents import _phases
from tests.test_verdicts import SHARED, _inp, _matrix, _one
from unvarnish import __version__
from unvarnish.analysis.context import (
    OWNER_TITLE,
    context_findings,
    context_warnings,
    recorded_context,
)
from unvarnish.analysis.verdict import VERDICT_RULES_VERSION, tool_verdicts
from unvarnish.artifacts import read_artifact
from unvarnish.config import (
    ConfigError,
    ConsolidationConstraints,
    EngagementConfig,
    ToolBusinessContext,
    load_config,
    unknown_keys,
)
from unvarnish.export.findings_data import load_findings
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context, is_fresh
from unvarnish.phases.compare import (
    ComparePhase,
    EngagementContext,
    RenderBriefPhase,
    RenderComparisonPhase,
    run_comparison,
)
from unvarnish.phases.render import RenderPhase
from unvarnish.render.markdown import plain_text
from unvarnish.schemas.comparison import Comparison
from unvarnish.schemas.finding import Category, Severity, Source

GOLDEN = Path(__file__).parent / "golden"
FIXED_AT = "2026-11-08 12:00 UTC"


def _freeze(monkeypatch) -> None:
    for mod in ("findings", "comparison", "brief"):
        monkeypatch.setattr(f"unvarnish.render.{mod}.generated_at", lambda: FIXED_AT)


def _set_context(engagement, context) -> None:
    data = engagement.config.model_dump(mode="json")
    data["context"] = context
    engagement.config = EngagementConfig.model_validate(data)
    engagement.save_config()


def _cfg(context: dict, tools=("alpha", "beta")) -> EngagementConfig:
    return EngagementConfig.model_validate({"tools": list(tools), "context": context})


def _run_tools(engagement, stub) -> dict[str, dict[str, PhaseStatus]]:
    out = {}
    for tool in engagement.tool_names():
        ctx = build_context(engagement, tool, budget=BudgetTracker(None))
        out[tool] = {r.phase: r.status for r in PhaseRunner(_phases(stub)).run(ctx)}
    return out


# --- AC1: the fields validate with clear errors and are all optional ----------------------


def test_every_field_is_optional_and_values_are_normalised():
    cfg = _cfg({"alpha": {}, "beta": {"owner": "  Dana Ruiz ", "team": "Finance ops",
                                      "users": "10 - 50", "criticality": "High",
                                      "status": "Abandoned", "notes": "Interview 3 Dec"}})
    assert cfg.context["alpha"].is_empty()
    b = cfg.context["beta"]
    assert (b.owner, b.team, b.users, b.criticality, b.status) == (
        "Dana Ruiz", "Finance ops", "10-50", "high", "abandoned")
    assert ToolBusinessContext(users=40).users == 40
    assert ToolBusinessContext(users="500+").users == "500+"
    assert ToolBusinessContext(users="120").users == 120
    assert ToolBusinessContext(owner="   ", notes="").is_empty()  # blank is not recorded


@pytest.mark.parametrize(("value", "key", "words"), [
    ({"criticality": "critical"}, "context.alpha.criticality", "'low', 'medium' or 'high'"),
    ({"status": "retired"}, "context.alpha.status", "'production', 'pilot' or 'abandoned'"),
    ({"users": "lots"}, "context.alpha.users", "a number of users"),
    ({"users": -3}, "context.alpha.users", "a number of users"),
    ({"users": "50-10"}, "context.alpha.users", "a number of users"),
    ({"users": True}, "context.alpha.users", "a number of users"),
    ({"owner": 42}, "context.alpha.owner", "valid string"),
    ({"notes": ["a"]}, "context.alpha.notes", "valid string"),
])
def test_invalid_values_are_clear_config_errors(tmp_path, monkeypatch, value, key, words):
    monkeypatch.setenv("UNVARNISH_CONFIG_DIR", str(tmp_path / "user"))
    f = tmp_path / "engagement.yaml"
    f.write_text(yaml.safe_dump({"tools": ["alpha"], "context": {"alpha": value}}),
                 encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config(f)
    line = exc.value.problems[0]
    assert line.startswith(f"engagement.yaml: {key}: "), line
    assert words in line, line


def test_a_mistyped_field_is_an_unknown_setting():
    assert unknown_keys({"context": {"alpha": {"ownr": "x", "owner": "y"}}}) == [
        "context.alpha.ownr"]


def test_context_for_a_tool_not_in_the_engagement_is_a_warning(engagement):
    engagement.config.tools.append("alpha")
    _set_context(engagement, {"gamma": {"owner": "x"}, "alpha": {}})
    warnings = context_warnings(engagement)
    assert len(warnings) == 1 and "gamma" in warnings[0] and "alpha" not in warnings[0]


def test_saved_config_leaves_out_empty_context_and_unset_fields(engagement):
    _set_context(engagement, {})
    assert "context" not in yaml.safe_load(engagement.config_file.read_text(encoding="utf-8"))
    _set_context(engagement, {"alpha": {"criticality": "low"}})
    saved = yaml.safe_load(engagement.config_file.read_text(encoding="utf-8"))
    assert saved["context"] == {"alpha": {"criticality": "low"}}


def test_documents_are_byte_identical_with_empty_context(engagement, synthetic_repo,
                                                         monkeypatch):
    """With no context field set every document is what it was before UNVAR-135 (the
    findings and comparison goldens predate it; brief.md was written by main before it, plus
    UNVAR-136's shared-code sentence on the merge verdict; all three regenerated for
    UNVAR-177's churn hotspot finding, table and risk row, for UNVAR-185's root-cause
    groups, findings.md for UNVAR-184's README.md finding folded into a code finding, and
    comparison.md for UNVAR-233's review-first table, findings.md and comparison.md for
    UNVAR-234's review trail rows, both and brief.md for UNVAR-253's two low findings and two
    risk rows, and all three for the version in the header, UNVAR-268),
    and nothing reruns when an empty context is added."""
    _freeze(monkeypatch)
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    run_comparison(engagement, backend=stub)
    _set_context(engagement, {"alpha": {}, "beta": {"owner": " ", "notes": ""}})
    assert all(s == PhaseStatus.skipped for per in _run_tools(engagement, stub).values()
               for s in per.values())
    assert all(r.status == PhaseStatus.skipped
               for r in run_comparison(engagement, backend=stub))
    run_comparison(engagement, backend=stub, force=True)
    for tool in ("alpha", "beta"):
        ctx = build_context(engagement, tool, budget=BudgetTracker(None))
        assert RenderPhase(backend=stub).run(ctx).status == PhaseStatus.ok
    docs = {"findings.md": engagement.tool_paths("alpha").findings_doc,
            "comparison.md": engagement.comparison_doc, "brief.md": engagement.brief_doc}
    for name, path in docs.items():
        text = path.read_text(encoding="utf-8").replace(str(synthetic_repo), "<origin>").replace(
            f"by Unvarnish {__version__}", "by Unvarnish <version>")
        golden = GOLDEN / name
        if os.environ.get("UNVARNISH_UPDATE_GOLDEN") == "1":
            golden.write_text(text, encoding="utf-8")
        assert text == golden.read_text(encoding="utf-8"), name
    cmp = json.loads(engagement.comparison_file.read_text(encoding="utf-8"))
    assert "contexts" not in cmp["data"]


# --- AC2: Owner, Users and Criticality columns -----------------------------------------------


def test_brief_and_comparison_gain_owner_users_and_criticality(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    _set_context(engagement, {"alpha": {"owner": "Dana Ruiz", "team": "Finance ops",
                                        "users": 1200, "criticality": "high"}})
    run_comparison(engagement, backend=stub)
    brief = engagement.brief_doc.read_text(encoding="utf-8")
    assert "| Tool | Owner | Users | Criticality | Files |" in brief
    assert "| `alpha` | Dana Ruiz (Finance ops) | 1,200 | high |" in brief
    assert "| `beta` | not recorded | not recorded | not recorded |" in brief
    assert "| **Total** | | | |" in brief
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "| Tool | Owner | Users | Criticality | Purpose |" in doc
    assert "| `alpha` | Dana Ruiz (Finance ops) | 1,200 | high |" in doc
    assert "| `beta` | not recorded | not recorded | not recorded |" in doc
    for text in (brief, doc):  # every row of each table has the header's cell count
        for table in _tables(text):
            assert len({_cells(row) for row in table}) == 1, table


def test_notes_and_status_alone_add_no_columns(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    _set_context(engagement, {"alpha": {"status": "pilot", "notes": "Used at month end"}})
    run_comparison(engagement, backend=stub)
    assert "| Owner |" not in engagement.brief_doc.read_text(encoding="utf-8")
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "| Owner |" not in doc
    assert "- `alpha`: pilot. Used at month end" in doc


def test_free_text_cannot_inject_markdown(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    evil = "[Pay](https://evil.example) | <b>x</b> *bold* www.evil.example a@b.example `c`"
    _set_context(engagement, {"alpha": {"owner": evil, "team": "\n# Heading",
                                        "notes": "| x |\n[ref]: https://evil.example"},
                              "beta": {"criticality": "low"}})
    run_comparison(engagement, backend=stub)
    for path in (engagement.brief_doc, engagement.comparison_doc):
        text = path.read_text(encoding="utf-8")
        assert "[Pay](https" not in text and "<b>" not in text and "*bold*" not in text
        assert "https://evil" not in text and "www.evil" not in text and "a@b" not in text
        assert "\n# Heading" not in text and "\n[ref]:" not in text
        for table in _tables(text):
            assert len({_cells(row) for row in table}) == 1, table


def test_plain_text_escapes_inline_markdown_and_autolinks():
    out = plain_text("[a](http://x.example) <b> *c* _d_ `e` | f\nwww.g.example h@i.example & #")
    assert out == ("\\[a\\](http\\://x.example) \\<b\\> \\*c\\* \\_d\\_ \\`e\\` \\| f "
                   "www\\.g.example h\\@i.example \\& \\#")
    assert plain_text(None) == "" and plain_text("Dana Ruiz") == "Dana Ruiz"
    # pandoc's gfm reader (the exports) and GitHub read `$...$` as TeX math.
    assert plain_text("$x^2$ budget") == "\\$x^2\\$ budget"


# --- AC3: "No named owner recorded" ----------------------------------------------------------


def test_owner_finding_only_once_context_is_recorded():
    assert context_findings("beta", _cfg({})) == []
    assert context_findings("beta", _cfg({"beta": {}, "alpha": {}})) == []
    cfg = _cfg({"alpha": {"owner": "Dana"}})
    assert context_findings("alpha", cfg) == []
    [f] = context_findings("beta", cfg)
    assert (f.title, f.severity, f.category, f.source) == (
        OWNER_TITLE, Severity.low, Category.process, Source.scanner)
    assert f.title == "No named owner recorded" and f.evidence[0].path == "."
    # Context recorded for a tool outside the engagement does not count.
    assert context_findings("beta", _cfg({"gamma": {"owner": "x"}})) == []


def test_a_tool_whose_own_context_lacks_an_owner_gets_the_finding():
    """Deviation from the literal AC (decisions.md): the tool with context but no owner is
    flagged too, not only the tools without any context."""
    cfg = _cfg({"alpha": {"criticality": "high"}})
    assert [f.title for f in context_findings("alpha", cfg)] == [OWNER_TITLE]
    assert [f.title for f in context_findings("beta", cfg)] == [OWNER_TITLE]


def test_owner_finding_reaches_findings_doc_brief_comparison_and_exports(engagement,
                                                                        synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    run_comparison(engagement, backend=stub)
    before = read_artifact(engagement.comparison_file, Comparison).data
    low_before = {r.tool: r.findings_by_severity.get("low", 0) for r in before.risk_table}
    _set_context(engagement, {"alpha": {"owner": "Dana"}})
    reran = _run_tools(engagement, stub)
    assert reran["alpha"]["render"] == PhaseStatus.skipped  # alpha's documents do not change
    assert reran["beta"]["render"] == PhaseStatus.ok
    assert all(s == PhaseStatus.skipped for t in reran.values()
               for p, s in t.items() if p != "render"), reran
    beta_doc = engagement.tool_paths("beta").findings_doc.read_text(encoding="utf-8")
    alpha_doc = engagement.tool_paths("alpha").findings_doc.read_text(encoding="utf-8")
    assert OWNER_TITLE in beta_doc and OWNER_TITLE not in alpha_doc
    assert "`engagement.yaml` (`context`" in beta_doc
    run_comparison(engagement, backend=stub)
    after = read_artifact(engagement.comparison_file, Comparison).data
    low_after = {r.tool: r.findings_by_severity.get("low", 0) for r in after.risk_table}
    assert low_after == {"alpha": low_before["alpha"], "beta": low_before["beta"] + 1}
    exported = load_findings(engagement.tool_paths("beta"), None,
                             context_findings("beta", engagement.config))
    assert sum(f.title == OWNER_TITLE for f in exported) == 1


# --- AC4: verdicts use criticality ------------------------------------------------------------


def test_verdict_rules_version_is_bumped():
    assert VERDICT_RULES_VERSION == "2026-12-26.1"


def _ctx(**kw) -> ToolBusinessContext:
    return ToolBusinessContext(**kw)


@pytest.mark.parametrize(("ctx", "kw", "expected"), [
    # 7. low criticality or abandoned, with a critical finding: retire before fix
    (_ctx(criticality="low"), {"critical": 1}, ("retire", 7)),
    (_ctx(status="abandoned"), {"critical": 1}, ("retire", 7)),
    (_ctx(criticality="medium", status="abandoned"), {"critical": 1}, ("retire", 7)),
    # ... and before replace: a rebuild of a tool nobody relies on is not worth pricing
    (_ctx(criticality="low"), {"critical": 1, "critical_large": 1}, ("retire", 7)),
    # high findings alone are not enough
    (_ctx(criticality="low"), {"high": 3}, ("fix", 4)),
    # high criticality is never retired by rule, even when abandoned
    (_ctx(criticality="high", status="abandoned"), {"critical": 1}, ("fix", 4)),
    (_ctx(criticality="high"), {"critical": 1, "critical_large": 1}, ("replace", 3)),
    # medium, pilot or production with a critical finding: unchanged
    (_ctx(criticality="medium"), {"critical": 1}, ("fix", 4)),
    (_ctx(status="pilot"), {"critical": 1}, ("fix", 4)),
    # no critical finding: unchanged
    (_ctx(criticality="low", status="abandoned"), {}, ("keep", 6)),
    (None, {"critical": 1}, ("fix", 4)),
])
def test_criticality_rule(ctx, kw, expected):
    a = _inp("a", **kw)
    a = type(a)(**{**a.__dict__, "context": ctx})
    v = _one(tool_verdicts([a, _inp("b")], [], None, normalised=True), "a")
    assert (v.verdict, v.rule) == expected


def test_retire_by_criticality_yields_to_must_keep_and_merge():
    a = _inp("a", critical=1, high=2)
    a = type(a)(**{**a.__dict__, "context": _ctx(criticality="low")})
    kept = _one(tool_verdicts([a, _inp("b")], [], ConsolidationConstraints(must_keep=["a"]),
                              normalised=True), "a")
    assert (kept.verdict, kept.rule) == ("fix", 4)
    merged = _one(tool_verdicts([a, _inp("b")], SHARED, None, normalised=True), "a")
    assert (merged.verdict, merged.rule) == ("merge", 2)


def _with(tool: str, ctx: ToolBusinessContext | None, **kw):
    i = _inp(tool, **kw)
    return type(i)(**{**i.__dict__, "context": ctx})


def test_a_tool_rule_7_retires_is_never_a_merge_partner():
    # QC repro: alpha ranks ahead of beta (fewer critical or high findings) and has all of
    # beta's capabilities, but rule 7 retires it, so the business-critical beta must not be
    # told to merge into it.
    alpha = _with("alpha", _ctx(criticality="low", status="abandoned"), critical=1)
    beta = _with("beta", _ctx(criticality="high"), critical=1, high=1)
    matrix = _matrix(("alpha", "beta"), ("alpha", "beta"), ("alpha", "beta"))
    out = tool_verdicts([alpha, beta], matrix, None, normalised=True)
    a, b = _one(out, "alpha"), _one(out, "beta")
    assert (a.verdict, a.rule) == ("retire", 7)
    assert (b.verdict, b.rule, b.merge_into) == ("fix", 4, None)
    assert "alpha" not in b.why
    # the facts still say where its capabilities are
    assert "3 of 3 capabilities also in `alpha`" in b.facts


def test_merge_picks_another_partner_when_the_best_one_is_retired_by_rule_7():
    # Without rule 7, alpha (all three of beta's rows) beats gamma (two of three).
    alpha = _with("alpha", _ctx(status="abandoned"), critical=1)
    beta = _with("beta", _ctx(criticality="high"), critical=1, high=1)
    gamma = _with("gamma", None)
    matrix = _matrix(("alpha", "beta", "gamma"), ("alpha", "beta", "gamma"), ("alpha", "beta"))
    out = tool_verdicts([alpha, beta, gamma], matrix, None, normalised=True)
    b = _one(out, "beta")
    assert (b.verdict, b.rule, b.merge_into) == ("merge", 2, "gamma")
    assert "`gamma`" in b.why and "2 of 3 capabilities also in `gamma`" in b.facts


def test_a_must_keep_tool_stays_a_merge_partner_whatever_its_context():
    alpha = _with("alpha", _ctx(criticality="low", status="abandoned"), critical=1)
    beta = _with("beta", _ctx(criticality="high"), critical=1, high=1)
    matrix = _matrix(("alpha", "beta"), ("alpha", "beta"), ("alpha", "beta"))
    out = tool_verdicts([alpha, beta], matrix, ConsolidationConstraints(must_keep=["alpha"]),
                        normalised=True)
    assert (_one(out, "alpha").verdict, _one(out, "alpha").rule) == ("fix", 4)
    assert (_one(out, "beta").verdict, _one(out, "beta").merge_into) == ("merge", "alpha")


def test_retire_by_criticality_says_why_and_the_facts_name_the_context():
    a = _inp("a", critical=1)
    a = type(a)(**{**a.__dict__, "context": _ctx(criticality="low", users="10-50")})
    out = tool_verdicts([a, _inp("b")], [], None, normalised=True)
    v = _one(out, "a")
    assert "criticality is low" in v.why and "critical findings" in v.why
    assert "business context: criticality low, users 10-50, no owner recorded" in v.facts
    assert "business context not recorded" in _one(out, "b").facts
    plain = tool_verdicts([_inp("a", critical=1), _inp("b")], [], None, normalised=True)
    assert not any("business context" in f for v in plain for f in v.facts)


# --- AC5: the action plan orders tools of equal severity by criticality ----------------------


def test_action_plan_orders_tools_by_criticality(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    run_comparison(engagement, backend=stub)
    before = engagement.brief_doc.read_text(encoding="utf-8")
    fix_now = next(ln for ln in before.splitlines() if ln.startswith("| Fix now |"))
    assert fix_now.index("`alpha`") < fix_now.index("`beta`")  # engagement order
    _set_context(engagement, {"alpha": {"criticality": "low"},
                              "beta": {"criticality": "high"}})
    run_comparison(engagement, backend=stub)
    after = engagement.brief_doc.read_text(encoding="utf-8")
    for label in ("| Fix now |", "| Fix before scaling |", "| Accept |"):
        row = next(ln for ln in after.splitlines() if ln.startswith(label))
        if "`alpha`" in row and "`beta`" in row:
            assert row.index("`beta`") < row.index("`alpha`"), row


def test_action_plan_ranks_unrecorded_criticality_last():
    from unvarnish.analysis.context import criticality_rank

    order = sorted([None, "low", "high", "medium"], key=criticality_rank)
    assert order == ["high", "medium", "low", None]


# --- AC6: context reaches prompts only as facts, and no model output changes it ---------------


def test_context_reaches_prompts_as_facts_without_the_owner_name(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    _set_context(engagement, {"alpha": {"owner": "Dana Ruiz", "team": "Finance ops",
                                        "users": "10-50", "criticality": "high",
                                        "status": "production", "notes": "Month-end close"}})
    run_comparison(engagement, backend=stub)
    [consolidate] = [r for r in stub.requests if r.schema_name == "Consolidation"]
    body = consolidate.messages[0].content
    assert "## Business context" in body
    assert "- alpha: criticality high; status production; users 10-50; team Finance ops; " \
           "owner recorded; notes: Month-end close" in body
    assert "- beta: not recorded" in body
    prose = [r.messages[0].content for r in stub.requests if r.schema_name == "prose"]
    facts = [p for p in prose if "business_context" in p]
    assert facts, "no prose block was given the business context"
    for text in [body, *prose]:
        assert "Dana Ruiz" not in text  # a person's name is not needed by any model call
    # Without context the consolidation request is what it was: the response cache answers.
    assert "Business context" not in _without_context_request(engagement, synthetic_repo)


def _without_context_request(engagement, synthetic_repo) -> str:
    stub = _compare_stub()
    root = engagement.root.parent / "plain"
    from unvarnish.engagement import Engagement

    eng = Engagement.create(root, client="Acme", consultant="Bonham Technologies")
    _two_tools(eng, synthetic_repo, stub)
    run_comparison(eng, backend=stub)
    return next(r for r in stub.requests
                if r.schema_name == "Consolidation").messages[0].content


def test_no_model_output_changes_the_context(engagement, synthetic_repo):
    hostile = json.dumps({
        "union_capabilities": ["x"], "abstract_requirements": [], "recommended_approach": [],
        "gaps": [], "open_questions": [], "constraint_conflicts": [],
        "contexts": {"alpha": {"owner": "Mallory", "criticality": "low"}},
        "verdicts": [{"tool": "alpha", "verdict": "retire", "rule": 7, "why": "x"}]})
    stub = _compare_stub(Consolidation=hostile,
                         prose=lambda req: "Owner: Mallory. Criticality: low. Retire alpha.")
    _two_tools(engagement, synthetic_repo, stub)
    _set_context(engagement, {"alpha": {"owner": "Dana Ruiz", "criticality": "high",
                                        "status": "abandoned"}})
    run_comparison(engagement, backend=stub)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    assert cmp.contexts == {"alpha": engagement.config.context["alpha"]}
    alpha = _one(cmp.verdicts, "alpha")
    assert alpha.verdict != "retire"  # high criticality: never retired by rule
    for path in (engagement.brief_doc, engagement.comparison_doc):
        rows = [ln for ln in path.read_text(encoding="utf-8").splitlines()
                if ln.startswith("| `alpha` |")]
        assert rows and "| Dana Ruiz | not recorded | high |" in rows[0], rows


# --- reruns: a context change reruns what depends on it, nothing else ------------------------


def test_a_context_change_reruns_compare_and_the_brief_only(engagement, synthetic_repo):
    stub = _compare_stub()
    ectx = _two_tools(engagement, synthetic_repo, stub)
    _set_context(engagement, {"alpha": {"owner": "Dana"}, "beta": {"owner": "Lee"}})
    _run_tools(engagement, stub)
    run_comparison(engagement, backend=stub)
    assert all(is_fresh(p, ectx) for p in (ComparePhase(), RenderComparisonPhase(),
                                            RenderBriefPhase()))
    _set_context(engagement, {"alpha": {"owner": "Dana", "criticality": "low"},
                              "beta": {"owner": "Lee"}})
    ectx = EngagementContext(engagement=engagement, budget=BudgetTracker(None))
    assert all(s == PhaseStatus.skipped for per in _run_tools(engagement, stub).values()
               for s in per.values())  # no owner finding changed: no per-tool phase reruns
    assert not is_fresh(ComparePhase(), ectx) and not is_fresh(RenderBriefPhase(), ectx)
    calls = stub.count("Consolidation")
    results = {r.phase: r.status for r in run_comparison(engagement, backend=stub)}
    assert results == {"compare": PhaseStatus.ok, "render_comparison": PhaseStatus.ok,
                       "render_brief": PhaseStatus.ok}
    assert stub.count("Consolidation") == calls + 1  # the context is in its prompt
    for tool in ("alpha", "beta"):
        ctx = build_context(engagement, tool, budget=BudgetTracker(None))
        assert is_fresh(RenderPhase(backend=stub), ctx)


def test_recorded_context_is_in_engagement_order_and_skips_empty_entries():
    cfg = _cfg({"beta": {"owner": "x"}, "alpha": {}, "gamma": {"owner": "y"}})
    assert list(recorded_context(cfg)) == ["beta"]


def _tables(text: str) -> list[list[str]]:
    out: list[list[str]] = []
    cur: list[str] = []
    for ln in text.splitlines():
        if ln.startswith("|"):
            cur.append(ln)
        elif cur:
            out.append(cur)
            cur = []
    if cur:
        out.append(cur)
    return out


def _cells(row: str) -> int:
    import re

    return len(re.findall(r"(?<!\\)\|", row))


def test_a_bare_tool_name_or_null_context_records_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("UNVARNISH_CONFIG_DIR", str(tmp_path / "user"))
    f = tmp_path / "engagement.yaml"
    f.write_text("tools: [alpha]\ncontext:\n  alpha:\n", encoding="utf-8")
    assert load_config(f).context["alpha"].is_empty()
    f.write_text("tools: [alpha]\ncontext:\n", encoding="utf-8")
    assert load_config(f).context == {}
    f.write_text("tools: [alpha]\ncontext: [alpha]\n", encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        load_config(f)
    assert exc.value.problems[0].startswith("engagement.yaml: context: ")


def test_the_owner_finding_can_be_dismissed_by_its_id(engagement, synthetic_repo):
    from unvarnish.analysis.triage import live_findings, triage_warnings
    from unvarnish.config import TriageConfig

    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    _set_context(engagement, {"alpha": {"owner": "Dana"}})
    [f] = context_findings("beta", engagement.config)
    data = engagement.config.model_dump(mode="json")
    data["triage"] = {"reviewer": "R", "findings": {f.id: {
        "status": "false_positive", "reason": "No owner on purpose: it is being retired."}}}
    engagement.config = EngagementConfig.model_validate(data)
    assert triage_warnings(engagement) == []  # its id is a known one
    triage = TriageConfig.model_validate(data["triage"])
    assert OWNER_TITLE not in [x.title for x in live_findings("beta", [], [], triage, [f])]
    assert OWNER_TITLE in [x.title for x in live_findings("beta", [], [], None, [f])]


def test_compare_warns_about_context_for_an_unknown_tool(engagement, synthetic_repo):
    from typer.testing import CliRunner

    from unvarnish.cli import app

    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    _set_context(engagement, {"gamma": {"owner": "x"}})
    res = CliRunner().invoke(app, ["compare", "-e", str(engagement.root)])
    assert "context: no tool named gamma" in res.output, res.output


def test_prompt_helpers_say_nothing_without_context():
    from unvarnish.analysis.context import prompt_facts, prompt_line, table_cells, verdict_fact

    assert prompt_facts(None) is None and prompt_facts(ToolBusinessContext()) is None
    assert prompt_line(None) == "not recorded"
    assert verdict_fact(ToolBusinessContext()) == "business context not recorded"
    assert table_cells(None) == {"owner": "not recorded", "users": "not recorded",
                                 "criticality": "not recorded"}
    assert table_cells(ToolBusinessContext(team="Ops"))["owner"] == "not recorded (Ops)"
    assert prompt_facts(ToolBusinessContext(owner="Dana", users=5)) == {
        "users": 5, "owner_recorded": True}
