"""Candidate verdict per tool (UNVAR-102): ordered rules, first match wins."""

from __future__ import annotations

from dataclasses import replace

import pytest

from tests.test_compare_phase import _compare_stub, _two_tools
from tests.test_render_documents import _phases
from unvarnish.analysis.verdict import VerdictInputs, tool_verdicts
from unvarnish.artifacts import read_artifact, write_artifact
from unvarnish.config import ConsolidationConstraints, EngagementConfig
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.compare import run_comparison
from unvarnish.schemas.comparison import Comparison, MatrixCell, MatrixRow
from unvarnish.schemas.scan import ScannerFindings


def _inp(tool: str, *, critical=0, high=0, critical_large=0, model=True, findings=True, kev=0,
         eol=0, bus=2) -> VerdictInputs:
    return VerdictInputs(tool=tool, model_analysed=model, model_findings=findings,
                         by_severity={"critical": critical, "high": high},
                         critical_large=critical_large, kev=kev, eol_past=eol, bus_factor=bus)


def _matrix(*rows: tuple[str, ...]) -> list[MatrixRow]:
    """One matrix row per tuple, holding a capability for each named tool."""
    tools = sorted({t for r in rows for t in r})
    return [MatrixRow(name=f"cap{n}", description="d", actor="a", tools_covering=len(r),
                      cells=[MatrixCell(tool=t, labels=["x"] if t in r else []) for t in tools])
            for n, r in enumerate(rows)]


def _one(verdicts, tool):
    return next(v for v in verdicts if v.tool == tool)


# Two tools sharing two of a's three capabilities; b is the healthier of the two.
SHARED = _matrix(("a", "b"), ("a", "b"), ("a",), ("b",))


@pytest.mark.parametrize(("inputs", "matrix", "constraints", "expected"), [
    # 1. retire constraint
    ([_inp("a"), _inp("b")], [], ConsolidationConstraints(retire=["A"]), ("retire", 1)),
    # 2. merge: most capabilities in a healthier tool
    ([_inp("a", high=2), _inp("b")], SHARED, None, ("merge", 2)),
    # 3. replace: a critical finding sized L or XL
    ([_inp("a", critical=1, critical_large=1), _inp("b")], [], None, ("replace", 3)),
    # 4. fix: any critical or high finding
    ([_inp("a", high=1), _inp("b")], [], None, ("fix", 4)),
    ([_inp("a", critical=1), _inp("b")], [], None, ("fix", 4)),  # critical below L: fix
    # 5. no model analysis and nothing to fix: not enough evidence
    ([_inp("a", model=False), _inp("b")], [], None, (None, 5)),
    # 6. keep
    ([_inp("a"), _inp("b")], [], None, ("keep", 6)),
])
def test_rule_table(inputs, matrix, constraints, expected):
    v = _one(tool_verdicts(inputs, matrix, constraints, normalised=True), "a")
    assert (v.verdict, v.rule) == expected
    assert v.why and 3 <= len(v.facts) <= 5


def test_first_match_wins_retire_beats_everything():
    v = _one(tool_verdicts([_inp("a", critical=1, critical_large=1, high=3), _inp("b")],
                           SHARED, ConsolidationConstraints(retire=["a"]), normalised=True), "a")
    assert v.verdict == "retire"
    assert v.facts[0] == "named in `consolidation.retire`"


def test_must_keep_is_never_retire_replace_or_merge():
    must = ConsolidationConstraints(must_keep=["a"], retire=["a"])
    inputs = [_inp("a", critical=1, critical_large=1, high=2), _inp("b")]
    v = _one(tool_verdicts(inputs, SHARED, must, normalised=True), "a")
    assert (v.verdict, v.rule) == ("fix", 4)
    assert "must_keep" in v.facts[0] and "retire" in v.facts[0]
    clean = _one(tool_verdicts([_inp("a"), _inp("b")], SHARED,
                               ConsolidationConstraints(must_keep=["a"]), normalised=True), "a")
    assert clean.verdict == "keep" and clean.facts[0].startswith("named in `consolidation.must")


def test_must_keep_says_so_in_the_why_line():
    """The brief shows only the why line, so a kept tool's constraint must be in it too."""
    fix = _one(tool_verdicts([_inp("a", critical=1, critical_large=1), _inp("b")], [],
                             ConsolidationConstraints(must_keep=["a"]), normalised=True), "a")
    assert fix.verdict == "fix" and "`consolidation.must_keep`" in fix.why
    both = _one(tool_verdicts([_inp("a"), _inp("b")], [],
                              ConsolidationConstraints(must_keep=["a"], retire=["a"]),
                              normalised=True), "a")
    assert both.verdict == "keep"
    assert "`consolidation.must_keep`" in both.why and "`consolidation.retire`" in both.why
    plain = _one(tool_verdicts([_inp("a"), _inp("b")], [], None, normalised=True), "a")
    assert "must_keep" not in plain.why


def test_must_keep_scanner_only_tool_is_not_enough_evidence():
    v = _one(tool_verdicts([_inp("a", model=False), _inp("b")], [],
                           ConsolidationConstraints(must_keep=["a"]), normalised=True), "a")
    assert v.verdict is None and v.rule == 5


def test_merge_names_its_target_and_the_target_falls_through():
    vs = tool_verdicts([_inp("a", high=2), _inp("b")], SHARED, None, normalised=True)
    a, b = _one(vs, "a"), _one(vs, "b")
    assert a.merge_into == "b" and "2 of 3 capabilities also in `b`" in a.facts
    assert b.verdict == "keep" and b.merge_into is None  # b shares 2 of 3 too, but is healthier


def test_merge_tie_exactly_half_is_not_a_majority():
    half = _matrix(("a", "b"), ("a",), ("b",), ("b",))
    v = _one(tool_verdicts([_inp("a", high=1), _inp("b")], half, None, normalised=True), "a")
    assert v.verdict == "fix"


def test_merge_tie_equal_health_goes_to_the_later_tool():
    """Equal critical+high and capability counts: the tool listed first in engagement.yaml is
    kept as the target and the later one merges into it."""
    same = _matrix(("a", "b"), ("a", "b"), ("a",), ("b",))
    vs = tool_verdicts([_inp("a"), _inp("b")], same, None, normalised=True)
    assert _one(vs, "a").verdict == "keep"
    assert (_one(vs, "b").verdict, _one(vs, "b").merge_into) == ("merge", "a")


def test_merge_tie_on_shared_count_picks_the_earlier_partner():
    m = _matrix(("c", "a"), ("c", "b"))  # c: 3 capabilities, 2 shared with a and with b
    m = [MatrixRow(name="x", description="d", actor="a", tools_covering=3,
                   cells=[MatrixCell(tool=t, labels=["x"]) for t in ("a", "b", "c")]), *m]
    vs = tool_verdicts([_inp("a"), _inp("b"), _inp("c", high=1)], m, None, normalised=True)
    assert _one(vs, "c").merge_into == "a"


def test_merge_partner_is_the_one_that_ranks_ahead_not_the_first_of_a_tie():
    """c shares two of its three capabilities with a and with b. a is listed first but ranks
    behind c (more critical and high findings), so c merges into b, which ranks ahead."""
    m = _matrix(("a", "b", "c"), ("a", "c"), ("b", "c"))
    vs = tool_verdicts([_inp("a", high=5), _inp("b"), _inp("c", high=1)], m, None,
                       normalised=True)
    c = _one(vs, "c")
    assert (c.verdict, c.rule, c.merge_into) == ("merge", 2, "b")
    assert "2 of 3 capabilities also in `b`" in c.facts
    assert _one(vs, "b").verdict == "keep"


def test_merge_partner_with_more_shared_rows_wins_among_those_ahead():
    """Both b and d rank ahead of c with a majority; d shares more rows, so c merges into d."""
    m = _matrix(("b", "c", "d"), ("c", "d"), ("b", "c", "d"), ("c",))
    vs = tool_verdicts([_inp("b"), _inp("c", high=1), _inp("d")], m, None, normalised=True)
    assert _one(vs, "c").merge_into == "d"


def test_merge_never_into_a_retired_tool():
    vs = tool_verdicts([_inp("a", high=2), _inp("b")], SHARED,
                       ConsolidationConstraints(retire=["b"]), normalised=True)
    assert _one(vs, "a").verdict == "fix" and _one(vs, "b").verdict == "retire"


def test_merge_never_into_a_tool_without_a_complete_model_analysis():
    """UNVAR-128: b has a tool model but `verify` did not finish, so its rank counts only its
    scanner findings; a must not merge into it, whatever the overlap."""
    full = _matrix(("a", "b"), ("a", "b"), ("a", "b"))
    vs = tool_verdicts([_inp("a", high=1), _inp("b", findings=False)], full, None,
                       normalised=True)
    a, b = _one(vs, "a"), _one(vs, "b")
    assert (a.verdict, a.rule, a.merge_into) == ("fix", 4, None)
    assert "3 of 3 capabilities also in `b`" in a.facts  # still named as the closest tool
    assert (b.verdict, b.rule) == (None, 5)


def test_a_tool_without_its_model_findings_can_still_merge_into_a_complete_one():
    vs = tool_verdicts([_inp("a", high=1, findings=False), _inp("b")], SHARED, None,
                       normalised=True)
    assert (_one(vs, "a").verdict, _one(vs, "a").merge_into) == ("merge", "b")


# a's majority is in b, b's majority is in c: a chain a -> b -> c.
CHAIN = _matrix(("a", "b"), ("a", "b"), ("a",), ("b", "c"), ("b", "c"), ("b", "c"))


def test_a_merge_into_a_tool_that_itself_merges_says_where_that_tool_goes():
    """UNVAR-128: the chain is not collapsed; a's overlap fact names b's own verdict."""
    vs = tool_verdicts([_inp("a", high=2), _inp("b", high=1), _inp("c")], CHAIN, None,
                       normalised=True)
    a, b, c = _one(vs, "a"), _one(vs, "b"), _one(vs, "c")
    assert (a.verdict, a.merge_into) == ("merge", "b")
    assert (b.verdict, b.merge_into) == ("merge", "c")
    assert c.verdict == "keep"
    assert ("2 of 3 capabilities also in `b`, whose own verdict is merge into `c`"
            in a.facts), a.facts
    assert "3 of 5 capabilities also in `c`" in b.facts  # c is keep: nothing added


def test_a_merge_into_a_tool_that_is_itself_replace_says_so():
    vs = tool_verdicts([_inp("a", critical=2), _inp("b", critical=1, critical_large=1)],
                       SHARED, None, normalised=True)
    a, b = _one(vs, "a"), _one(vs, "b")
    assert (b.verdict, b.rule) == ("replace", 3)
    assert (a.verdict, a.merge_into) == ("merge", "b")
    assert "2 of 3 capabilities also in `b`, whose own verdict is replace" in a.facts, a.facts


def test_no_merge_when_capabilities_were_not_grouped():
    v = _one(tool_verdicts([_inp("a", high=2), _inp("b")], SHARED, None, normalised=False),
             "a")
    assert v.verdict == "fix" and "capabilities not grouped across tools" in v.facts


def test_replace_tie_critical_sized_m_or_unestimated_is_fix():
    v = _one(tool_verdicts([_inp("a", critical=2, critical_large=0)], [], None,
                           normalised=True), "a")
    assert v.verdict == "fix"


def test_scanner_only_tool_with_a_high_finding_is_fix_and_says_what_is_unknown():
    v = _one(tool_verdicts([_inp("a", model=False, high=1, kev=None, eol=None, bus=None)], [],
                           None, normalised=True), "a")
    assert v.verdict == "fix"
    assert "no model analysis: capabilities and code findings unknown" in v.facts
    assert ("known-exploited advisories: not checked, past end-of-life runtimes: not checked"
            in v.facts)
    assert "bus factor unknown" in v.facts


def test_model_analysis_without_its_findings_is_not_enough_evidence():
    """A tool model exists but `verify` never wrote the model findings: its code findings are
    unknown, so it is not a keep; scanner findings can still make it a fix."""
    v = _one(tool_verdicts([_inp("a", findings=False), _inp("b")], [], None, normalised=True),
             "a")
    assert (v.verdict, v.rule) == (None, 5)
    note = "model findings missing (`verify` did not finish), scanners only"
    assert any(f.startswith(note) for f in v.facts), v.facts
    fix = _one(tool_verdicts([_inp("a", findings=False, high=1)], [], None, normalised=True),
               "a")
    assert (fix.verdict, fix.rule) == ("fix", 4)
    assert f"{note}: 0 critical, 1 high findings" in fix.facts


def test_facts_state_severity_exposure_and_bus_factor():
    v = _one(tool_verdicts([_inp("a", critical=1, high=2, critical_large=1, kev=1, eol=1,
                                 bus=1)], [], None, normalised=True), "a")
    assert v.facts == ["1 critical, 2 high findings (1 critical sized L or XL)",
                       "known-exploited advisories: 1, past end-of-life runtimes: 1",
                       "capabilities not compared across tools", "bus factor 1"]


def test_verdicts_are_deterministic():
    args = ([_inp("a", high=2), _inp("b"), _inp("c", model=False)], SHARED, None)
    assert tool_verdicts(*args, normalised=True) == tool_verdicts(*args, normalised=True)


def test_an_older_comparison_without_verdicts_still_loads():
    cmp = Comparison.model_validate({"tools": ["a"], "tools_with_model": [], "summaries": []})
    assert cmp.verdicts == []


# --- through the compare phase --------------------------------------------------------------


def test_compare_writes_verdicts_to_json_document_and_brief(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    run_comparison(engagement, backend=stub)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    assert [v.tool for v in cmp.verdicts] == ["alpha", "beta"]
    assert all(v.verdict and v.why and v.facts for v in cmp.verdicts)
    assert not any(";" in f for v in cmp.verdicts for f in v.facts)  # "; " joins them
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "### Candidate verdict per tool" in doc
    assert "| Tool | Candidate verdict | Why | Facts |" in doc
    # Its own subsection after the proposal, not between section 5's heading and its prose.
    assert doc.index("### Open questions") < doc.index("### Candidate verdict per tool")
    for v in cmp.verdicts:
        assert f"| `{v.tool}` | **{v.verdict}**" in doc
    brief = engagement.brief_doc.read_text(encoding="utf-8")
    assert "## Candidate verdicts" in brief and "starting point" in brief
    assert f"- `alpha`: **{cmp.verdicts[0].verdict}**" in brief


def _scanners_clean(engagement, tool: str) -> None:
    """Drop the scanners' critical and high findings, so only the model could argue for fix."""
    p = engagement.tool_paths(tool).scanner_findings
    art = read_artifact(p, ScannerFindings)
    art.data.findings = [f for f in art.data.findings
                         if f.severity.value not in ("critical", "high")]
    write_artifact(p, art.data, produced_by=art.meta.produced_by,
                   inputs_hash=art.meta.inputs_hash)


def test_verdicts_render_without_a_model(engagement, synthetic_repo):
    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    _scanners_clean(engagement, "alpha")
    results = run_comparison(engagement)  # no backend, none configured
    assert all(r.status == PhaseStatus.ok for r in results)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    assert len(cmp.verdicts) == 2
    assert (_one(cmp.verdicts, "alpha").verdict, _one(cmp.verdicts, "alpha").rule) == (None, 5)
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "### Candidate verdict per tool" in doc
    assert "| `alpha` | **not enough evidence** (rule 5)" in doc
    brief = engagement.brief_doc.read_text(encoding="utf-8")
    assert "- `alpha`: **not enough evidence**." in brief


def test_a_tool_model_without_model_findings_is_not_enough_evidence(engagement, synthetic_repo):
    """`verify` failed or stopped: the tool model exists but its findings do not, so the
    scanners alone cannot make it a keep, and the facts say what is missing."""
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    _scanners_clean(engagement, "beta")
    engagement.tool_paths("beta").model_findings.unlink()
    run_comparison(engagement, backend=stub)
    beta = _one(read_artifact(engagement.comparison_file, Comparison).data.verdicts, "beta")
    assert (beta.verdict, beta.rule) == (None, 5), beta
    assert any(f.startswith("model findings missing (`verify` did not finish)")
               for f in beta.facts), beta.facts


def test_a_constraint_change_reruns_compare_not_extract(engagement, synthetic_repo):
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    run_comparison(engagement, backend=stub)
    assert _one(read_artifact(engagement.comparison_file, Comparison).data.verdicts,
                "beta").verdict != "retire"

    data = engagement.config.model_dump()
    data["consolidation"] = {"retire": ["beta"]}
    engagement.config = EngagementConfig.model_validate(data)
    engagement.save_config()

    ctx = build_context(engagement, "beta", budget=BudgetTracker(None))
    per_tool = {r.phase: r.status for r in PhaseRunner(_phases(stub)).run(ctx)}
    assert per_tool["extract"] == PhaseStatus.skipped
    assert all(s == PhaseStatus.skipped for s in per_tool.values()), per_tool
    results = {r.phase: r.status for r in run_comparison(engagement, backend=stub)}
    assert results["compare"] == PhaseStatus.ok
    beta = _one(read_artifact(engagement.comparison_file, Comparison).data.verdicts, "beta")
    assert beta.verdict == "retire" and beta.facts[0] == "named in `consolidation.retire`"
    assert "| `beta` | **retire**" in engagement.comparison_doc.read_text(encoding="utf-8")
    assert results["render_brief"] == PhaseStatus.ok  # comparison.json is one of its inputs
    assert "- `beta`: **retire**." in engagement.brief_doc.read_text(encoding="utf-8")


def test_a_tool_with_no_code_is_not_told_to_wait_for_a_model():
    """UNVAR-265: rule 5 still, no verdict, but the reason is that there is no code."""
    inputs = [replace(_inp("a", model=False), no_code=True), _inp("b", model=False)]
    a, b = tool_verdicts(inputs, [], None, normalised=False)
    assert (a.verdict, a.rule, a.no_code, a.label) == (None, 5, True, "no source code")
    assert "no source or test file" in a.why and "model" not in a.why
    assert not any("model" in f for f in a.facts)
    assert "no source or test file, so no code to analyse" in a.facts
    assert (b.verdict, b.rule, b.no_code, b.label) == (None, 5, False, "not enough evidence")
    assert "Without a complete model analysis" in b.why
    # findings still decide first, and a constraint before them
    leak = replace(_inp("a", high=1, model=False), no_code=True)
    fix = _one(tool_verdicts([leak, _inp("b")], [], None, normalised=False), "a")
    assert (fix.verdict, fix.label) == ("fix", "fix")


def test_a_tool_with_no_code_whose_model_run_stopped_is_not_called_complete():
    """UNVAR-265: the model phases read documents and configuration too, so a run that stopped
    before `verify` leaves an analysis that is missing, whatever the tool holds."""
    v = _one(tool_verdicts([replace(_inp("a", findings=False), no_code=True), _inp("b")], [],
                           None, normalised=False), "a")
    assert (v.verdict, v.rule, v.label) == (None, 5, "not enough evidence")
    assert "Without a complete model analysis" in v.why
    assert "`verify` did not finish" in v.facts[0]
