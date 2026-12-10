"""Rule 2's merge direction follows recorded criticality (UNVAR-166): of two tools that match
on capabilities, the lower-criticality one merges into the higher one, unless that merge is
not allowed, when the rank-based choice stands."""

from __future__ import annotations

import pytest

from tests.test_business_context import _ctx, _with
from tests.test_verdicts import _matrix, _one
from unvarnish.analysis.verdict import VERDICT_RULES_VERSION, tool_verdicts
from unvarnish.config import ConsolidationConstraints

# alpha and beta share all three capabilities; alpha ranks ahead (no findings, listed first).
BOTH = _matrix(("alpha", "beta"), ("alpha", "beta"), ("alpha", "beta"))


def _pair(alpha_crit, beta_crit, *, matrix=BOTH, constraints=None, beta_complete=True):
    alpha = _with("alpha", _ctx(criticality=alpha_crit) if alpha_crit else None)
    beta = _with("beta", _ctx(criticality=beta_crit) if beta_crit else None, high=2,
                 findings=beta_complete)
    out = tool_verdicts([alpha, beta], matrix, constraints, normalised=True)
    return _one(out, "alpha"), _one(out, "beta")


def test_the_rules_version_moved():
    assert VERDICT_RULES_VERSION == "2026-12-10.1"


@pytest.mark.parametrize(("low", "high"), [("low", "high"), ("medium", "high"),
                                           ("low", "medium")])
def test_the_lower_criticality_tool_merges_into_the_higher_one(low, high):
    a, b = _pair(low, high)
    assert (a.verdict, a.rule, a.merge_into) == ("merge", 2, "beta")
    assert (b.verdict, b.rule, b.merge_into) == ("fix", 4, None)
    # the why line names criticality as the reason, not the ranking
    assert f"criticality ({high})" in a.why and f"its own ({low})" in a.why
    assert "ranks ahead" not in a.why
    assert "3 of 3 capabilities also in `beta`" in a.facts


@pytest.mark.parametrize("crit", ["low", "medium", "high"])
def test_equal_criticality_keeps_the_rank_based_choice(crit):
    a, b = _pair(crit, crit)
    assert (b.verdict, b.merge_into) == ("merge", "alpha")
    assert "ranks ahead" in b.why and "criticality (" not in b.why
    assert a.verdict == "keep"


@pytest.mark.parametrize(("alpha_crit", "beta_crit"), [(None, "high"), ("low", None),
                                                       (None, None)])
def test_criticality_recorded_on_one_tool_only_is_no_preference(alpha_crit, beta_crit):
    a, b = _pair(alpha_crit, beta_crit)
    assert (b.verdict, b.merge_into) == ("merge", "alpha")
    assert a.verdict == "keep"


def test_must_keep_on_the_lower_tool_forbids_the_flip():
    a, b = _pair("low", "high", constraints=ConsolidationConstraints(must_keep=["alpha"]))
    assert (b.verdict, b.merge_into) == ("merge", "alpha")
    assert a.verdict == "keep"


def test_must_keep_on_the_higher_tool_still_takes_the_lower_one():
    a, b = _pair("low", "high", constraints=ConsolidationConstraints(must_keep=["beta"]))
    assert (a.verdict, a.merge_into) == ("merge", "beta")
    assert (b.verdict, b.rule) == ("fix", 4)


def test_too_little_overlap_for_the_flip_keeps_the_rank_based_choice():
    # beta's three capabilities are all in alpha, but they are only three of alpha's seven,
    # so alpha cannot merge into beta: beta merges into alpha as before.
    wide = _matrix(("alpha", "beta"), ("alpha", "beta"), ("alpha", "beta"),
                   ("alpha",), ("alpha",), ("alpha",), ("alpha",))
    a, b = _pair("low", "high", matrix=wide)
    assert (b.verdict, b.merge_into) == ("merge", "alpha")
    assert a.verdict == "keep"


def test_a_higher_tool_without_complete_analysis_is_no_partner_so_no_flip():
    a, b = _pair("low", "high", beta_complete=False)
    assert (b.verdict, b.merge_into) == ("merge", "alpha")
    assert a.verdict == "keep"


def test_the_flip_does_not_turn_a_rule_7_retirement_into_a_merge():
    # alpha has a critical finding and low criticality: rule 7 retires it, so beta never
    # merges into it, and the flip leaves alpha retired rather than merged into beta.
    alpha = _with("alpha", _ctx(criticality="low"), critical=1)
    beta = _with("beta", _ctx(criticality="high"), critical=1, high=1)
    out = tool_verdicts([alpha, beta], BOTH, None, normalised=True)
    assert (_one(out, "alpha").verdict, _one(out, "alpha").rule) == ("retire", 7)
    assert (_one(out, "beta").verdict, _one(out, "beta").merge_into) == ("fix", None)


def test_the_flip_picks_the_higher_tool_among_several_candidates():
    # gamma (no context) and beta (high) both hold alpha's capabilities; beta needs the flip,
    # gamma is ahead by rank. beta shares more rows, so it is the partner.
    alpha = _with("alpha", _ctx(criticality="low"), high=1)
    beta = _with("beta", _ctx(criticality="high"), high=3)
    gamma = _with("gamma", None)
    m = _matrix(("alpha", "beta", "gamma"), ("alpha", "beta", "gamma"), ("alpha", "beta"))
    out = tool_verdicts([alpha, beta, gamma], m, None, normalised=True)
    a, b = _one(out, "alpha"), _one(out, "beta")
    assert (a.verdict, a.merge_into) == ("merge", "beta")
    assert "criticality (high)" in a.why
    # beta is not told to merge into the lower-criticality alpha; gamma is ahead of it
    assert b.merge_into == "gamma" and "ranks ahead" in b.why


def test_a_flip_that_would_close_a_merge_cycle_falls_back_to_the_ranking():
    # y ranks ahead of z, z ahead of x, and all three hold the same capabilities. The flip
    # sends the low y into the high x, x merges into z by rank and z into y by rank: a cycle
    # in which every tool would merge and none would stay. The flip yields and the ranking
    # decides, as it did before: y stays and both others merge into it.
    x = _with("x", _ctx(criticality="high"), high=2)
    y = _with("y", _ctx(criticality="low"))
    z = _with("z", None, high=1)
    m = _matrix(("x", "y", "z"), ("x", "y", "z"), ("x", "y", "z"))
    out = tool_verdicts([x, y, z], m, None, normalised=True)
    assert [(v.tool, v.verdict, v.merge_into) for v in out] == [
        ("x", "merge", "y"), ("y", "keep", None), ("z", "merge", "y")]
