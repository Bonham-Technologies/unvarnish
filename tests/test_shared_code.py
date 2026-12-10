"""Shared code across tools (UNVAR-136): `compare` joins the tools' duplication hash sets with no
model call, comparison.md shows the table, and a merge verdict cites it as evidence only."""

from __future__ import annotations

import dataclasses
import json

import pytest

from tests.test_compare_phase import _compare_stub, _two_tools
from tests.test_verdicts import SHARED, _inp, _one
from unvarnish.analysis.verdict import SHARED_CODE_CITE_SHARE, VERDICT_RULES_VERSION, tool_verdicts
from unvarnish.artifacts import read_artifact
from unvarnish.config import ToolBusinessContext
from unvarnish.phases.base import PhaseStatus
from unvarnish.phases.compare import run_comparison
from unvarnish.schemas.comparison import Comparison, SharedCode


def _pair(lines: int | None, share: float | None) -> list[SharedCode]:
    return [SharedCode(tools=["a", "b"], smaller="a", lines=lines, share=share)]


def test_the_rules_version_moved():
    assert VERDICT_RULES_VERSION == "2026-12-10.1"
    assert SHARED_CODE_CITE_SHARE == 0.10


def test_a_merge_verdict_cites_shared_code_above_the_threshold():
    inputs = [_inp("a", high=2), _inp("b")]
    plain = _one(tool_verdicts(inputs, SHARED, None, normalised=True), "a")
    cited = _one(tool_verdicts(inputs, SHARED, None, normalised=True,
                               shared_code=_pair(420, 0.35)), "a")
    assert (plain.verdict, plain.rule) == (cited.verdict, cited.rule) == ("merge", 2)
    assert cited.why.startswith(plain.why)
    assert "420 lines of code, 35% of `a`, are in both tools" in cited.why
    assert "420 lines of code also in `b` (35% of `a`)" in cited.facts
    assert not any(";" in f for f in cited.facts)


def test_shared_code_comes_before_the_bus_factor_and_business_context_stays_last():
    # UNVAR-135 appends the business context fact after the bus factor; the shared-code fact
    # still goes in before the bus factor
    a = dataclasses.replace(_inp("a", high=2), context=ToolBusinessContext(criticality="high"))
    v = _one(tool_verdicts([a, _inp("b")], SHARED, None, normalised=True,
                           shared_code=_pair(420, 0.35)), "a")
    assert (v.verdict, v.rule) == ("merge", 2)
    assert v.facts[-3] == "420 lines of code also in `b` (35% of `a`)"
    assert v.facts[-2].startswith("bus factor")
    assert v.facts[-1].startswith("business context:")


@pytest.mark.parametrize("rows", [_pair(30, 0.05), _pair(None, None), [], None])
def test_below_the_threshold_or_not_comparable_nothing_is_cited(rows):
    inputs = [_inp("a", high=2), _inp("b")]
    plain = _one(tool_verdicts(inputs, SHARED, None, normalised=True), "a")
    v = _one(tool_verdicts(inputs, SHARED, None, normalised=True, shared_code=rows), "a")
    assert v == plain


@pytest.mark.parametrize("inputs", [
    [_inp("a"), _inp("b")],                    # keep
    [_inp("a", high=1), _inp("b", high=1)],    # fix
    [_inp("a", model=False), _inp("b")],       # not enough evidence
])
def test_shared_code_alone_changes_no_verdict(inputs):
    everything = [SharedCode(tools=["a", "b"], smaller="a", lines=1000, share=1.0)]
    for matrix in ([], SHARED):
        plain = tool_verdicts(inputs, matrix, None, normalised=True)
        cited = tool_verdicts(inputs, matrix, None, normalised=True, shared_code=everything)
        assert [(v.verdict, v.rule, v.merge_into) for v in cited] == [
            (v.verdict, v.rule, v.merge_into) for v in plain]
        assert [v for v in cited if v.rule != 2] == [v for v in plain if v.rule != 2]


def test_compare_joins_the_hash_sets_without_a_model(engagement, synthetic_repo):
    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    results = run_comparison(engagement)  # no backend, none configured
    assert all(r.status == PhaseStatus.ok for r in results)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    (row,) = cmp.shared_code
    assert row.tools == ["alpha", "beta"] and row.smaller == "alpha"
    assert row.share is not None and row.share > 0.9  # the same repository twice
    assert cmp.shared_code_unchecked == []
    assert cmp.usage.total() == 0
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "### Shared code" in doc
    assert "| Tools | Smaller tool | Shared lines | Share of the smaller tool |" in doc
    assert f"| `alpha` and `beta` | `alpha` | {row.lines:,} | {row.share:.0%} |" in doc
    assert doc.index("## 4. Risk comparison") < doc.index("### Shared code") < doc.index(
        "## 5. Consolidation proposal")


def test_no_source_text_reaches_the_comparison(engagement, synthetic_repo):
    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    run_comparison(engagement)
    blob = json.dumps(json.loads(engagement.comparison_file.read_text(encoding="utf-8"))
                      ["data"]["shared_code"])
    assert "process_everything" not in blob and "data.get" not in blob
    hashes = engagement.tool_paths("alpha").duplication.read_text(encoding="utf-8")
    assert "process_everything" not in hashes and "boto3" not in hashes


def test_a_tool_without_the_hash_set_is_listed_as_not_checked(engagement, synthetic_repo):
    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    engagement.tool_paths("beta").duplication.unlink()
    run_comparison(engagement)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    assert cmp.shared_code is None and cmp.shared_code_unchecked == ["beta"]
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "Not checked: the `duplication` scanner ran for fewer than two tools." in doc


def test_a_merge_in_compare_cites_the_shared_code(engagement, synthetic_repo):
    """The same repository twice: the matrix makes beta a merge into alpha, so its why line
    and facts cite the shared code; alpha's fix verdict says nothing of it."""
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub)
    run_comparison(engagement, backend=stub)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    merges = [v for v in cmp.verdicts if v.verdict == "merge"]
    assert [v.tool for v in merges] == ["beta"]
    for v in merges:
        assert "The duplication scanner backs it" in v.why
        assert any(f.endswith("of `alpha`)") for f in v.facts)
    for v in cmp.verdicts:
        if v.verdict != "merge":
            assert "duplication scanner" not in v.why


def test_table_rows_rank_by_share_and_show_pairs_not_comparable():
    from unvarnish.render.comparison import shared_code_rows

    cmp = Comparison(tools=["a", "b", "c"], tools_with_model=[], summaries=[], shared_code=[
        SharedCode(tools=["a", "b"], smaller="a", lines=10, share=0.1),
        SharedCode(tools=["a", "c"], smaller="c", lines=None, share=None),
        SharedCode(tools=["b", "c"], smaller="c", lines=1200, share=0.5)])
    rows = shared_code_rows(cmp)
    assert [r["tools"] for r in rows] == [["b", "c"], ["a", "b"], ["a", "c"]]
    assert (rows[0]["lines"], rows[0]["share"]) == ("1,200", "50%")
    assert (rows[2]["lines"], rows[2]["share"]) == ("not comparable", "different thresholds")
