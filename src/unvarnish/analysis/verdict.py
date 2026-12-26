"""A candidate verdict per tool (UNVAR-102): keep, fix, replace, retire or merge.

Ordered rules, first match wins, from numbers compare already has; no model is asked and no
model output changes a verdict. The rule table is in docs/operations.md ("Candidate verdicts")
and each threshold's ruling in docs/decisions.md; keep the three in step."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from unvarnish.analysis.comparison import normalise_name
from unvarnish.analysis.context import verdict_fact
from unvarnish.analysis.testquality import lines_ratio
from unvarnish.analysis.triage import dismissed_kev, live_findings, without_dismissed
from unvarnish.config import ConsolidationConstraints, ToolBusinessContext, TriageConfig
from unvarnish.scanners.end_of_life import eol_counts
from unvarnish.schemas.comparison import MatrixRow, RiskRow, SharedCode, ToolVerdict
from unvarnish.schemas.finding import Effort, Severity
from unvarnish.schemas.inventory import Dependencies
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.util.plural import plural

if TYPE_CHECKING:
    from unvarnish.phases.compare import ToolInputs

# Joins compare's inputs hash: a change to the rules reruns compare (its model calls come
# from the cache) so every comparison carries verdicts from the current rules.
VERDICT_RULES_VERSION = "2026-12-26.1"
LARGE_BANDS = (Effort.L, Effort.XL)  # the brief's "large" bands (UNVAR-99)
# A merge verdict cites the code it shares with its partner from this share of the smaller
# tool's lines (UNVAR-136). Cited evidence only: shared code never changes a verdict.
SHARED_CODE_CITE_SHARE = 0.10

WHY = {
    1: "The engagement config lists it under `consolidation.retire`.",
    2: "Most of its capabilities already exist in `{into}`, which ranks ahead of it (fewer "
       "critical or high findings, then more capabilities, then listed first): merge there.",
    3: "A critical finding needs a large (L or XL) fix, so price a rebuild against the repair.",
    4: "It has critical or high findings to fix before it can be relied on.",
    5: "Without a complete model analysis its code findings are unknown, and the scanners "
       "found nothing critical or high.",
    6: "No critical or high findings; nothing in the rules argues against keeping it.",
    7: "It has critical findings and {reason}, so retiring it is likely to cost less than "
       "fixing or rebuilding it; confirm nobody relies on it first.",
}
# Rule 5's why line for a tool with no code (UNVAR-265): it is not waiting for a model.
WHY_NO_CODE = ("It has no source or test file, so there is no code to judge, and the scanners "
               "found nothing critical or high.")
# Rule 2's why line when recorded criticality, not the ranking, set the direction (UNVAR-166).
WHY_CRITICALITY = (
    "Most of its capabilities already exist in `{into}`, whose criticality ({to}) is above its "
    "own ({own}), so it merges into the tool the business relies on more, though `{into}` "
    "would otherwise rank behind it: merge there.")
CRITICALITY_ORDER = {"low": 0, "medium": 1, "high": 2}
VERDICTS = {1: "retire", 2: "merge", 3: "replace", 4: "fix", 5: None, 6: "keep", 7: "retire"}
# Rule 7 (UNVAR-135) runs after rule 2 and before rule 3; it keeps its number so that every
# other rule keeps the number earlier comparisons and documents show.


@dataclass(frozen=True)
class VerdictInputs:
    tool: str
    model_analysed: bool       # the tool model exists (rollup_tool ran)
    model_findings: bool       # verify wrote the model findings
    by_severity: Mapping[str, int]
    critical_large: int        # critical findings sized L or XL
    kev: int | None            # known-exploited advisories; None when not checked
    eol_past: int | None       # runtimes past end of life; None when not checked
    bus_factor: int | None
    # The consultant's business context (UNVAR-135); None when none is recorded for the tool.
    context: ToolBusinessContext | None = None
    # What the tests check (UNVAR-180), from the risk row: cited as a fact, never a rule input.
    source_lines: int | None = None
    test_lines: int | None = None
    test_functions: int | None = None
    assertion_free_tests: int | None = None
    no_code: bool = False  # the tool holds no code (UNVAR-265)


def exposure_checks(scan: ScannerFindings, deps: Dependencies,
                    triage: TriageConfig | None = None) -> tuple[dict | None, int | None]:
    """(end-of-life counts, known-exploited advisories), each None when not checked; the
    same tests as the brief's portfolio rows. A dismissed end-of-life or advisory finding is
    not counted (UNVAR-132)."""
    eol = (eol_counts(without_dismissed(scan.findings, triage))
           if "end_of_life" in scan.scanners_run and deps.eol_data_date else None)
    kev = (sum(1 for a in deps.advisories if a.get("kev")) - dismissed_kev(scan.findings, triage)
           if deps.exploit_data_date and deps.advisories_checked else None)
    return eol, kev


def verdict_inputs(i: ToolInputs, risk: RiskRow) -> VerdictInputs:
    findings = live_findings(i.tool, i.scan.findings,
                             i.model_findings.findings if i.model_findings else [], i.triage,
                             i.extra)
    eol, kev = exposure_checks(i.scan, i.deps, i.triage)
    return VerdictInputs(
        tool=i.tool, model_analysed=risk.model_analysed,
        model_findings=i.model_findings is not None, by_severity=risk.findings_by_severity,
        critical_large=sum(1 for f in findings
                           if f.severity == Severity.critical and f.effort in LARGE_BANDS),
        kev=kev, eol_past=eol["past"] if eol else None, bus_factor=risk.bus_factor,
        context=i.context, source_lines=risk.source_lines, test_lines=risk.test_lines,
        test_functions=risk.test_functions, assertion_free_tests=risk.assertion_free_tests,
        no_code=risk.has_code is False)


def _named(tool: str, names: list[str]) -> bool:
    return normalise_name(tool) in {normalise_name(n) for n in names}


def _severe(i: VerdictInputs) -> int:
    return i.by_severity.get("critical", 0) + i.by_severity.get("high", 0)


def _criticality(i: VerdictInputs) -> int | None:
    return CRITICALITY_ORDER[i.context.criticality] if i.context and i.context.criticality \
        else None


def unrelied_on(i: VerdictInputs) -> str | None:
    """Why rule 7 may retire the tool: low criticality or abandoned, never high criticality;
    None when neither holds."""
    c = i.context
    if c is None or c.criticality == "high":
        return None
    reasons = (["its criticality is low"] if c.criticality == "low" else []) + (
        ["it is recorded as abandoned"] if c.status == "abandoned" else [])
    return " and ".join(reasons) or None


def tool_verdicts(inputs: list[VerdictInputs], matrix: list[MatrixRow],
                  constraints: ConsolidationConstraints | None, *,
                  normalised: bool,
                  shared_code: list[SharedCode] | None = None) -> list[ToolVerdict]:
    """One verdict per tool, in `inputs` order (the engagement's tool order). `shared_code`
    (UNVAR-136) is cited by a merge verdict, never a reason for one."""
    c = constraints or ConsolidationConstraints()
    order = {i.tool: n for n, i in enumerate(inputs)}
    with_context = any(i.context is not None for i in inputs)
    by_tool = {i.tool: i for i in inputs}
    caps: dict[str, set[int]] = {}
    for n, row in enumerate(matrix):
        for cell in row.cells:
            if cell.labels:
                caps.setdefault(cell.tool, set()).add(n)

    def rank(t: str) -> tuple[int, int, int]:  # lower is the better merge target
        return (_severe(by_tool[t]), -len(caps.get(t, ())), order[t])

    # Tools rule 7 would retire (its predicate, whatever rule the tool itself ends on) are no
    # merge partner: a tool is never told to merge into one the brief proposes to retire.
    unrelied = {i.tool for i in inputs if i.by_severity.get("critical", 0) and unrelied_on(i)
                and not _named(i.tool, c.must_keep)}
    # Nor is a tool without a complete model analysis (UNVAR-128): its rank counts only its
    # scanner findings, so it can look healthier than it is.
    incomplete = {i.tool for i in inputs if not (i.model_analysed and i.model_findings)}
    no_partner = unrelied | incomplete

    def flipped(lo: str, hi: str) -> bool:
        """Of two tools whose recorded criticality differs, the lower one `lo` merges into the
        higher one `hi` (UNVAR-166) when that merge is allowed: `lo` is not in must_keep nor
        a tool rule 7 retires, more than half of its capabilities are in `hi`, and `hi` is a
        merge partner."""
        shared = len(caps.get(lo, set()) & caps.get(hi, set()))
        return (not _named(lo, c.must_keep) and lo not in unrelied and not _named(hi, c.retire)
                and hi not in no_partner and 2 * shared > len(caps.get(lo, ())))

    def target(t: str, i: str, dropped: set[frozenset[str]]) -> bool:
        """Whether `t` is the merge target of the pair (t, i): the higher criticality when both
        tools record one, they differ and the flip is allowed (and not dropped to break a
        cycle); otherwise the better rank. With no criticality recorded on either tool this is
        the rank alone, as before."""
        ct, ci = _criticality(by_tool[t]), _criticality(by_tool[i])
        if ct is not None and ci is not None and ct != ci and frozenset((t, i)) not in dropped:
            lo, hi = (i, t) if ct > ci else (t, i)
            if flipped(lo, hi):
                return t == hi
        return rank(t) < rank(i)

    def choose(tool: str, dropped: set[frozenset[str]]
               ) -> tuple[str | None, str | None, dict[str, int]]:
        """(partner, closest, overlap). Merge partners: targets of their pair with the tool
        (`target`: ahead of it, or of higher criticality when the flip applies) sharing more
        than half its capabilities, not named in `consolidation.retire`, not retired by rule 7
        and fully analysed. The partner shares the most rows, then ranks best (rank ends in
        engagement order, so no ties). With none, the facts name the closest tool (most rows,
        ties to the earlier tool), which may be one rule 7 retires or one without a complete
        model analysis."""
        mine = caps.get(tool, set())
        if not (normalised and mine):
            return None, None, {}
        overlap = {o.tool: len(mine & caps.get(o.tool, set())) for o in inputs
                   if o.tool != tool and not _named(o.tool, c.retire)}
        ahead = [(-n, rank(t), t) for t, n in overlap.items()
                 if 2 * n > len(mine) and target(t, tool, dropped) and t not in no_partner]
        if ahead:
            return min(ahead)[2], None, overlap
        if any(overlap.values()):
            return None, max(overlap, key=lambda t: (overlap[t], -order[t])), overlap
        return None, None, overlap

    # Rank alone orders merges strictly, so its chains always end; a flip goes against the
    # rank and can close a cycle in which every tool would merge and none stay. Each cycle
    # holds at least one flipped merge: drop those (the ranking decides that pair) and choose
    # again, until no cycle is left.
    dropped: set[frozenset[str]] = set()
    while True:
        chosen = {i.tool: choose(i.tool, dropped) for i in inputs}
        into = {t: p for t, (p, _, _) in chosen.items()
                if p and not _named(t, c.must_keep) and not _named(t, c.retire)}
        cycle = _cycle(into)
        if not cycle:
            break
        dropped |= {frozenset((t, into[t])) for t in cycle if rank(into[t]) > rank(t)}

    out: list[ToolVerdict] = []
    overlap_fact: dict[str, int] = {}  # a merging tool's overlap fact, by its index in facts
    for i in inputs:
        keep, retire = _named(i.tool, c.must_keep), _named(i.tool, c.retire)
        mine = caps.get(i.tool, set())
        partner, closest, overlap = chosen[i.tool]
        complete = i.model_analysed and i.model_findings
        reason = unrelied_on(i) if i.by_severity.get("critical", 0) else None
        if retire and not keep:
            rule = 1
        elif partner and not keep:
            rule = 2
        elif reason and not keep:
            rule = 7
        elif i.critical_large and not keep:
            rule = 3
        elif _severe(i):
            rule = 4
        elif not complete:
            rule = 5
        else:
            rule = 6

        facts: list[str] = []
        if keep and retire:
            facts.append("named in both `consolidation.must_keep` and `consolidation.retire`: "
                         "must_keep wins until the conflict is resolved")
        elif keep:
            facts.append("named in `consolidation.must_keep`: never retire, replace or merge")
        elif retire:
            facts.append("named in `consolidation.retire`")
        crit, high = i.by_severity.get("critical", 0), i.by_severity.get("high", 0)
        sev = (f"{crit} critical, {high} high findings" if crit or high
               else "no critical or high findings")
        if i.critical_large:
            sev += f" ({i.critical_large} critical sized L or XL)"
        if i.model_analysed and not i.model_findings:
            sev = f"model findings missing (`verify` did not finish), scanners only: {sev}"
        facts.append(sev)
        facts.append(f"known-exploited advisories: {_checked(i.kev)}, "
                     f"past end-of-life runtimes: {_checked(i.eol_past)}")
        # The model phases read documents and configuration too: once they ran, an analysis
        # that is not complete is missing, whatever the tool holds.
        no_code = i.no_code and not i.model_analysed
        if no_code:
            facts.append("no source or test file, so no code to analyse")
        elif not i.model_analysed:
            facts.append("no model analysis: capabilities and code findings unknown")
        elif not mine:
            facts.append("capabilities not compared across tools")
        elif not normalised:
            facts.append("capabilities not grouped across tools")
        elif near := partner or closest:
            overlap_fact[i.tool] = len(facts)
            facts.append(f"{overlap[near]} of {len(mine)} capabilities also in `{near}`")
        else:
            facts.append(f"no capability shared with another tool ({len(mine)} in all)")
        facts.append("bus factor unknown" if i.bus_factor is None
                     else f"bus factor {i.bus_factor}")
        why = WHY[rule].format(into=partner, reason=reason)
        if rule == 5 and no_code:
            why = WHY_NO_CODE
        if rule == 2 and rank(partner) > rank(i.tool):  # criticality chose the direction
            why = WHY_CRITICALITY.format(into=partner, to=by_tool[partner].context.criticality,
                                         own=i.context.criticality)
        if rule == 2 and (code := _shared(shared_code, i.tool, partner)) is not None:
            lines, share, smaller = code
            facts.insert(len(facts) - 1, f"{lines:,} lines of code also in `{partner}` "
                                         f"({share:.0%} of `{smaller}`)")  # before bus factor
            why += (f" The duplication scanner backs it: {lines:,} lines of code, {share:.0%} "
                    f"of `{smaller}`, are in both tools.")
        if (tests := _tests_fact(i)) is not None:  # after the overlap fact's index (UNVAR-180)
            facts.append(tests)
        if with_context:  # only when the engagement records any, so facts are as before
            facts.append(verdict_fact(i.context))
        if keep:  # the brief shows only this line, so the constraint is stated here too
            why += (" It is named in `consolidation.must_keep`"
                    + (" (and in `consolidation.retire`; must_keep wins)" if retire else "")
                    + ", so it is never retired, merged or replaced.")
        out.append(ToolVerdict(
            tool=i.tool, verdict=VERDICTS[rule], rule=rule,  # type: ignore[arg-type]
            why=why, facts=facts,
            merge_into=partner if rule == 2 else None, no_code=no_code))
    # A merge target may itself be merge or replace (UNVAR-128). The chain is not collapsed:
    # the overlap fact names the target's own verdict, so the reader can follow it.
    verdict_of = {v.tool: v for v in out}
    for v in out:
        if v.merge_into and (to := verdict_of[v.merge_into]).verdict in ("merge", "replace"):
            v.facts[overlap_fact[v.tool]] += (
                f", whose own verdict is {to.verdict}"
                + (f" into `{to.merge_into}`" if to.merge_into else ""))
    return out


def _cycle(into: dict[str, str]) -> list[str]:
    """The tools of one merge cycle (each merges into the next), or [] when there is none."""
    for start in into:
        path: list[str] = []
        t: str | None = start
        while t is not None and t not in path:
            path.append(t)
            t = into.get(t)
        if t is not None:
            return path[path.index(t):]
    return []


def _shared(rows: list[SharedCode] | None, tool: str,
            partner: str | None) -> tuple[int, float, str] | None:
    """(lines, share, smaller tool) the pair shares, when the share reaches the threshold."""
    for r in rows or []:
        if (set(r.tools) == {tool, partner} and r.lines is not None and r.share is not None
                and r.share >= SHARED_CODE_CITE_SHARE):
            return r.lines, r.share, r.smaller
    return None


def _tests_fact(i: VerdictInputs) -> str | None:
    """What the tests check (UNVAR-180), when measured: cited evidence, never a reason."""
    if i.test_lines is None:
        return None
    if not i.test_lines and not i.test_functions:
        return "tests: no test code"
    if not i.test_lines:  # Rust's inline `#[cfg(test)]` modules (UNVAR-227)
        fact = "tests: in source files only"
    elif i.source_lines:
        fact = f"tests: {lines_ratio(i.test_lines, i.source_lines)} test lines per source line"
    else:
        fact = f"tests: {i.test_lines:,} test lines and no source lines"
    if i.test_functions is not None and i.assertion_free_tests is not None:
        fact += (f", {i.assertion_free_tests} of {plural(i.test_functions, 'test function')} "
                 f"{'asserts' if i.test_functions == 1 else 'assert'} nothing")
    return fact


def _checked(n: int | None) -> str:
    return "not checked" if n is None else str(n)
