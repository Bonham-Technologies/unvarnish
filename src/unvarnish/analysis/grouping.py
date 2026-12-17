"""Findings that share one root cause, grouped into one (UNVAR-185).

No model calls. A model reports one design choice once per place it shows: the source file,
its tests, the README, the changelog and the plans, each with a slightly different title and
CWE. After verification, `group_root_causes` keeps one primary finding per root cause with
every member's evidence, and lists the members under `also_seen_at`, so counts, the brief
and the exports see the problem once.

The match is deterministic and leader-only (no chaining): findings are taken in one order,
code before tests before documents, then by severity, verification, path and line; each one
not yet grouped leads a group, and a later finding joins it when it has the same category and
- the same title, or a title sharing at least TITLE_JACCARD of its words with the leader's; or
- at least one CWE in common with the leader and either evidence in a test or documentation
  file, or an evidence file the leader cites too.
Two code findings with no evidence file in common never merge, whatever their titles or CWEs:
they are two places to fix (one "Hardcoded credential" per file is two credentials to
rotate), not one problem restated. That leaves no case where the plan's "shared CWE and 30%
of title words" clause decides anything (a code member already needs a shared file, a test
or document member is admitted by its CWE), so it is not coded. The primary keeps its own
id, evidence, severity and verification: no member lifts the group. So a leader capped for
resting on documentation alone (`basis: documentation`, UNVAR-184) takes only members so
capped.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePosixPath

from unvarnish.analysis.languages import Classification, classify, detect_language
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    AlsoSeen,
    Finding,
    Source,
    Verification,
)
from unvarnish.schemas.inventory import Census
from unvarnish.util.cwe import normalise_cwe
from unvarnish.util.titles import jaccard, normalised_title, title_words

DOCUMENTATION_BASIS = "documentation"  # Finding.basis of a capped finding (UNVAR-184)
TITLE_JACCARD = 0.5       # title words in common that alone make two findings one
TIER_CODE, TIER_TEST, TIER_DOCS = 0, 1, 2
VERIFICATION_RANK = {Verification.confirmed: 0, Verification.downgraded: 1,
                     Verification.not_required: 1}
OCCURRENCES = "occurrences:"


def _tiers(census: Census | None) -> dict[str, Classification]:
    return {r.path: r.classification for r in census.files} if census else {}


def path_tier(path: str, known: dict[str, Classification]) -> int:
    """Code, tests or documentation, by the census's classification of `path`, or by its name
    when the census does not list it ("." and other line-less evidence count as code)."""
    cls = known.get(path)
    if cls is None:
        rel = PurePosixPath(path)
        cls = classify(rel, detect_language(rel, b""), b"")
    return {Classification.test: TIER_TEST, Classification.docs: TIER_DOCS}.get(cls, TIER_CODE)


def _occurrences(f: Finding) -> int:
    for t in f.tags:
        if t.startswith(OCCURRENCES):
            try:
                return int(t[len(OCCURRENCES):])
            except ValueError:
                return 1
    return 1


def _evidence_key(e) -> tuple:
    return (e.path, e.cell, e.vba_module, e.workflow_node, e.line_start, e.line_end)


class _Grouper:
    def __init__(self, census: Census | None) -> None:
        self.known = _tiers(census)
        self._tier: dict[str, int] = {}
        self._words: dict[str, set[str]] = {}

    def tier(self, f: Finding) -> int:
        path = f.evidence[0].path
        if path not in self._tier:
            self._tier[path] = path_tier(path, self.known)
        return self._tier[path]

    def words(self, title: str) -> set[str]:
        if title not in self._words:
            self._words[title] = title_words(title)
        return self._words[title]

    def key(self, f: Finding) -> tuple:
        e = f.evidence[0]
        return (self.tier(f), SEVERITY_ORDER[f.severity],
                VERIFICATION_RANK.get(f.verification, 2) if f.verification else 2,
                e.path, e.line_start or 0, e.cell or 0, f.title, f.id)

    def joins(self, leader: Finding, f: Finding) -> bool:
        if leader.category != f.category:
            return False
        # A group led by a finding capped for resting on documentation (UNVAR-184) takes only
        # others so capped: one with code evidence would sit under a low "documentation"
        # label it does not deserve, and no member lifts the group.
        if leader.basis == DOCUMENTATION_BASIS and f.basis != DOCUMENTATION_BASIS:
            return False
        shared_file = bool({e.path for e in leader.evidence} & {e.path for e in f.evidence})
        # The order puts code first, so a code member means a code leader: in another file
        # it is another place to fix, never a restatement.
        if self.tier(f) == TIER_CODE and not shared_file:
            return False
        if normalised_title(leader.title) == normalised_title(f.title):
            return True
        if jaccard(self.words(leader.title), self.words(f.title)) >= TITLE_JACCARD:
            return True
        # A shared CWE corroborates: it admits a test or documentation member, or a code
        # member in a file the leader cites (any other code member was refused above).
        return bool(set(leader.cwe) & set(f.cwe))


def _merge(leader: Finding, members: list[Finding]) -> Finding:
    out = leader.model_copy(deep=True)
    seen = {_evidence_key(e) for e in out.evidence}
    also = list(out.also_seen_at)
    for m in members:
        for e in m.evidence:
            if _evidence_key(e) not in seen:
                seen.add(_evidence_key(e))
                out.evidence.append(e.model_copy(deep=True))
        e0 = m.evidence[0]
        also.append(AlsoSeen(id=m.id, title=m.title, severity=m.severity, path=e0.path,
                             cell=e0.cell, vba_module=e0.vba_module,
                             workflow_node=e0.workflow_node,
                             line_start=e0.line_start, line_end=e0.line_end,
                             cwe=list(m.cwe)))
        also.extend(m.also_seen_at)
    out.also_seen_at = also
    out.cwe = normalise_cwe([*leader.cwe, *(c for m in members for c in m.cwe)])
    total = _occurrences(leader) + sum(_occurrences(m) for m in members)
    out.tags = [t for t in out.tags if not t.startswith(OCCURRENCES)] + [f"{OCCURRENCES}{total}"]
    return out


def group_root_causes(findings: Sequence[Finding], census: Census | None) -> list[Finding]:
    """Model findings that share a root cause as one finding each; rejected, scanner and
    reviewer findings are passed through untouched, after the grouped ones."""
    g = _Grouper(census)
    eligible = sorted((f for f in findings if f.source == Source.model
                       and f.verification != Verification.rejected), key=g.key)
    rest = [f for f in findings if not (f.source == Source.model
                                        and f.verification != Verification.rejected)]
    taken = [False] * len(eligible)
    out: list[Finding] = []
    for i, leader in enumerate(eligible):
        if taken[i]:
            continue
        members = []
        for j in range(i + 1, len(eligible)):
            if not taken[j] and g.joins(leader, eligible[j]):
                taken[j] = True
                members.append(eligible[j])
        out.append(_merge(leader, members) if members else leader)
    return out + rest
