"""The reviewer's triage of findings (UNVAR-132): dismissals, severity overrides,
reviewer-added findings and (UNVAR-187) reviewer notes on accepted findings, from `triage` in
engagement.yaml.

No model calls. Applied wherever findings are counted or listed (the findings document, the
comparison's risk table and verdicts, the brief, the exports and the re-audit delta), never
to the findings artifacts, so it survives every rerun and changes no model phase's inputs.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from unvarnish.analysis.context import context_findings
from unvarnish.artifacts import read_artifact
from unvarnish.config import ReviewerFinding, TriageConfig, parse_evidence
from unvarnish.render.findings import finding_order, merged_findings
from unvarnish.schemas.delta import BaselineSnapshot
from unvarnish.schemas.finding import (
    Evidence,
    Finding,
    FindingTriage,
    Source,
    Verification,
)
from unvarnish.schemas.inventory import Census
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.verify import ModelFindings

if TYPE_CHECKING:
    from unvarnish.engagement import Engagement

NOT_STATED = "Not stated by the reviewer."
UNNAMED = "the reviewer"


@dataclass
class Triaged:
    findings: list[Finding]  # what the documents count: re-rated and added, dismissals left out
    dismissed: list[Finding] = field(default_factory=list)  # each with its triage


def _name(triage: TriageConfig, by: str | None) -> str:
    return by or triage.reviewer or UNNAMED


def active(triage: TriageConfig | None) -> TriageConfig | None:
    return None if triage is None or triage.does_nothing() else triage


def dismissed_ids(triage: TriageConfig | None) -> set[str]:
    if active(triage) is None:
        return set()
    return {i for i, e in triage.findings.items() if e.status == "false_positive"}  # type: ignore[union-attr]


def without_dismissed(findings: list[Finding], triage: TriageConfig | None) -> list[Finding]:
    """`findings` in their own order, less the dismissed: for the counts read from scanner
    tags (secrets, client exposure, end of life), which no severity changes."""
    gone = dismissed_ids(triage)
    return [f for f in findings if f.id not in gone] if gone else findings


def dismissed_kev(findings: list[Finding], triage: TriageConfig | None) -> int:
    """The CISA KEV advisories on the dismissed advisory findings in `findings`: each
    advisory finding lists every advisory of its package, so this is what to subtract from
    the dependency inventory's known-exploited count."""
    gone = dismissed_ids(triage)
    return sum(1 for f in findings if f.id in gone for e in (f.exploits or []) if e.kev)


def rerated(findings: list[Finding], triage: TriageConfig | None) -> list[Finding]:
    """`findings` with each severity override applied, in the same order, and each accepted
    finding carrying its reviewer note at its own severity (UNVAR-187). An override to the
    severity a finding already has is refused: it changes nothing, and `run` and `compare`
    warn (`same_severity_warnings`)."""
    t = active(triage)
    if t is None:
        return findings
    out = []
    for f in findings:
        e = t.findings.get(f.id)
        if e is not None and e.severity is not None and e.severity != f.severity:
            f = f.model_copy(update={"severity": e.severity, "triage": FindingTriage(
                status="re_rated", by=_name(t, e.by), reason=e.reason,
                original_severity=f.severity)})
        elif e is not None and e.status == "accepted":
            f = f.model_copy(update={"triage": FindingTriage(
                status="accepted", by=_name(t, e.by), reason=e.reason)})
        out.append(f)
    return out


def reviewer_finding(a: ReviewerFinding, triage: TriageConfig) -> Finding:
    evidence = [Evidence(path=p, line_start=s, line_end=e)
                for p, s, e in (parse_evidence(x) for x in a.evidence)]
    if not evidence:  # an interview, a walkthrough: about the tool as a whole
        evidence = [Evidence(path=".", note=a.note)]
    elif a.note:
        evidence[0].note = a.note
    return Finding(tool=a.tool, category=a.category, severity=a.severity, title=a.title,
                   summary=a.summary, impact=a.impact or NOT_STATED,
                   remediation=a.remediation or NOT_STATED, evidence=evidence,
                   effort=a.effort, source=Source.reviewer,
                   verification=Verification.not_required,
                   triage=FindingTriage(status="added", by=_name(triage, a.by)))


def triage_findings(tool: str, scan: list[Finding], model: list[Finding],
                    triage: TriageConfig | None,
                    extra: Sequence[Finding] = ()) -> Triaged:
    """The tool's findings as the documents count them: scanner and live model findings,
    re-rated, with the reviewer's own added and the dismissed set apart, by severity.
    `extra` are findings no artifact holds, from the business context (UNVAR-135); the
    reviewer can dismiss or re-rate them like any other."""
    merged = merged_findings([*scan, *extra], model)
    t = active(triage)
    if t is None:
        return Triaged(merged)
    gone = dismissed_ids(t)
    dismissed = [f.model_copy(update={"triage": FindingTriage(
        status="false_positive", by=_name(t, t.findings[f.id].by),
        reason=t.findings[f.id].reason)}) for f in merged if f.id in gone]
    live = rerated([f for f in merged if f.id not in gone], t)
    live += [reviewer_finding(a, t) for a in t.added if a.tool == tool]
    return Triaged(sorted(live, key=finding_order), dismissed)


def live_findings(tool: str, scan: list[Finding], model: list[Finding],
                  triage: TriageConfig | None, extra: Sequence[Finding] = ()) -> list[Finding]:
    return triage_findings(tool, scan, model, triage, extra).findings


def same_severity_warnings(eng: Engagement) -> list[str]:
    """One line per severity override naming the severity its finding already has
    (UNVAR-187): refused, since a re-rating that changes nothing would still read and count as
    one; the line points to `status: accepted`, which notes a finding as found."""
    t = active(eng.config.triage)
    if t is None:
        return []
    severity: dict[str, str] = {}
    for tool in eng.tool_names():
        p = eng.tool_paths(tool)
        for f in (*_findings(p.scanner_findings, ScannerFindings),
                  *_findings(p.model_findings, ModelFindings),
                  *context_findings(tool, eng.config)):
            severity[f.id] = f.severity.value
    out = []
    for i, e in sorted(t.findings.items()):
        if e.severity is not None and severity.get(i) == e.severity.value:
            out.append(f"triage.findings: {i} is already {e.severity.value}, so this severity "
                       "override is refused and changes nothing; to note a finding without "
                       "re-rating it, use status: accepted with the reason")
    return out


def _findings(path, cls) -> list[Finding]:
    if not path.exists():
        return []
    try:
        return list(read_artifact(path, cls).data.findings)
    except Exception:  # an unreadable artifact is reported where it is used
        return []


def _ids(path, cls) -> set[str]:
    return {f.id for f in _findings(path, cls)}


def _line_counts(path) -> dict[str, int] | None:
    """The census's files and their line counts, or None when there is no readable census."""
    if not path.exists():
        return None
    try:
        return {f.path: f.lines for f in read_artifact(path, Census).data.files}
    except Exception:  # an unreadable census is reported where it is used
        return None


def _evidence_warnings(a: ReviewerFinding, lines: dict[str, int]) -> list[str]:
    """A line for each of a reviewer finding's evidence entries that names a file the census
    does not hold, or a line past the end of its file (UNVAR-196). A folder (a path some
    census file sits under, or ".") is about the tool's code there, so it is not checked."""
    out = []
    for e in a.evidence:
        path, start, end = parse_evidence(e)
        path = path.removeprefix("./").rstrip("/")
        if path in ("", ".") or (path not in lines
                                 and any(p.startswith(path + "/") for p in lines)):
            continue
        what = f'triage.added: "{a.title}" ({a.tool}) cites {e.strip()}'
        if path not in lines:
            out.append(f"{what}, a file not in the tool's census; check the path (relative to "
                       "the tool, as findings.md shows it)")
        elif (end or start or 0) > lines[path]:
            out.append(f"{what}, past the end of {path} ({lines[path]} lines); check the line "
                       "numbers")
    return out


def triage_warnings(eng: Engagement) -> list[str]:
    """One line for the triage ids no tool's findings (or stored baseline) hold, one for
    reviewer findings naming a tool the engagement does not have, and one for each reviewer
    finding's evidence entry on a file the tool's census does not hold or past the end of its
    file (UNVAR-196). An id changes when its finding moves, so a stale entry is worth a
    warning, not an error.

    Findings grouped by root cause (UNVAR-185): an entry on a member's id changes nothing, so
    it gets a line naming the primary to move it to; an entry on a primary with members gets
    a line saying how many locations it now covers."""
    t = active(eng.config.triage)
    if t is None:
        return []
    names = eng.tool_names()
    known: set[str] = set()
    members: dict[str, str] = {}  # a member's id: its primary's
    covers: dict[str, int] = {}   # a primary with members: its locations
    for tool in names:
        p = eng.tool_paths(tool)
        model = _findings(p.model_findings, ModelFindings)
        baseline = _findings(p.baseline, BaselineSnapshot)
        for f in model:
            if f.also_seen_at:
                covers[f.id] = len(f.evidence)
                members.update((a.id, f.id) for a in f.also_seen_at)
        known |= (_ids(p.scanner_findings, ScannerFindings) | {f.id for f in model}
                  | {f.id for f in baseline}
                  | {a.id for f in baseline for a in f.also_seen_at}
                  | {f.id for f in context_findings(tool, eng.config)})
    known |= members.keys()
    out = []
    unknown = sorted(i for i in t.findings if i not in known)
    if unknown:
        out.append(f"triage.findings: no finding has the id {', '.join(unknown)}; these entries "
                   "change nothing (an id changes when its finding moves: check the ids in "
                   "findings.md)")
    for i in sorted(i for i in t.findings if i in members):
        out.append(f"triage.findings: {i} is grouped under {members[i]}, which shares its root "
                   f"cause; this entry changes nothing: move it to {members[i]}")
    for i in sorted(i for i in t.findings if i in covers):
        out.append(f"triage.findings: {i} now covers {covers[i]} locations (findings that "
                   "share its root cause are grouped under it); the entry applies to all of "
                   "them")
    strays = sorted({a.tool for a in t.added if a.tool not in names})
    if strays:
        out.append(f"triage.added: no tool named {', '.join(strays)} in this engagement; those "
                   "findings appear nowhere")
    cited = {a.tool for a in t.added if a.evidence and a.tool in names}
    censuses = {tool: _line_counts(eng.tool_paths(tool).census) for tool in cited}
    for a in t.added:
        lines = censuses.get(a.tool)
        if lines is not None:  # no census yet: nothing to check against
            out += _evidence_warnings(a, lines)
    return out
