"""Findings as data: SARIF 2.1.0 for code-scanning dashboards, CSV for tracker imports.

Both carry exactly the findings the findings document shows (scanner findings, the model
findings verification did not reject and the reviewer's own, re-rated as the reviewer said)
and pass every string through the secrets redactor. Findings the reviewer dismissed follow,
as SARIF suppressions and as CSV rows whose Triage column says so (UNVAR-132). Neither needs
pandoc."""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections.abc import Sequence
from urllib.parse import quote

from unvarnish import __version__
from unvarnish.analysis.triage import triage_findings
from unvarnish.artifacts import read_artifact
from unvarnish.config import TriageConfig
from unvarnish.engagement import ToolPaths
from unvarnish.render.inputs import _optional
from unvarnish.render.markdown import one_line
from unvarnish.scanners.reviewer_text import name_unread, read_failures
from unvarnish.scanners.secrets import redact_model_text
from unvarnish.schemas.finding import (
    Category,
    Evidence,
    Finding,
    Severity,
    documentation_note,
    evidence_location,
)
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.verify import ModelFindings
from unvarnish.util.cwe import normalise_cwe

SARIF_SCHEMA = ("https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
                "sarif-schema-2.1.0.json")
SARIF_VERSION = "2.1.0"
DRIVER_NAME = "Unvarnish"
MAX_RESULTS_PER_RUN = 25_000  # GitHub code scanning rejects a run with more results
LEVELS: dict[Severity, str] = {
    Severity.critical: "error", Severity.high: "error", Severity.medium: "warning",
    Severity.low: "note", Severity.info: "note",
}
# GitHub ranks security alerts by this score: 9.0+ critical, 7.0+ high, 4.0+ medium, else low.
SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.critical: "9.5", Severity.high: "8.0", Severity.medium: "5.5", Severity.low: "3.0",
}
# Columns are only ever appended (Triage, UNVAR-132; CWE, UNVAR-95; AlsoSeenAt, the ids of
# the findings grouped under this one by root cause, UNVAR-185), so an import mapping columns
# by position keeps working.
CSV_COLUMNS = ("Summary", "Description", "Severity", "Tool", "Category", "Source", "Path",
               "Lines", "FindingId", "Verification", "Triage", "CWE", "AlsoSeenAt")
# Categories GitHub ranks as security alerts by `security-severity`: known-vulnerable and
# end-of-life dependencies too (UNVAR-95). An info finding gets no score.
SECURITY_CATEGORIES = (Category.security, Category.dependency)
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")  # a spreadsheet would evaluate these


def load_findings(paths: ToolPaths, triage: TriageConfig | None = None,
                  extra: Sequence[Finding] = ()) -> list[Finding]:
    """The tool's findings as the findings document lists them, by severity, then those the
    reviewer dismissed, redacted. The id is kept from the unredacted finding, so it still
    matches findings.json. `extra`: the business context's findings (UNVAR-135)."""
    scan = read_artifact(paths.scanner_findings, ScannerFindings).data
    model = _optional(paths.model_findings, ModelFindings)
    found = name_unread(scan.findings, read_failures(paths.failures))
    t = triage_findings(scan.tool, found, model.findings if model else [], triage,
                        extra)
    return [redact_model_text(f) for f in (*t.findings, *t.dismissed)]


def _dismissed(f: Finding) -> bool:
    return f.triage is not None and f.triage.status == "false_positive"


def triage_text(f: Finding) -> str:
    """The CSV Triage cell: empty for a finding the reviewer did not touch."""
    t = f.triage
    if t is None:
        return ""
    if t.status == "false_positive":
        return f"dismissed as a false positive by {t.by}: {t.reason}"
    if t.status == "re_rated":
        return f"re-rated from {t.original_severity} by {t.by}: {t.reason}"
    if t.status == "accepted":  # a reviewer note; the finding stands as found (UNVAR-187)
        return f"accepted by {t.by}: {t.reason}"
    return f"added by {t.by}"


def _verification(f: Finding) -> str:
    return f.verification.value if f.verification else "unverified"


def _lines(e: Evidence) -> str:
    # "cell 3", "cell 3, line 2", "cell 3, lines 2-4" (UNVAR-133); "Module1, line 2" in a
    # macro workbook (UNVAR-181)
    if e.cell is not None or e.vba_module is not None or e.workflow_node is not None:
        return evidence_location(e).removeprefix(f"{e.path}, ")
    if e.line_start is None:
        return ""
    if e.line_end is not None and e.line_end > e.line_start:
        return f"{e.line_start}-{e.line_end}"
    return str(e.line_start)


# --- SARIF ------------------------------------------------------------------------------------

def rule_id(f: Finding) -> str:
    """One rule per (source, category, title): readable, and unique by the hash."""
    slug = re.sub(r"[^a-z0-9]+", "-", f.title.lower()).strip("-")[:48].strip("-") or "finding"
    digest = hashlib.sha256(f"{f.source}|{f.category}|{f.title}".encode()).hexdigest()[:8]
    return f"{f.source.value}/{f.category.value}/{slug}-{digest}"


def _location(e: Evidence) -> dict:
    physical: dict = {"artifactLocation": {"uri": quote(e.path)}}
    if e.cell is not None:
        # A notebook cell (UNVAR-133): its lines are not lines of the .ipynb file, so there
        # is no region; the location's message and properties say where it is instead.
        props: dict = {"cell": e.cell}
        if e.line_start is not None:
            props["cellLineStart"] = e.line_start
            props["cellLineEnd"] = e.line_end or e.line_start
        return {"physicalLocation": physical, "message": {"text": evidence_location(e)},
                "properties": props}
    if e.vba_module is not None:
        # A macro workbook's VBA module (UNVAR-181): its lines are not lines of the file
        # either, so the module and its lines are properties, as a cell's are.
        props = {"vbaModule": e.vba_module}
        if e.line_start is not None:
            props["moduleLineStart"] = e.line_start
            props["moduleLineEnd"] = e.line_end or e.line_start
        return {"physicalLocation": physical, "message": {"text": evidence_location(e)},
                "properties": props}
    if e.workflow_node is not None:
        # An n8n node (UNVAR-232): its lines are lines of the workflow's view, not of the
        # file, so the node and its lines are properties, as a module's are.
        props = {"workflowNode": e.workflow_node}
        if e.line_start is not None:
            props["nodeLineStart"] = e.line_start
            props["nodeLineEnd"] = e.line_end or e.line_start
        return {"physicalLocation": physical, "message": {"text": evidence_location(e)},
                "properties": props}
    if e.line_start is not None and e.line_start >= 1:
        region: dict = {"startLine": e.line_start}
        if e.line_end is not None and e.line_end >= e.line_start:
            region["endLine"] = e.line_end
        if e.excerpt:
            region["snippet"] = {"text": e.excerpt}
        physical["region"] = region
    return {"physicalLocation": physical}


def _related_text(e: Evidence) -> str:
    """A related location's message: its note, after the cell it is in for a notebook."""
    return (f"{evidence_location(e)}: {e.note}"
            if e.cell is not None or e.vba_module is not None or e.workflow_node is not None
            else str(e.note))


def _rule(rid: str, f: Finding) -> dict:
    """The rule from its first, so most severe, finding (findings arrive by severity)."""
    tags = [f.category.value, f.source.value]
    if f.category == Category.dependency:
        tags.append("security")  # GitHub shows a rule tagged security as a security alert
    props: dict = {"tags": tags}
    if f.category in SECURITY_CATEGORIES and f.severity in SECURITY_SEVERITY:
        props["security-severity"] = SECURITY_SEVERITY[f.severity]
    return {
        "id": rid,
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.summary or f.title},
        "help": {"text": f.remediation or f.summary or f.title},
        "defaultConfiguration": {"level": LEVELS[f.severity]},
        "properties": props,
    }


def _result(f: Finding, rid: str, index: int) -> dict:
    message = "\n\n".join(p for p in (f.summary, f.impact and f"Impact: {f.impact}") if p)
    props: dict = {"severity": f.severity.value, "source": f.source.value,
                   "category": f.category.value, "verification": _verification(f)}
    if f.confidence is not None:
        props["confidence"] = f.confidence
    if f.basis is not None:  # rests on documentation alone, capped at low (UNVAR-184)
        props["basis"] = f.basis
    if f.exploits is not None:  # per advisory: CISA KEV and EPSS (UNVAR-90)
        props["exploits"] = [e.model_dump(mode="json") for e in f.exploits]
    if f.also_seen_at:  # the findings grouped under this one by root cause (UNVAR-185)
        props["alsoSeenAt"] = [a.id for a in f.also_seen_at]
    if f.triage is not None and f.triage.original_severity is not None:  # (UNVAR-132)
        props["originalSeverity"] = f.triage.original_severity.value
        props["triage"] = triage_text(f)
    if f.triage is not None and f.triage.status == "accepted":
        # A property, not a suppression (UNVAR-187): any suppression may make a viewer hide
        # the result, and an accepted finding stands as found.
        props["triage"] = triage_text(f)
    result: dict = {
        "ruleId": rid, "ruleIndex": index, "level": LEVELS[f.severity],
        "message": {"text": message or f.title},
        "locations": [_location(f.evidence[0])],
        "partialFingerprints": {"unvarnishFindingId": f.id},
        "properties": props,
    }
    if _dismissed(f):  # SARIF 2.1.0 §3.35: kept in the log, hidden by code-scanning tools
        assert f.triage is not None
        result["suppressions"] = [{"kind": "external", "status": "accepted",
                                   "justification": f.triage.reason or "",
                                   "properties": {"reviewer": f.triage.by}}]
    if len(f.evidence) > 1:
        texts = _related_texts(f)
        result["relatedLocations"] = [
            {"id": n, **_location(e), **({"message": {"text": text}} if text else {})}
            for n, (e, text) in enumerate(zip(f.evidence[1:], texts, strict=True), start=1)]
    return result


def _related_texts(f: Finding) -> list[str | None]:
    """Each further evidence's message: "also seen at: <title>" where a grouped member's
    first evidence is (UNVAR-185), else its note, if any."""
    titles: dict[tuple, list[str]] = {}
    for a in f.also_seen_at:
        titles.setdefault((a.path, a.cell, a.vba_module, a.workflow_node, a.line_start,
                           a.line_end),
                          []).append(a.title)
    out: list[str | None] = []
    for e in f.evidence[1:]:
        names = titles.pop((e.path, e.cell, e.vba_module, e.workflow_node, e.line_start,
                            e.line_end), None)
        if names:
            out.append("; ".join(f"also seen at: {t}" for t in dict.fromkeys(names)))
        else:
            out.append(_related_text(e) if e.note else None)
    return out


def cwe_tags(cwe: Sequence[str]) -> list[str]:
    """GitHub's CWE tags, "external/cwe/cwe-798", sorted by number (UNVAR-95)."""
    return [f"external/cwe/{c.lower()}" for c in normalise_cwe(list(cwe))]


def _run(findings: list[Finding], automation_id: str) -> dict:
    rules: list[dict] = []
    index: dict[str, int] = {}
    cwes: dict[str, set[str]] = {}
    results: list[dict] = []
    for f in findings:
        rid = rule_id(f)
        if rid not in index:
            index[rid] = len(rules)
            rules.append(_rule(rid, f))
        cwes.setdefault(rid, set()).update(f.cwe)
        results.append(_result(f, rid, index[rid]))
    if any("suppressions" in r for r in results):  # SARIF 2.1.0 §3.27.23: all or none (UNVAR-214)
        for r in results:
            r.setdefault("suppressions", [])
    for rule in rules:  # a rule's CWE tags are the union over its findings
        rule["properties"]["tags"] += cwe_tags(sorted(cwes[rule["id"]]))
    driver = {"name": DRIVER_NAME, "version": __version__, "semanticVersion": __version__,
              "rules": rules}
    return {"tool": {"driver": driver}, "automationDetails": {"id": automation_id},
            "results": results}


def sarif_documents(tool: str, findings: list[Finding]) -> list[dict]:
    """One SARIF log with one run for the tool, or one log per MAX_RESULTS_PER_RUN results,
    each with its own automation id (GitHub's upload category) so uploads don't replace
    each other."""
    limit = MAX_RESULTS_PER_RUN
    chunks = [findings[i:i + limit] for i in range(0, len(findings), limit)] or [[]]
    many = len(chunks) > 1
    return [{"$schema": SARIF_SCHEMA, "version": SARIF_VERSION,
             "runs": [_run(chunk, f"unvarnish/{tool}-part{n}/" if many else f"unvarnish/{tool}/")]}
            for n, chunk in enumerate(chunks, start=1)]


# --- CSV --------------------------------------------------------------------------------------

def _description(f: Finding) -> str:
    parts = [documentation_note(f), f.summary, f.impact and f"Impact: {f.impact}",
             f.remediation and f"Remediation: {f.remediation}"]
    if len(f.evidence) > 1:
        further = []
        for e in f.evidence[1:]:
            where = evidence_location(e)
            further.append(f"- {where} ({one_line(e.note)})" if e.note else f"- {where}")
        parts.append("Further evidence:\n" + "\n".join(further))
    return "\n\n".join(p for p in parts if p)


def _cell(value: str) -> str:
    return f"'{value}" if value.startswith(FORMULA_START) else value


def csv_text(findings: list[Finding]) -> str:
    """One row per finding; csv quotes every cell that holds a newline, comma or quote."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for f in findings:
        e = f.evidence[0]
        writer.writerow([_cell(v) for v in (
            f.title, _description(f), f.severity.value, f.tool, f.category.value,
            f.source.value, e.path, _lines(e), f.id, _verification(f), triage_text(f),
            "; ".join(f.cwe), "; ".join(a.id for a in f.also_seen_at))])
    return buf.getvalue()
