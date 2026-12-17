from __future__ import annotations

import hashlib
import json
from datetime import date
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from unvarnish.util.cwe import normalise_cwe
from unvarnish.util.hidden_text import escape_optional


class Category(StrEnum):
    security = "security"
    data_handling = "data_handling"
    maintainability = "maintainability"
    reliability = "reliability"
    operability = "operability"
    compliance = "compliance"
    process = "process"
    dependency = "dependency"


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER: dict[Severity, int] = {s: i for i, s in enumerate(Severity)}


class Source(StrEnum):
    scanner = "scanner"
    model = "model"
    reviewer = "reviewer"  # added by the consultant in engagement.yaml (UNVAR-132)


class Effort(StrEnum):
    """Remediation-effort band (UNVAR-42): an input to the consultant's judgment, not a quote."""

    S = "S"
    M = "M"
    L = "L"
    XL = "XL"


EFFORT_PLACEHOLDERS = {"", "NONE", "NULL", "N/A", "NA", "UNKNOWN"}


def coerce_effort(value: object) -> object:
    """A model writes "m" or "None" for a band: upper-case it, and read a placeholder as no
    band. Anything else is left for the enum to reject."""
    if isinstance(value, str):
        value = value.strip().upper()
        return None if value in EFFORT_PLACEHOLDERS else value
    return value


class Verification(StrEnum):
    confirmed = "confirmed"
    downgraded = "downgraded"
    rejected = "rejected"
    not_required = "not_required"


def is_evidence_path(path: str) -> bool:
    """Whether evidence can cite this path: relative, POSIX and inside the tool. A file whose
    name holds a backslash cannot be cited, so the scan leaves it out with a note (UNVAR-131)."""
    return not (path.startswith("/") or "\\" in path or path.startswith("../"))


class Evidence(BaseModel):
    path: str
    # A notebook cell (UNVAR-133): its 1-based position among the notebook's cells, as
    # Jupyter shows it. Then line_start and line_end are lines within that cell, and None
    # cites the cell as a whole (or its stored output, which the note says). Left out of the
    # artifact when None, so evidence in any other file is what it was.
    cell: int | None = Field(default=None, exclude_if=lambda v: v is None)
    # A macro workbook's VBA module (UNVAR-181), by name: then line_start and line_end are
    # lines within that module, as the VBA editor numbers them. Left out when None.
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # An n8n workflow's node (UNVAR-232), by name: then line_start and line_end are lines
    # within that node's block of the workflow's view. Left out when None.
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)
    line_start: int | None = None
    line_end: int | None = None
    excerpt: str | None = None
    fingerprint: str | None = None
    note: str | None = None

    @field_validator("path")
    @classmethod
    def _relative_posix(cls, v: str) -> str:
        if not is_evidence_path(v):
            raise ValueError("evidence path must be a relative POSIX path inside the tool")
        return v

    @field_validator("excerpt", "note")
    @classmethod
    def _no_hidden_text(cls, v: str | None) -> str | None:
        # Hidden characters (bidi controls, zero-width, tag characters, encoded runs) are
        # shown as [U+XXXX] escapes in every excerpt and note, from any scanner or model, so
        # no document or export carries them raw (UNVAR-92).
        return escape_optional(v)


class AdvisoryExploit(BaseModel):
    """Exploit data for one dependency advisory, from the offline bundle (UNVAR-90)."""

    advisory: str  # the advisory's id, as the finding lists it
    cves: list[str] = Field(default_factory=list)  # its CVE aliases, the join key
    kev: bool = False  # in CISA's Known Exploited Vulnerabilities catalog
    kev_date_added: date | None = None
    epss: float | None = None  # FIRST EPSS probability, 0 to 1; None without a score
    epss_percentile: float | None = None


class FindingTriage(BaseModel):
    """The reviewer's judgement on a finding (UNVAR-132), set at render and export time from
    `triage` in engagement.yaml; never stored in the findings artifacts."""

    status: Literal["false_positive", "re_rated", "added", "accepted"]  # accepted: UNVAR-187
    by: str
    reason: str | None = None
    original_severity: Severity | None = None  # re_rated: the severity before the override


def evidence_location(e: Evidence, end: bool = True) -> str:
    """Where evidence points, as the documents and exports show it: `path`, `path:12`,
    `path:12-14`; in a notebook cell `path, cell 3`, `path, cell 3, line 2` or
    `path, cell 3, lines 2-4` (UNVAR-133); in a VBA module `path, Module1`,
    `path, Module1, line 2` or `path, Module1, lines 2-4` (UNVAR-181); in an n8n node
    `path, node "Fetch orders", line 3` (UNVAR-232). With `end` False, only the first line."""
    if e.cell is not None or e.vba_module is not None or e.workflow_node is not None:
        where = (f"{e.path}, cell {e.cell}" if e.cell is not None
                 else f"{e.path}, {e.vba_module}" if e.vba_module is not None
                 else f"{e.path}, node {node_label(e.workflow_node or '')}")
        if e.line_start is None:
            return where
        if end and e.line_end is not None and e.line_end > e.line_start:
            return f"{where}, lines {e.line_start}-{e.line_end}"
        return f"{where}, line {e.line_start}"
    if e.line_start is None:
        return e.path
    if end and e.line_end is not None and e.line_end > e.line_start:
        return f"{e.path}:{e.line_start}-{e.line_end}"
    return f"{e.path}:{e.line_start}"


def node_label(name: str) -> str:
    """An n8n node's name as locations show it (UNVAR-232): in double quotes, JSON-escaped."""
    return json.dumps(name, ensure_ascii=False)


class AlsoSeen(BaseModel):
    """A finding grouped under another that shares its root cause (UNVAR-185): what it said
    and where, so the documents list it as "also seen at" rather than as its own finding.
    Its evidence is in the primary's; its id is kept so a triage entry on it can be found."""

    id: str
    title: str
    severity: Severity  # its own, which never lifts the group's
    path: str
    cell: int | None = Field(default=None, exclude_if=lambda v: v is None)
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)
    line_start: int | None = None
    line_end: int | None = None
    cwe: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)

    @field_validator("cwe", mode="before")
    @classmethod
    def _cwe(cls, value: object) -> list[str]:
        return normalise_cwe(value)

    def evidence(self) -> Evidence:
        return Evidence(path=self.path, cell=self.cell, vba_module=self.vba_module,
                        workflow_node=self.workflow_node, line_start=self.line_start,
                        line_end=self.line_end)

    def location(self) -> str:
        return evidence_location(self.evidence())


def compute_finding_id(tool: str, category: Category, title: str, evidence: Evidence) -> str:
    # A cell or a VBA module joins the key only when set, so every other finding keeps its id.
    cell = f"|cell {evidence.cell}" if evidence.cell is not None else ""
    if evidence.vba_module is not None:
        cell += f"|module {evidence.vba_module}"
    if evidence.workflow_node is not None:  # an n8n node (UNVAR-232)
        cell += f"|node {evidence.workflow_node}"
    key = (f"{tool}|{category}|{title}|{evidence.path}|{evidence.line_start}"
           f"|{evidence.fingerprint or ''}{cell}")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


class Finding(BaseModel):
    id: str = ""
    tool: str
    category: Category
    severity: Severity
    title: str
    summary: str
    impact: str
    remediation: str
    evidence: list[Evidence] = Field(min_length=1)
    effort: Effort | None = None  # remediation band; None renders "not estimated" (UNVAR-42)
    effort_note: str | None = None  # one line: why this band
    source: Source
    scanner: str | None = None
    model: str | None = None
    verification: Verification | None = None
    verification_note: str | None = None  # the verifier's one-line reason
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    tags: list[str] = Field(default_factory=list)
    # CWE ids such as "CWE-798", sorted by number (UNVAR-95): from the scanner rule's table,
    # an Opengrep rule's metadata or the model's closed list. Left out of the artifact when
    # empty, so a finding without one dumps as it did before; never part of the id.
    cwe: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Dependency advisories' exploit data, in the order the finding lists them; None (and
    # left out of the artifact) without an exploit data bundle (UNVAR-90).
    exploits: list[AdvisoryExploit] | None = Field(default=None,
                                                   exclude_if=lambda v: v is None)
    # "documentation" when every piece of evidence is documentation (UNVAR-184): the finding
    # describes a design spec, plan, README or changelog, not shipped code, and verify capped
    # it at low. Left out of the artifact when None, and never part of the id.
    basis: Literal["documentation"] | None = Field(default=None,
                                                   exclude_if=lambda v: v is None)
    # The findings grouped under this one as sharing its root cause (UNVAR-185), their
    # evidence appended to this one's. Left out of the artifact when empty; never in the id.
    also_seen_at: list[AlsoSeen] = Field(default_factory=list, exclude_if=lambda v: not v)
    # The reviewer's triage (UNVAR-132); None, and left out, everywhere but a render.
    triage: FindingTriage | None = Field(default=None, exclude_if=lambda v: v is None)

    @field_validator("cwe", mode="before")
    @classmethod
    def _cwe(cls, value: object) -> list[str]:
        return normalise_cwe(value)  # never fails a load: what is not an id is dropped

    @model_validator(mode="after")
    def _finalise(self) -> Finding:
        if not self.id:
            self.id = compute_finding_id(self.tool, self.category, self.title, self.evidence[0])
        if self.source == Source.scanner and self.verification is None:
            self.verification = Verification.not_required
        return self


CAPPED_FROM = "capped-from:"


def capped_from(f: Finding) -> str | None:
    """The severity the model gave a finding verify capped for resting on documentation alone
    (UNVAR-184); None when it was not capped."""
    return next((t.removeprefix(CAPPED_FROM) for t in f.tags if t.startswith(CAPPED_FROM)),
                None)


def documentation_note(f: Finding) -> str | None:
    """One plain sentence saying a finding rests on documentation, not code (UNVAR-184), for
    the exports; None for any other finding."""
    if f.basis != "documentation":
        return None
    was = capped_from(f)
    tail = f"capped at low from {was}" if was else "never rated above low"
    return ("Documentation only: every piece of evidence is documentation, so this describes "
            f"a plan or a document, not shipped code; {tail}.")
