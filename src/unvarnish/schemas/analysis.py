from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from unvarnish.schemas.cost import Usage
from unvarnish.schemas.finding import Category, Effort, Finding, Severity, coerce_effort
from unvarnish.util.cwe import CweId, model_cwe


class UnitKind(StrEnum):
    function = "function"
    class_def = "class"
    method = "method"
    group = "group"
    script_block = "script_block"
    style_block = "style_block"
    markup = "markup"
    window = "window"
    file = "file"


class Unit(BaseModel):
    id: str
    tool: str
    module_id: str
    path: str
    language: str | None
    kind: UnitKind
    name: str | None = None
    line_start: int
    line_end: int
    byte_start: int
    byte_end: int
    token_estimate: int
    split_method: Literal["structural", "windowed"]
    generated: bool = False
    # A notebook's code cell (UNVAR-133): the cell's number, and the line within the cell
    # where the unit starts. A notebook unit's lines and bytes are offsets into the
    # notebook's view (analysis/notebooks.py), never into the JSON file. Both are left out
    # of the artifact when None, so every other unit is what it was.
    cell: int | None = Field(default=None, exclude_if=lambda v: v is None)
    cell_line: int | None = Field(default=None, exclude_if=lambda v: v is None)
    # A macro workbook's VBA module (UNVAR-181): its name, with `cell_line` then the line
    # within the module where the unit starts. Lines and bytes are offsets into the
    # workbook's view (analysis/workbooks.py), never into the file. Left out when None.
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # An n8n workflow's node (UNVAR-232): its name, with `cell_line` then the line within
    # the node's block where the unit starts. Lines and bytes are offsets into the
    # workflow's view (analysis/workflows.py), never into the file. Left out when None.
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)

    def cell_line_of(self, line: int) -> int:
        """The line within the unit's cell (VBA module or n8n node) of one of its lines (a
        view line)."""
        return line - self.line_start + (self.cell_line or 1)

    def cell_lines(self) -> tuple[int, int]:
        """The unit's first and last line within its cell (VBA module or n8n node)."""
        return self.cell_line_of(self.line_start), self.cell_line_of(self.line_end)


class SkippedFile(BaseModel):
    path: str
    reason: str


class UnitsIndex(BaseModel):
    tool: str
    unit_tokens: int
    units: list[Unit]
    modules: dict[str, list[str]] = Field(default_factory=dict)
    skipped: list[SkippedFile] = Field(default_factory=list)


class ExternalRef(BaseModel):
    system: str
    kind: Literal["http", "db", "file", "queue", "env", "process", "library", "other"]
    detail: str


class CandidateFinding(BaseModel):
    category: Category
    severity: Severity
    title: str
    summary: str
    impact: str
    remediation: str
    effort: Effort | None = None
    effort_note: str | None = None
    line_start: int
    line_end: int
    excerpt: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    # From the closed list only (UNVAR-95): an id outside it is dropped and logged, and the
    # finding kept.
    cwe: list[CweId] = Field(default_factory=list)

    @field_validator("effort", mode="before")
    @classmethod
    def _effort(cls, value: object) -> object:
        return coerce_effort(value)

    @field_validator("cwe", mode="before")
    @classmethod
    def _cwe(cls, value: object) -> list[str]:
        return model_cwe(value)


PLACEHOLDER_RE = re.compile(
    r"^\W*(?:none|n/?a|nil|null|not applicable|no(?:ne)?(?: \w+)? (?:identified|found|known)"
    r"|no risks?|nothing|-+)\W*$", re.I)


def _real(value: str | None) -> bool:
    return bool(value and value.strip() and not PLACEHOLDER_RE.match(value.strip()))


class UnitExtraction(BaseModel):
    purpose: str
    interface: list[str] = Field(default_factory=list)
    external_calls: list[ExternalRef] = Field(default_factory=list)
    data_read: list[str] = Field(default_factory=list)
    data_written: list[str] = Field(default_factory=list)
    auth_behaviour: str | None = None
    error_handling: str | None = None
    risks: list[str] = Field(default_factory=list)
    candidate_findings: list[CandidateFinding] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("interface", "data_read", "data_written", "risks")
    @classmethod
    def _drop_placeholders(cls, values: list[str]) -> list[str]:
        """Smaller models write "None" or "N/A" where the schema wants an empty list."""
        return [v for v in values if _real(v)]

    @field_validator("auth_behaviour", "error_handling")
    @classmethod
    def _null_placeholders(cls, value: str | None) -> str | None:
        return value if _real(value) else None


class UnitResult(BaseModel):
    unit: Unit
    extraction: UnitExtraction
    findings: list[Finding] = Field(default_factory=list)
    dropped_findings: int = 0
    backend: str
    model: str
    usage: Usage
    prompt_version: str
    attempts: int = 1


class FailureRecord(BaseModel):
    phase: str
    unit_id: str | None = None
    path: str | None = None
    error: str
    attempts: int = 1
    # Tokens the failed call spent (UNVAR-191); None for a failure that made no model call,
    # and in records written before it.
    usage: Usage | None = None
    # Where the unit is ("lines 3-20"), when it holds text addressed to automated reviewers
    # (UNVAR-256): the finding names such a unit the model did not read.
    reviewer_text: str | None = Field(default=None, exclude_if=lambda v: v is None)


class Failures(BaseModel):
    tool: str
    items: list[FailureRecord] = Field(default_factory=list)


class ExtractState(BaseModel):
    tool: str
    backend: str
    model: str
    prompt_version: str
    units_total: int = 0
    units_done: int = 0
    units_failed: int = 0
    usage: Usage = Field(default_factory=Usage)
    stopped_for_budget: bool = False
    # The run stopped because the model server could not be reached or refused the call
    # (BackendUnavailable), not because of the budget (UNVAR-78). False in older states.
    backend_unreachable: bool = False
    # Digest of the done units' ids and inputs hashes (backend, model, effort, prompt, source),
    # and of the recorded inputs hash of any artifact an undone unit still has on disk.
    # A state written while units are still failing records no inputs hash, so this is what
    # tells the rollups which extractions they read (UNVAR-47). Empty in older states.
    units_digest: str = ""
