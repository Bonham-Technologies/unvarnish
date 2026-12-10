from __future__ import annotations

from pydantic import BaseModel, Field

from unvarnish.schemas.finding import Finding


class SkippedScanner(BaseModel):
    name: str
    error: str


class ScannerFindings(BaseModel):
    tool: str
    findings: list[Finding] = Field(default_factory=list)
    skipped: list[SkippedScanner] = Field(default_factory=list)
    scanners_run: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)  # e.g. "gitleaks: not installed"
    # What a scanner read, by kind, for a document to say what was checked: the
    # deployment_exposure scanner's files per family (UNVAR-98).
    coverage: dict[str, dict[str, int]] = Field(default_factory=dict)
    # The paths behind those counts, by scanner and kind, for a document to name them: the
    # CI pipeline files deployment_exposure read (UNVAR-137).
    coverage_files: dict[str, dict[str, list[str]]] = Field(default_factory=dict)
    # Functions over the oversized_files threshold, per file that has any (test files left
    # out, as in its findings), for findings.md's hotspot table (UNVAR-177). Empty, and left
    # out of the artifact, when the scanner did not run or found none.
    oversized_functions: dict[str, int] = Field(default_factory=dict,
                                                exclude_if=lambda v: not v)
