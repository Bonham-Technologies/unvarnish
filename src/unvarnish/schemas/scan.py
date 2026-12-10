from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.schemas.finding import Finding


class SkippedScanner(BaseModel):
    name: str
    error: str


class ImportedSarif(BaseModel):
    """One run of one SARIF file read by the SARIF import (UNVAR-178), or one file that could
    not be read (then `error` says why and the run fields are empty). Every string is the
    importer's cleaned text: charset-limited names, or redacted one-line text with hidden
    characters escaped, which a document still escapes as Markdown."""

    file: str  # the stored name under tools/<tool>/results/<origin>/
    origin: Literal["added", "config"]
    configured: str | None = None  # a config mirror: the `file` entry it copies
    producer: str | None = None  # the driver's name, charset-limited
    version: str | None = None  # the driver's version, charset-limited
    run_date: str | None = None  # the run's start (or end) time, ISO 8601 in UTC
    kept: int = 0  # results imported as evidence
    excluded: int = 0  # in files the census excludes (vendored, binary, ignored)
    outside_source: int = 0  # no location, or one that names no file of the tool
    over_cap: int = 0  # past the per-file result cap
    suppressed: int = 0  # kept results the client's scan marks suppressed
    skipped: int = 0  # results of kind pass or notApplicable
    error: str | None = None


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
    # The SARIF files the scan imported (UNVAR-178); left out of the artifact when none.
    imports: list[ImportedSarif] = Field(default_factory=list, exclude_if=lambda v: not v)
