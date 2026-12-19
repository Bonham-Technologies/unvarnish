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
    past_end: int = 0  # kept results citing a line past the end of our copy (UNVAR-238)
    error: str | None = None


class SuiteQuality(BaseModel):
    """What a tool's tests check (UNVAR-180), measured by the hygiene scanner from the source
    alone: no test runs and no model is asked."""

    test_files: int = 0  # live test files in a programming language
    test_lines: int = 0  # their census lines (fixture data, config and docs left out)
    functions: int = 0  # test functions found with tree-sitter
    assertion_free: int = 0  # of those, not skipped and asserting nothing
    skipped: int = 0  # skipped or disabled (skip, xit, @Ignore, t.Skip)
    measured_languages: list[str] = Field(default_factory=list)
    # Test-code languages not measured, by name: "rust", or "java (grammar not installed)".
    not_measured: list[str] = Field(default_factory=list)
    runners: list[str] = Field(default_factory=list)  # CI files and scripts that run the suite


class AgentSetupFile(BaseModel):
    """One agent setup file hidden_text's agent setup pass read (UNVAR-230): what it lets an
    assistant do on the machine of whoever opens the repository. Each phrase names tools,
    events, servers and variables only, charset-limited; no value, URL or command line."""

    path: str
    kind: str  # "Claude Code settings", "MCP servers (Cursor)", "Codex config", ...
    permits: list[str] = Field(default_factory=list)


class AgentSkill(BaseModel):
    """One agent skill (a `SKILL.md` in a `skills/` folder) with its declared tools and the
    scripts bundled beside it (UNVAR-230)."""

    path: str  # the skill's SKILL.md
    name: str
    allowed_tools: list[str] = Field(default_factory=list)  # as labels, values cut
    scripts: list[str] = Field(default_factory=list)  # relative to the skill's folder


class AgentSetup(BaseModel):
    files: list[AgentSetupFile] = Field(default_factory=list)
    skills: list[AgentSkill] = Field(default_factory=list)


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
    # What the tests check (UNVAR-180); None, and left out of the artifact, when the hygiene
    # scanner did not run or its test-quality step failed: "not checked".
    test_quality: SuiteQuality | None = Field(default=None, exclude_if=lambda v: v is None)
    # The agent setup files and skills found (UNVAR-230); None, and left out of the
    # artifact, when hidden_text did not run or found none, so a tool without
    # them renders exactly as before.
    agent_setup: AgentSetup | None = Field(default=None, exclude_if=lambda v: v is None)
