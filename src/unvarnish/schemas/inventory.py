from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.analysis.languages import (
    CONFIG_LANGS,
    DOC_LANGS,
    Classification,
    is_unread_code,
)

# Office formats that exist to hold macros. One still classed as binary or data is one whose
# macros could not be read, not one known to have none.
MACRO_FORMATS = (".xlsm", ".docm")


class HtmlBreakdown(BaseModel):
    markup_lines: int
    script_lines: int
    style_lines: int
    markup_bytes: int
    script_bytes: int
    style_bytes: int
    script_blocks: int
    style_blocks: int


class FileMetrics(BaseModel):
    path: str
    lines: int
    bytes: int
    functions: int | None = None
    max_function_lines: int | None = None
    max_function_name: str | None = None
    max_function_start: int | None = None
    max_function_end: int | None = None
    # In a notebook (UNVAR-133): the cell that holds the longest function, whose start and
    # end are then lines within that cell; the code cells measured. Left out when None.
    max_function_cell: int | None = Field(default=None, exclude_if=lambda v: v is None)
    cells: int | None = Field(default=None, exclude_if=lambda v: v is None)
    max_nesting: int | None = None
    comment_lines: int | None = None
    html: HtmlBreakdown | None = None
    metrics_method: Literal["treesitter", "lines"]


class FileRecord(BaseModel):
    path: str
    bytes: int
    lines: int
    language: str | None
    classification: Classification
    excluded: bool
    exclusion_reason: str | None


class CensusTotals(BaseModel):
    files: int = 0
    bytes: int = 0
    lines: int = 0
    excluded_files: int = 0
    excluded_bytes: int = 0
    symlinks_skipped: int = 0
    by_classification: dict[str, int] = Field(default_factory=dict)


class Census(BaseModel):
    tool: str
    files: list[FileRecord]
    totals: CensusTotals
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    failures: list[str] = Field(default_factory=list)  # files that could not be read or measured
    # In the git index although a .gitignore rule matches them, so they are analysed (UNVAR-28).
    tracked_despite_gitignore: list[str] = Field(default_factory=list)
    # Languages whose tree-sitter grammar could not be loaded, so their files were measured by
    # line counts (UNVAR-45), and the notes the findings document shows for them.
    grammars_unavailable: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    # sha256 over every file's path and content. Phases downstream are fresh while the census
    # data is unchanged (UNVAR-34), and scan and split read the source, so an edit that keeps
    # every size and line count must still change the census.
    content_digest: str = ""

    def has_code(self) -> bool:
        """Whether the tool holds a source or test file, or generated code, analysed or
        excluded; infrastructure as code (HCL), code in a language the census cannot name and
        a macro workbook nobody could read count too. False for a folder of data, documents or
        configuration alone, which has no code for a model to review (UNVAR-265)."""
        return any(f.classification in (Classification.source, Classification.test)
                   or (f.classification == Classification.generated and f.language is not None
                       and f.language not in CONFIG_LANGS | DOC_LANGS)
                   or (f.classification == Classification.config and f.language == "hcl")
                   or is_unread_code(f.path, f.classification)
                   or (f.classification in (Classification.binary, Classification.data)
                       and f.path.lower().endswith(MACRO_FORMATS))
                   for f in self.files)


class Metrics(BaseModel):
    tool: str
    files: list[FileMetrics]


class DependencyRecord(BaseModel):
    ecosystem: str
    name: str
    constraint: str | None
    manifest: str
    dev: bool = False
    # The licences deps.dev declares for the package osv-scanner resolved for this record, in
    # online mode only; None (and left out of the artifact) when not checked (UNVAR-93).
    licences: list[str] | None = Field(default=None, exclude_if=lambda v: v is None)
    # Read offline from a lockfile (UNVAR-104): the exact version it resolved, the lockfile,
    # and whether the tool declares the package (direct) or another package brings it in
    # (transitive). Each is left out at its default, so a record without a lockfile is what
    # it was before. A transitive record's `manifest` is its lockfile and its constraint None.
    version: str | None = Field(default=None, exclude_if=lambda v: v is None)
    lockfile: str | None = Field(default=None, exclude_if=lambda v: v is None)
    direct: bool = Field(default=True, exclude_if=lambda v: v)
    # An npm alias (`"my-alias": "npm:lodash@^3.0.0"`): `name` is the package it names and
    # this is the name the tool imports it by (UNVAR-152).
    alias: str | None = Field(default=None, exclude_if=lambda v: v is None)


class PackageLicences(BaseModel):
    """One package osv-scanner resolved in online mode, declared or transitive, with the
    licences deps.dev declares for it; an empty list when deps.dev knows none (UNVAR-93)."""
    ecosystem: str  # osv-scanner's name for it: PyPI, npm, crates.io, Go, Maven
    name: str
    version: str
    manifest: str  # the manifest or lockfile osv-scanner read it from
    licences: list[str] = Field(default_factory=list)


class MissingPackage(BaseModel):
    """A declared package deps.dev does not know (UNVAR-134): online only."""
    ecosystem: str  # the manifest parser's name: pypi, npm, cargo, go, maven, rubygems
    name: str
    manifest: str


class Dependencies(BaseModel):
    tool: str
    dependencies: list[DependencyRecord]
    advisories_checked: bool = False
    advisories: list[dict] = Field(default_factory=list)
    advisories_note: str | None = None  # why advisories were not checked
    # The fetch date of the end-of-life data bundle the run read, or None without one (UNVAR-43)
    eol_data_date: str | None = None
    # The fetch date of the exploit data bundle (CISA KEV and EPSS) that marked the advisories,
    # or None without one, and then why not (UNVAR-90)
    exploit_data_date: str | None = None
    exploit_data_note: str | None = None
    # Package licences (UNVAR-93): checked only in online mode, from deps.dev through
    # osv-scanner. Each is left out of the artifact at its default, so an offline inventory's
    # dependencies.json is what it was before licences existed.
    licences_checked: bool = Field(default=False, exclude_if=lambda v: not v)
    licences_note: str | None = Field(default=None, exclude_if=lambda v: v is None)  # why not
    packages: list[PackageLicences] = Field(default_factory=list, exclude_if=lambda v: not v)
    # The lockfiles the inventory read versions from (UNVAR-104); one it could not read is a
    # census note instead. Left out when empty.
    lockfiles: list[str] = Field(default_factory=list, exclude_if=lambda v: not v)
    # Whether each declared package exists on its registry (UNVAR-134): looked up on deps.dev
    # in online mode only. Each is left out at its default, so an offline inventory's
    # dependencies.json is what it was before.
    registry_checked: bool = Field(default=False, exclude_if=lambda v: not v)
    registry_note: str | None = Field(default=None, exclude_if=lambda v: v is None)
    registry_missing: list[MissingPackage] = Field(default_factory=list,
                                                   exclude_if=lambda v: not v)
