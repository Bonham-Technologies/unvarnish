from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.config import ConsolidationConstraints, ToolBusinessContext
from unvarnish.schemas.cost import Usage


class CapabilityRef(BaseModel):
    tool: str
    capability_id: str


class NormalisedCapability(BaseModel):
    name: str
    description: str
    actor: str
    members: list[CapabilityRef] = Field(default_factory=list)


class CapabilityNormalisation(BaseModel):
    """Model output: every tool's capabilities grouped into cross-tool capabilities."""

    capabilities: list[NormalisedCapability] = Field(default_factory=list)


class MatrixCell(BaseModel):
    tool: str
    labels: list[str] = Field(default_factory=list)  # "actor can action object" per member


class MatrixRow(BaseModel):
    name: str
    description: str
    actor: str
    cells: list[MatrixCell]
    tools_covering: int
    unmapped: bool = False  # a tool capability the model did not place in any group


class IntegrationEntry(BaseModel):
    tool: str
    kind: str
    direction: str | None = None
    description: str


class IntegrationRow(BaseModel):
    name: str
    category: Literal["data_store", "external_system"]
    entries: list[IntegrationEntry]
    tools: list[str]


class IntegrationItem(BaseModel):
    """One store or external system as one tool describes it; the input to grouping."""

    id: str        # "<tool>#<n>"
    tool: str
    category: Literal["data_store", "external_system"]
    name: str
    kind: str
    direction: str | None = None
    description: str


class IntegrationGroup(BaseModel):
    name: str
    members: list[str] = Field(default_factory=list)
    internal: bool = False   # in-process state (memory caches, UI stores): not an integration


class IntegrationGrouping(BaseModel):
    """Model output: which tools' stores and systems are the same thing."""

    groups: list[IntegrationGroup] = Field(default_factory=list)


class RiskRow(BaseModel):
    tool: str
    model_analysed: bool
    files_analysed: int
    source_lines: int
    largest_file_lines: int
    tests_present: bool
    secrets_current: int
    secrets_history: int
    bus_factor: int | None
    top_author_share: float | None
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    critical_or_high: int = 0
    ai_indicators: int = 0
    dependency_vulnerabilities: int | None = None
    # None when the client_exposure scanner did not run for the tool (UNVAR-39).
    client_exposed_credentials: int | None = None
    open_tables: int | None = None
    # Findings per remediation-effort band, "none" for not estimated (UNVAR-42); empty in a
    # comparison written before the bands existed.
    findings_by_effort: dict[str, int] = Field(default_factory=dict)
    # AI providers the tool's code uses, by hosting ("hosted", "local", "unknown"); None when
    # the ai_usage scanner did not run for the tool (UNVAR-91).
    ai_services: dict[str, list[str]] | None = None
    # What it takes to run the tool (UNVAR-253): environment variables the code reads that no
    # env template, README or Compose file names, and the schedules it runs on. None when
    # they were not read for the tool.
    undocumented_env: int | None = None
    schedules: int | None = None
    # Oversized files in the most changed tenth of the tool's code files, the oversized_files
    # scanner's hotspot finding (UNVAR-177); None without git history, when the scanner did
    # not run, or in a comparison written before the count existed.
    hotspot_files: int | None = None
    # What the tests check (UNVAR-180): test lines from the census; test functions, those
    # asserting nothing and those skipped from the hygiene scanner, None when it did not
    # measure them. All None in a comparison written before the measures existed.
    test_lines: int | None = None
    test_functions: int | None = None
    assertion_free_tests: int | None = None
    skipped_tests: int | None = None
    # Scanner findings per severity after the reviewer's triage, model and business-context
    # findings left out: the "review first" order (UNVAR-233). None in a comparison written
    # before it.
    scanner_findings_by_severity: dict[str, int] | None = None
    # The review trail from git history (UNVAR-234): landings reviewed (a pull request or a
    # second person) and landed through a pull request, None without human landings.
    # review_history is False for a tool without git history and None in a comparison
    # written before the measure (or from a git.json without the review trail).
    reviewed_share: float | None = None
    pr_share: float | None = None
    review_history: bool | None = None
    # Whether the tool holds any code (`Census.has_code`, UNVAR-265); None in a comparison
    # written before it, which reads as code.
    has_code: bool | None = None


class AbstractRequirement(BaseModel):
    statement: str
    serves: list[str] = Field(default_factory=list)  # tool names whose users it serves


class ApproachRecommendation(BaseModel):
    capability: str
    recommended_tool: str
    rationale: str


class Consolidation(BaseModel):
    """Model output: a starting point for the consultant's consolidation architecture."""

    union_capabilities: list[str] = Field(default_factory=list)
    abstract_requirements: list[AbstractRequirement] = Field(default_factory=list)
    recommended_approach: list[ApproachRecommendation] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)
    constraint_conflicts: list[str] = Field(default_factory=list)


Verdict = Literal["keep", "fix", "replace", "retire", "merge"]


class ToolVerdict(BaseModel):
    """A rule-based candidate verdict for one tool (UNVAR-102), never written by a model."""

    tool: str
    verdict: Verdict | None = None  # None: no complete model analysis, or no code
    rule: int  # the rule that matched, numbered as in docs/operations.md
    why: str
    facts: list[str] = Field(default_factory=list)
    merge_into: str | None = None
    no_code: bool = False  # the tool holds no code, so no model analysis is missing (UNVAR-265)

    @property
    def label(self) -> str:
        """The verdict as the documents write it."""
        return self.verdict or ("no source code" if self.no_code else "not enough evidence")


class SharedCode(BaseModel):
    """Code two tools share (UNVAR-136): a join of their duplication hash sets, no model."""

    tools: list[str]  # the pair, in engagement order
    smaller: str  # the tool with fewer lines compared, whose lines are counted
    lines: int | None = None  # its lines also in the other tool; None: not comparable
    share: float | None = None  # those lines over its lines compared


class ToolSummary(BaseModel):
    tool: str
    purpose: str | None
    actors: list[str] = Field(default_factory=list)
    capabilities: int = 0
    source_lines: int = 0
    model_analysed: bool = False


class Comparison(BaseModel):
    """Artifact comparison/comparison.json."""

    tools: list[str]
    tools_with_model: list[str]
    tools_not_run: list[str] = Field(default_factory=list)  # registered but never analysed
    summaries: list[ToolSummary]
    capability_matrix: list[MatrixRow] = Field(default_factory=list)
    unmapped_capabilities: int = 0
    dropped_references: int = 0
    integration_map: list[IntegrationRow] = Field(default_factory=list)
    risk_table: list[RiskRow] = Field(default_factory=list)
    consolidation: Consolidation | None = None
    # Empty in a comparison written before the verdicts existed (UNVAR-102).
    verdicts: list[ToolVerdict] = Field(default_factory=list)
    # Every pair of tools the duplication scanner ran for (UNVAR-136); None when it ran for
    # fewer than two. The tools it did not run for are listed.
    shared_code: list[SharedCode] | None = None
    shared_code_unchecked: list[str] = Field(default_factory=list)
    constraints: ConsolidationConstraints | None = None
    # The business context recorded per tool (UNVAR-135), copied from engagement.yaml, never
    # from a model; left out of the artifact when none is recorded.
    contexts: dict[str, ToolBusinessContext] | None = Field(default=None,
                                                            exclude_if=lambda v: v is None)
    normalised: bool = True  # False when capability matching did not run or failed
    skipped_reason: str | None = None
    backend: str | None = None
    model: str | None = None
    usage: Usage = Field(default_factory=Usage)
    prompt_version: str | None = None
    stopped_for_budget: bool = False
