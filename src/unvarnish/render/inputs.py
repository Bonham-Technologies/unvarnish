from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

from unvarnish.analysis.context import context_findings
from unvarnish.artifacts import read_artifact
from unvarnish.config import TriageConfig, active_triage
from unvarnish.phases.base import ToolContext
from unvarnish.scanners.reviewer_text import name_unread
from unvarnish.scanners.secrets import redact_model_text
from unvarnish.schemas.ai_usage import AIUsage
from unvarnish.schemas.analysis import ExtractState, Failures, UnitsIndex
from unvarnish.schemas.delta import Delta
from unvarnish.schemas.finding import Finding
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, Dependencies, Metrics
from unvarnish.schemas.rollup import ModulesIndex
from unvarnish.schemas.runtime import RuntimeInventory
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.selftest import ModelSelftest
from unvarnish.schemas.sensitive_data import SensitiveData
from unvarnish.schemas.toolmodel import RequirementsInventory, ToolModel
from unvarnish.schemas.verify import ModelFindings

log = logging.getLogger("unvarnish.render")


@dataclass
class RenderInputs:
    census: Census
    metrics: Metrics
    git: GitStats
    deps: Dependencies
    scan: ScannerFindings
    units: UnitsIndex | None = None
    extract_state: ExtractState | None = None
    modules: ModulesIndex | None = None
    tool_model: ToolModel | None = None
    requirements: RequirementsInventory | None = None
    model_findings: ModelFindings | None = None
    failures: Failures | None = None
    ai_usage: AIUsage | None = None  # None when the ai_usage scanner did not run (UNVAR-91)
    # None when the sensitive_data scanner did not run (UNVAR-100)
    sensitive_data: SensitiveData | None = None
    runtime: RuntimeInventory | None = None  # None when it was not read (UNVAR-253)
    delta: Delta | None = None  # set by the render phase when there is a baseline (UNVAR-40)
    model_selftest: ModelSelftest | None = None  # the engagement's latest (UNVAR-103)
    # The model asked for the documents' prose, as "backend/model"; set by the render phase
    # when one is configured (UNVAR-268).
    prose_model: str | None = None
    triage: TriageConfig | None = None  # the reviewer's triage; None without any (UNVAR-132)
    # Findings the business context implies, such as "No named owner recorded" (UNVAR-135).
    extra_findings: list[Finding] = field(default_factory=list)


def _optional[T: BaseModel](path: Path, cls: type[T]) -> T | None:
    if not path.exists():
        return None
    try:
        return read_artifact(path, cls).data
    except Exception as exc:  # a corrupt optional artifact must not block the documents
        log.warning("ignoring unreadable %s: %r", path.name, exc)
        return None


def _model_findings(path: Path) -> ModelFindings | None:
    """The model findings, every string passed through the current redactor, as the SARIF
    and CSV exports pass them: stored text was redacted with the rules of the extract run
    that wrote it, so a later rule (UNVAR-190) reaches findings.md without asking again."""
    found = _optional(path, ModelFindings)
    if found is None:
        return None
    return found.model_copy(update={"findings": [redact_model_text(f) for f in found.findings]})


def load_render_inputs(ctx: ToolContext) -> RenderInputs:
    p = ctx.paths
    failures = _optional(p.failures, Failures)
    scan = read_artifact(p.scanner_findings, ScannerFindings).data
    return RenderInputs(
        census=read_artifact(p.census, Census).data,
        metrics=read_artifact(p.metrics, Metrics).data,
        git=read_artifact(p.git, GitStats).data,
        deps=read_artifact(p.dependencies, Dependencies).data,
        scan=scan.model_copy(update={"findings": name_unread(scan.findings, failures)}),
        units=_optional(p.units_index, UnitsIndex),
        extract_state=_optional(p.extract_state, ExtractState),
        modules=_optional(p.modules_index, ModulesIndex),
        tool_model=_optional(p.tool_model, ToolModel),
        requirements=_optional(p.capabilities, RequirementsInventory),
        model_findings=_model_findings(p.model_findings),
        failures=failures,
        ai_usage=_optional(p.ai_usage, AIUsage),
        sensitive_data=_optional(p.sensitive_data, SensitiveData),
        runtime=_optional(p.runtime, RuntimeInventory),
        model_selftest=_optional(ctx.engagement.model_selftest_file, ModelSelftest),
        triage=active_triage(ctx.config),
        extra_findings=context_findings(ctx.tool, ctx.config),
    )
