"""The tool register (UNVAR-257): one row per tool, for the client's asset register or CMDB.

Every number is counted from each tool's own artifacts with the helpers the leadership brief
uses, so a row and the brief agree; the candidate verdict comes from comparison.json. No model
call and no pandoc. A measure nobody took is null (JSON) or "not checked" (CSV), never 0."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from unvarnish import __version__
from unvarnish.analysis.comparison import risk_row
from unvarnish.analysis.context import NOT_RECORDED, recorded_context
from unvarnish.analysis.effort import BANDS, NOT_ESTIMATED
from unvarnish.analysis.verdict import exposure_checks
from unvarnish.artifacts import read_artifact
from unvarnish.config import ToolBusinessContext
from unvarnish.engagement import Engagement
from unvarnish.export.findings_data import _cell
from unvarnish.phases.base import build_context, is_fresh
from unvarnish.phases.compare import ToolInputs, load_tool_inputs
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.ingest import load_tool_meta
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.verify import VerifyPhase
from unvarnish.scanners.end_of_life import NAME as END_OF_LIFE
from unvarnish.scanners.secrets import SecretsScanner, redact_model_text
from unvarnish.schemas.analysis import Failures
from unvarnish.schemas.comparison import Comparison, ToolVerdict
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.sensitive_data import SensitiveData
from unvarnish.schemas.verify import ModelFindings

NOT_CHECKED = "not checked"
NOT_REVIEWED = "not reviewed"
NOT_COMPARED = "not compared"
NO_EVIDENCE = "not enough evidence"  # any verdict of None, a tool with no code too (UNVAR-265)
UNSIZED = "not_estimated"  # the effort key for findings with no band
MAIN_LANGUAGES = 3
ANALYSIS_PHASES = (ExtractPhase(), RollupModulesPhase(), RollupToolPhase(), VerifyPhase())


class RegisterRow(BaseModel):
    """One tool. The JSON holds these names; both files only ever gain columns."""

    tool: str
    origin: str
    commit: str | None = None
    review_date: str | None = None  # YYYY-MM-DD (UTC), None when the tool was never run
    model_analysed: bool = False  # see `_model_analysis_complete`
    owner: str = NOT_RECORDED
    team: str = NOT_RECORDED
    users: int | str = NOT_RECORDED
    criticality: str = NOT_RECORDED
    status: str = NOT_RECORDED
    main_languages: list[str] | None = None
    source_lines: int | None = None
    candidate_verdict: str = NOT_COMPARED
    merge_into: str | None = None  # the tool a "merge" verdict names
    findings_by_severity: dict[str, int] | None = None
    findings_by_effort: dict[str, int] | None = None
    secrets_in_tree: int | None = None
    secrets_in_history: int | None = None
    end_of_life: int | None = None  # runtimes and frameworks past end of life
    known_exploited: int | None = None  # advisories in CISA's catalogue
    ai_providers: list[str] | None = None
    sensitive_data: list[str] | None = None
    bus_factor: int | None = None
    reviewed_share: float | None = None  # 0 to 1
    tests_present: bool | None = None


class Register(BaseModel):
    client: str | None = None
    generated_at: datetime
    unvarnish_version: str = __version__
    tools: list[RegisterRow] = Field(default_factory=list)


def _why(exc: Exception) -> str:
    """The kind of error, never its message: a validation error quotes the artifact's own
    text, cut short, so a secret in it would reach the terminal past the redactor."""
    name = type(exc).__name__
    return f"{name} in {exc.title}" if isinstance(exc, ValidationError) else name


def _context(ctx: ToolBusinessContext | None) -> dict[str, Any]:
    c = ctx or ToolBusinessContext()
    return {k: NOT_RECORDED if (v := getattr(c, k)) is None else v
            for k in ("owner", "team", "users", "criticality", "status")}


def _model_analysis_complete(eng: Engagement, i: ToolInputs) -> bool:
    """Whether a rerun would leave the model nothing to do: every analysis phase is fresh, by
    the check the pipeline itself skips a phase on, and none of its requests failed. A run that
    stopped early leaves the older tool model and findings in place, and only this shows it.
    Not `ModelFindings.unverified`: that also counts findings that cite no line, which no
    rerun can verify."""
    if i.tool_model is None or i.model_findings is None:
        return False
    failures = eng.tool_paths(i.tool).failures
    try:
        ctx = build_context(eng, i.tool)
        if not all(is_fresh(phase, ctx) for phase in ANALYSIS_PHASES):
            return False
        failed = read_artifact(failures, Failures).data.items if failures.exists() else []
    except Exception as exc:  # noqa: BLE001 - one unreadable artifact costs its cell
        i.errors.append(f"model analysis not confirmed: {_why(exc)}")
        return False
    return not {f.phase for f in failed} & {p.name for p in ANALYSIS_PHASES}


def _review_date(eng: Engagement, i: ToolInputs, complete: bool) -> str:
    """The day the newest analysis result was written: the scan, or the verified findings
    when the model analysis is complete, as a re-audit dates its baseline."""
    p = eng.tool_paths(i.tool)
    dates = [read_artifact(p.scanner_findings, ScannerFindings).meta.produced_at]
    if complete:
        dates.append(read_artifact(p.model_findings, ModelFindings).meta.produced_at)
    return max(dates).date().isoformat()


def _sensitive(path: Path, errors: list[str]) -> list[str] | None:
    """The labels of the data classes found in field names and in the headers and column
    names of committed data files (UNVAR-231); None when the scanner did not run."""
    if not path.exists():
        return None
    try:
        sd = read_artifact(path, SensitiveData).data
    except Exception as exc:  # noqa: BLE001 - one unreadable optional artifact costs its cell
        errors.append(f"{path.name} unreadable: {_why(exc)}")
        return None
    found = {*sd.classes_found(), *(m.data_class for d in sd.data_files for m in d.matches)}
    return [label for k, label in sd.classes.items() if k in found]


def _measures(eng: Engagement, i: ToolInputs) -> dict[str, Any]:
    risk = risk_row(i.tool, i.census, i.metrics, i.git, i.scan, i.model_findings, i.deps,
                    model_analysed=i.tool_model is not None, ai_usage=i.ai_usage,
                    triage=i.triage, extra=i.extra)
    eol, kev = exposure_checks(i.scan, i.deps, i.triage)
    # `scanners_run` names a scanner that failed too; its count of 0 is no measure.
    failed = {s.name for s in i.scan.skipped}
    secrets_read = SecretsScanner.name in set(i.scan.scanners_run) - failed
    languages = sorted(i.census.languages.items(), key=lambda kv: (-kv[1], kv[0]))
    providers = ({p for ps in risk.ai_services.values() for p in ps}
                 if risk.ai_services is not None else None)
    complete = _model_analysis_complete(eng, i)
    return {
        "review_date": _review_date(eng, i, complete), "model_analysed": complete,
        "main_languages": [name for name, _ in languages[:MAIN_LANGUAGES]],
        "source_lines": risk.source_lines,
        "findings_by_severity": {s.value: risk.findings_by_severity.get(s.value, 0)
                                 for s in Severity},
        "findings_by_effort": {**{b: risk.findings_by_effort.get(b, 0) for b in BANDS},
                               UNSIZED: risk.findings_by_effort.get(NOT_ESTIMATED, 0)},
        "secrets_in_tree": risk.secrets_current if secrets_read else None,
        "secrets_in_history": (risk.secrets_history if secrets_read and i.git.available
                               else None),
        "end_of_life": eol["past"] if eol and END_OF_LIFE not in failed else None,
        "known_exploited": kev,
        "ai_providers": sorted(providers) if providers is not None else None,
        "sensitive_data": _sensitive(eng.tool_paths(i.tool).sensitive_data, i.errors),
        "bus_factor": risk.bus_factor,
        "reviewed_share": (round(risk.reviewed_share, 2) if risk.reviewed_share is not None
                           else None),
        "tests_present": risk.tests_present,
    }


def _verdicts(eng: Engagement, notes: list[str]) -> dict[str, ToolVerdict]:
    if not eng.comparison_file.exists():
        return {}
    try:
        cmp = read_artifact(eng.comparison_file, Comparison).data
    except Exception as exc:  # noqa: BLE001 - costs the verdict column, not the register
        notes.append(f"{eng.comparison_file.name} unreadable: {_why(exc)}")
        return {}
    return {v.tool: v for v in cmp.verdicts}


def _load(eng: Engagement, tool: str, notes: list[str]) -> ToolInputs | None:
    try:
        return load_tool_inputs(eng, tool)
    except Exception as exc:  # noqa: BLE001 - one unreadable tool keeps its row, unmeasured
        notes.append(f"{tool}: its artifacts are unreadable: {_why(exc)}")
        return None


def register_rows(eng: Engagement, tools: Sequence[str]) -> tuple[list[RegisterRow], list[str]]:
    """(one redacted row per tool, in the order given; what is missing from them). No rows when
    none of the tools has been analysed."""
    notes: list[str] = []
    inputs = {t: _load(eng, t, notes) for t in tools}
    if not any(inputs.values()):
        return [], notes
    verdicts, contexts = _verdicts(eng, notes), recorded_context(eng.config)
    rows: list[RegisterRow] = []
    for tool, i in inputs.items():
        meta = load_tool_meta(eng.tool_paths(tool))
        v = verdicts.get(tool)
        row = RegisterRow(tool=tool, origin=meta.origin, commit=meta.commit,
                          **_context(contexts.get(tool)),
                          **(_measures(eng, i) if i is not None else {}))
        if v is not None:
            row.candidate_verdict, row.merge_into = v.verdict or NO_EVIDENCE, v.merge_into
        if i is not None:
            # compare's own messages end in the exception's text (see _why): the file is enough
            notes += [f"{tool}: {e.partition(' unreadable:')[0]} unreadable" for e in i.errors]
        rows.append(redact_model_text(row))
    if missing := [t for t, i in inputs.items() if i is None]:
        notes.append(f"listed without measures, as not analysed: {', '.join(missing)}")
    return rows, notes


# Columns are only ever appended, so an import mapping them by position keeps working.
CSV_COLUMNS = (
    "Tool", "Origin", "Commit", "ReviewDate", "ModelAnalysed", "Owner", "Team", "Users",
    "Criticality", "Status", "MainLanguages", "SourceLines", "CandidateVerdict",
    *(f"Findings{s.value.capitalize()}" for s in Severity),
    *(f"Effort{b}" for b in BANDS), "EffortNotEstimated",
    "SecretsInTree", "SecretsInHistory", "EndOfLife", "KnownExploited", "AIProviders",
    "SensitiveData", "BusFactor", "ReviewedShare", "TestsPresent")


def _value(v: object) -> str:
    if v is None:
        return NOT_CHECKED
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, list):
        return "; ".join(v) or "none"
    return str(v)


def _csv_row(r: RegisterRow) -> list[str]:
    verdict = (f"merge into {r.merge_into}" if r.merge_into else r.candidate_verdict)
    # "10-50" is a date to a spreadsheet
    users = str(r.users).replace("-", " to ") if r.users != NOT_RECORDED else r.users
    severities = r.findings_by_severity or {}
    bands = r.findings_by_effort or {}
    return [_cell(_value(v)) for v in (
        r.tool, r.origin, r.commit or NOT_RECORDED, r.review_date or NOT_REVIEWED,
        r.model_analysed, r.owner, r.team, users, r.criticality, r.status, r.main_languages,
        r.source_lines, verdict, *(severities.get(s.value) for s in Severity),
        *(bands.get(b) for b in (*BANDS, UNSIZED)), r.secrets_in_tree,
        r.secrets_in_history, r.end_of_life, r.known_exploited, r.ai_providers,
        r.sensitive_data, r.bus_factor, r.reviewed_share, r.tests_present)]


def register_csv(rows: Sequence[RegisterRow]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    writer.writerows(_csv_row(r) for r in rows)
    return buf.getvalue()


def register_json(rows: Sequence[RegisterRow], *, client: str | None, at: datetime) -> str:
    doc = redact_model_text(Register(client=client, generated_at=at, tools=list(rows)))
    return json.dumps(doc.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
