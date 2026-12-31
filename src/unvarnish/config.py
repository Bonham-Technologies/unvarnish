from __future__ import annotations

import copy
import functools
import logging
import os
import re
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from unvarnish.schemas.finding import Category, Effort, Severity

log = logging.getLogger("unvarnish.config")


@functools.cache
def _bundled_patterns(name: str) -> dict[str, Any]:
    text = (resources.files("unvarnish").joinpath("scanners", name)
            .read_text(encoding="utf-8"))
    return yaml.safe_load(text)


def bundled_sensitive_patterns() -> dict[str, Any]:
    """The sensitive_data scanner's bundled pattern set (UNVAR-100), a fresh copy."""
    return copy.deepcopy(_bundled_patterns("sensitive_data.yaml"))


def bundled_reviewer_patterns() -> dict[str, Any]:
    """The phrases hidden_text's reviewer_text rule looks for (UNVAR-256), a fresh copy."""
    return copy.deepcopy(_bundled_patterns("reviewer_text.yaml"))


DEFAULT_SCANNER_OPTIONS: dict[str, dict[str, Any]] = {
    "oversized_files": {"file_lines": 1500, "function_lines": 150, "html_script_lines": 500},
    # Clone groups by token window (UNVAR-136); min_lines for languages without a grammar.
    "duplication": {"min_tokens": 100, "min_lines": 10, "medium_share": 0.05,
                    "max_evidence": 25, "include_tests": False},
    # Evidence rows of the assertion_free finding (UNVAR-180); TODO and swallowed-error
    # evidence keeps its fixed cap.
    "hygiene": {"max_evidence": 25},
    # The review trail's finding (UNVAR-234): under min_reviewed_share of at least
    # min_landings landings on the default branch.
    "bus_factor": {"single_author_share": 0.9, "min_reviewed_share": 0.5, "min_landings": 10},
    "generated_bulk": {"commit_lines": 2000},
    # Rules can be switched off, and private package names kept from the registry check
    # (UNVAR-134).
    "dependencies": {"offline": True, "internal_packages": [], "ignore_rules": [],
                     "max_evidence": 25},
    "secrets": {"use_gitleaks": True},
    "hardcoded_infra": {"max_evidence": 25, "include_tests": False},
    "vendored_bulk": {"binary_bytes": 1_000_000},
    "client_exposure": {
        "client_roots": ["src/", "public/", "dist/"],
        "client_extensions": [".js", ".ts", ".jsx", ".tsx", ".html", ".vue", ".svelte"],
        # Names public by design: matched as substrings of a NEXT_PUBLIC_/VITE_/... name.
        "public_names": ["ANON_KEY", "PUBLISHABLE", "PUBLIC_KEY", "SITE_KEY",
                         "FIREBASE_API_KEY", "MAPS_API_KEY", "MAPBOX_TOKEN", "POSTHOG_KEY"],
        "auth_window": 15, "cors_window": 10, "ignore_rules": [], "max_evidence": 25,
        "include_tests": False,
    },
    "end_of_life": {"warn_months": 6, "max_data_age_days": 90},
    # Also the agent setup files: settings, skills, MCP, Cursor and Codex (UNVAR-230).
    # And visible text addressed to an automated reviewer: engagement.yaml merges into the
    # bundled phrases (UNVAR-256).
    "hidden_text": {"long_run": 32, "max_evidence": 25, "include_tests": False,
                    "reviewer_patterns": bundled_reviewer_patterns()},
    # Opengrep with the bundled rule pack (UNVAR-254), and a local rules directory beside it
    # when one is set (UNVAR-89).
    "sast": {"bundled": True, "rules": "", "max_evidence": 25},
    "ai_usage": {"max_evidence": 25, "include_tests": False},
    # Compose, Dockerfile, Kubernetes and Terraform rules, offline (UNVAR-98); GitHub
    # Actions workflows and .gitlab-ci.yml (UNVAR-137).
    "deployment_exposure": {"compose": True, "dockerfile": True, "kubernetes": True,
                            "terraform": True, "github_actions": True, "gitlab_ci": True,
                            "ignore_rules": [], "max_evidence": 25, "include_tests": False},
    # SARIF import (UNVAR-178), not a registered scanner: `sarif` lists {tool, file} entries,
    # each file relative to the engagement folder.
    "external": {"sarif": [], "max_evidence": 25},
    # Field-name patterns (UNVAR-100): engagement.yaml merges into the bundled set.
    "sensitive_data": {"patterns": bundled_sensitive_patterns(), "include_tests": False},
    # What it takes to run the tool (UNVAR-253).
    "runtime": {"ignore_rules": [], "max_evidence": 25, "include_tests": False},
}


SUPPORTED_SCHEMA_VERSION = 1


class UnsupportedSchemaVersion(ValueError):
    pass


class ConfigError(ValueError):
    """A configuration file that cannot be read or holds invalid values: one problem per line,
    each naming the file and, for a bad value, the dotted key (UNVAR-50). Every line is
    redacted: a key pasted into the wrong place can turn up in the dotted key, a validator's
    message or the value shown."""

    def __init__(self, problems: list[str]) -> None:
        problems = [redact_secrets(p) for p in problems]
        super().__init__("\n".join(problems))
        self.problems = problems


def redact_secrets(text: str) -> str:
    """`text` with every secret the scanner rules recognise redacted: for any line that can
    quote configuration back to the user (error lines, unknown-setting warnings)."""
    from unvarnish.scanners.secrets import redact_text  # import cycle

    return redact_text(text)


def yaml_problem(label: str, exc: yaml.YAMLError) -> str:
    """A YAML syntax error as one line: the file, where, and what."""
    mark = getattr(exc, "problem_mark", None)
    what = getattr(exc, "problem", None) or str(exc)
    where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
    return f"{label}: invalid YAML{where}: {what}"


def validation_problems(err: ValidationError, label: Any) -> list[str]:
    """One line per invalid value: the file, the dotted key, the reason and the value given.
    `label` is the file's name, or a function of the dotted key that returns it."""
    out: list[str] = []
    for e in err.errors():
        key = ".".join(str(part) for part in e["loc"])
        name = label(key) if callable(label) else label
        line = f"{name}: {key}: {e['msg']}" if key else f"{name}: {e['msg']}"
        value = e.get("input")
        if isinstance(value, (str, int, float, bool)) and e["type"] != "missing":
            line += f" (got {shown_value(value)})"
        out.append(line)
    return out


def shown_value(value: Any) -> str:
    """A value as an error line shows it, cut to 60 characters. Redacted before the cut: the
    whole-line redaction could no longer recognise a key cut short."""
    shown = redact_secrets(repr(value))
    return shown if len(shown) <= 60 else shown[:57] + "..."


class DuplicateKeyError(yaml.MarkedYAMLError):
    """A mapping key repeated within one mapping (UNVAR-149)."""


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects a key repeated in one mapping, at any depth, instead of keeping
    the last. Keys that arrive through a merge key (`<<:`) may repeat and are overridden.

    The check runs in `flatten_mapping`, the first thing done to a mapping node and done to
    each merge source before its merged keys are inlined into it: a merge source can be
    flattened (mutated) before it is itself constructed, so checking in `construct_mapping`
    would count keys its own merge brought in. Only scalar keys are checked: a mapping or
    sequence key is unhashable and the base class reports it."""

    def flatten_mapping(self, node: Any) -> None:
        checked: set[int] = self.__dict__.setdefault("_checked_mappings", set())
        if id(node) not in checked:
            checked.add(id(node))
            first: dict[Any, int] = {}
            for key_node, _ in node.value:
                if (not isinstance(key_node, yaml.ScalarNode)
                        or key_node.tag == "tag:yaml.org,2002:merge"):
                    continue
                key = self.construct_object(key_node)
                line = key_node.start_mark.line + 1
                if key in first:
                    raise DuplicateKeyError(
                        problem=f"duplicate key {shown_value(key)} at line {line} "
                                f"(first at line {first[key]})",
                        problem_mark=key_node.start_mark)
                first[key] = line
        super().flatten_mapping(node)


def read_yaml(path: Path, label: str) -> Any:
    """Parse a YAML file, turning a syntax error, a file that is not UTF-8 or one that cannot
    be read into a ConfigError naming `label`."""
    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)  # noqa: S506
    except DuplicateKeyError as exc:
        raise ConfigError([f"{label}: {exc.problem}"]) from exc
    except yaml.YAMLError as exc:
        raise ConfigError([yaml_problem(label, exc)]) from exc
    except UnicodeDecodeError as exc:  # UTF-16 from Notepad or PowerShell, say
        raise ConfigError([f"{label}: not UTF-8 text (byte {exc.start}); save it as UTF-8"]) \
            from exc
    except OSError as exc:
        raise ConfigError([f"{label}: cannot be read ({exc.strerror or type(exc).__name__})"]) \
            from exc


class BackendCapabilities(BaseModel):
    json_schema: bool = True
    tool_calling: bool = True
    context_window: int = 200_000
    prompt_caching: bool = False
    # Newer OpenAI and Azure models take max_completion_tokens; switched automatically on the
    # 400 that names it, or set here.
    max_tokens_param: Literal["max_tokens", "max_completion_tokens"] = "max_tokens"


ANTHROPIC_CONTEXT_WINDOW = 1_000_000


class BackendConfig(BaseModel):
    type: Literal["anthropic", "openai_compatible"]
    base_url: str | None = None
    api_key_env: str | None = None
    api_key_keychain: str | None = None
    unit_tokens: int | None = None
    timeout_s: float | None = None  # per request; None means the backend's default
    # Extra fields sent with every OpenAI-compatible request, e.g. OpenRouter's
    # {"provider": {"require_parameters": true}} or vLLM's guided-decoding options.
    extra_body: dict[str, Any] | None = None
    # A reasoning ("thinking") model on an OpenAI-compatible server (UNVAR-179): `default`
    # sends nothing and leaves the model's own default; `off` sends vLLM's and Ollama's switch
    # to turn thinking off (docs/operations.md, "Reasoning models").
    reasoning: Literal["off", "default"] = "default"
    capabilities: BackendCapabilities = Field(default_factory=BackendCapabilities)
    # Send the verify phase and the render prose calls through Anthropic's Message Batches
    # API: half the price, results within about an hour (UNVAR-94). Off by default.
    batch: bool = False

    @field_validator("reasoning", mode="before")
    @classmethod
    def _reasoning_word(cls, v: Any) -> Any:
        """YAML reads a bare `off` as false; `on` (true) is not a setting."""
        if v is False:
            return "off"
        if v is True:
            raise ValueError("reasoning takes off or default (the model's own behaviour); "
                             "on is not a setting")
        return v

    @model_validator(mode="after")
    def _reasoning_is_openai_compatible(self) -> BackendConfig:
        if self.reasoning == "off" and self.type != "openai_compatible":
            raise ValueError("reasoning: off needs type: openai_compatible (an anthropic "
                             "backend's thinking follows the model's effort)")
        return self

    @model_validator(mode="after")
    def _batch_is_anthropic(self) -> BackendConfig:
        if self.batch and self.type != "anthropic":
            raise ValueError("batch: true needs type: anthropic (the Message Batches API is "
                             f"Anthropic's; a {self.type} backend has none)")
        return self

    @model_validator(mode="before")
    @classmethod
    def _anthropic_context(cls, data: Any) -> Any:
        """Current Claude models accept a 1M-token context; other servers keep 200k unless
        configured."""
        if isinstance(data, dict) and data.get("type") == "anthropic":
            caps = dict(data.get("capabilities") or {})
            caps.setdefault("context_window", ANTHROPIC_CONTEXT_WINDOW)
            data = {**data, "capabilities": caps}
        return data


class ModelRef(BaseModel):
    backend: str
    model: str
    effort: Literal["low", "medium", "high", "xhigh", "max"] | None = None


class ModelsConfig(BaseModel):
    default: ModelRef | None = None
    phases: dict[str, ModelRef] = Field(default_factory=dict)
    # Used once when a request is refused twice (safety classifiers can refuse benign code).
    refusal_fallback: ModelRef | None = None


class PipelineConfig(BaseModel):
    unit_tokens: int = 8000
    concurrency: int = 8
    parallel_tools: int = 4  # tools run at once; concurrency still caps model calls
    rate_limit_retries: int = 8  # our own backoff on 429s, after the SDK's retries
    rollup_input_tokens: int = 40_000  # module digests per tool-rollup call before chunking
    # A module (file) with one unit is rolled up from that unit's extraction, with no model call;
    # true asks the model for every module, as the spec first described.
    rollup_single_unit_modules: bool = False
    # A lock whose holder is on another kernel (another machine, or the macOS host beside a
    # Docker container) counts as stale once its heartbeat is this old (unvarnish.lock).
    lock_stale_minutes: float = Field(default=10, gt=0)


class Prices(BaseModel):
    input_per_mtok: float
    output_per_mtok: float
    cache_read_per_mtok: float | None = None   # None: billed as input (an upper bound)
    cache_write_per_mtok: float | None = None


class BudgetConfig(BaseModel):
    max_tokens: int | None = None
    prices: Prices | dict[str, Prices] | None = None  # one price, or per model id


class BrandingConfig(BaseModel):
    reference_docx: str | None = None
    html_css: str | None = None


class EffortDays(BaseModel):
    """Engineer-days at the top of each remediation-effort band (UNVAR-42). A band's range
    runs from the band below's figure to its own (S from 0)."""

    S: float = Field(gt=0)
    M: float = Field(gt=0)
    L: float = Field(gt=0)
    XL: float = Field(gt=0)

    @model_validator(mode="after")
    def _ascending(self) -> EffortDays:
        if not self.S <= self.M <= self.L <= self.XL:
            raise ValueError("report.effort_days must not shrink from S to XL")
        return self


class ReportConfig(BaseModel):
    tone: Literal["direct", "measured"] = "direct"
    # Findings at or above this severity get full sections; lower ones one table row each.
    detail_from: Literal["critical", "high", "medium", "low", "info"] = "medium"
    templates_dir: str | None = None
    # Document language for exports (BCP 47, e.g. "en", "en-GB", "de"): screen readers use it.
    lang: str = Field(default="en", pattern=r"^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$")
    branding: BrandingConfig = Field(default_factory=BrandingConfig)
    # Day figures beside the effort bands; off until set, the bands always show (UNVAR-42).
    effort_days: EffortDays | None = None
    # Rows in findings.md's "Where change concentrates" table, the most changed code files
    # (UNVAR-177); 0 leaves the section out. Only the render phase reads it.
    hotspots: int = Field(default=10, ge=0, le=100)


class AskConfig(BaseModel):
    max_tool_calls: int = 12
    # Total time one grep_source call may spend matching: the pattern comes from the model,
    # which text in the analysed code can steer, so a catastrophic one must not hang `ask`.
    grep_timeout_s: float = Field(default=5.0, gt=0)


def deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


class ConsolidationConstraints(BaseModel):
    """What the consultant already knows the consolidated tool must fit (spec §17)."""

    target_platform: str | None = None
    approved_stack: list[str] = Field(default_factory=list)
    must_keep: list[str] = Field(default_factory=list)   # systems or integrations to survive
    retire: list[str] = Field(default_factory=list)      # systems the client wants gone
    notes: str | None = None

    def is_empty(self) -> bool:
        return not (self.target_platform or self.approved_stack or self.must_keep
                    or self.retire or self.notes)


Criticality = Literal["low", "medium", "high"]
ToolStatus = Literal["production", "pilot", "abandoned"]
# "40", "10-50" or "500+": a head count or a band, as an interview gives it.
USERS_RE = re.compile(r"^(\d{1,9})(?:\s*-\s*(\d{1,9})|(\+))?$")
USERS_HINT = "a number of users (such as 40) or a band (such as 10-50 or 500+)"


def _absent(v: Any) -> Any:
    """Blank free text is not recorded: None, so it changes nothing."""
    if isinstance(v, str):
        v = v.strip()
        return v or None
    return v


def _no_none(v: Any) -> bool:
    return v is None


class ToolBusinessContext(BaseModel):
    """What the consultant's interviews say about one tool (UNVAR-135), under
    `context.<tool>` in engagement.yaml. Every field is optional; an unset field is left out
    of a saved engagement.yaml. Never written or changed by a model."""

    owner: str | None = Field(default=None, exclude_if=_no_none)
    team: str | None = Field(default=None, exclude_if=_no_none)
    users: int | str | None = Field(default=None, exclude_if=_no_none)
    criticality: Criticality | None = Field(default=None, exclude_if=_no_none)
    status: ToolStatus | None = Field(default=None, exclude_if=_no_none)
    notes: str | None = Field(default=None, exclude_if=_no_none)

    @field_validator("owner", "team", "notes", mode="before")
    @classmethod
    def _text(cls, v: Any) -> Any:
        return _absent(v)

    @field_validator("criticality", "status", mode="before")
    @classmethod
    def _choice(cls, v: Any) -> Any:
        v = _absent(v)
        return v.lower() if isinstance(v, str) else v

    @field_validator("users", mode="before")
    @classmethod
    def _users(cls, v: Any) -> int | str | None:
        v = _absent(v)
        if v is None:
            return None
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            return v
        m = USERS_RE.match(v) if isinstance(v, str) else None
        if m is None or (m[2] is not None and int(m[2]) < int(m[1])):
            raise ValueError(f"expected {USERS_HINT}")
        if m[2] is not None:
            return f"{int(m[1])}-{int(m[2])}"
        return f"{int(m[1])}+" if m[3] else int(m[1])

    def is_empty(self) -> bool:
        return all(getattr(self, f) is None for f in type(self).model_fields)


class BaselineConfig(BaseModel):
    """The re-audit delta (`run --baseline`, UNVAR-40)."""

    # Finding ids the client has accepted the risk of: shown as "Risk accepted", never resolved.
    accepted: list[str] = Field(default_factory=list)
    # A finding with the same title and path counts as the same finding (moved) within this
    # many lines of where the previous review saw it.
    line_drift: int = Field(default=50, ge=0)


class TriageEntry(BaseModel):
    """The reviewer's judgement on one finding, keyed by its id (UNVAR-132): a dismissal as a
    false positive, a severity override, or (UNVAR-187) `accepted`, a note on a finding that
    stands as found; each with the reason the documents show."""

    status: Literal["false_positive", "accepted"] | None = None
    severity: Severity | None = None
    reason: str | None = None
    by: str | None = None  # the reviewer's name; default triage.reviewer, then consultant

    @model_validator(mode="after")
    def _complete(self) -> TriageEntry:
        if self.status is None and self.severity is None:
            raise ValueError("say what the triage does: status: false_positive or a severity, "
                             "or status: accepted to note a finding as found")
        if self.status == "accepted" and self.severity is not None:
            raise ValueError("an accepted finding keeps its severity: drop `severity`, or drop "
                             "`status` to re-rate it")
        if self.status is not None and self.severity is not None:
            raise ValueError("a finding is dismissed or re-rated, not both")
        if not (self.reason and self.reason.strip()):
            what = {"false_positive": "a dismissal", "accepted": "a reviewer note",
                    None: "a severity override"}[self.status]
            raise ValueError(f"{what} needs a reason: the documents show it")
        return self


# "path", "path:12" or "path:12-20"
_EVIDENCE = re.compile(r"^(?P<path>[^:]+)(?::(?P<start>\d+)(?:-(?P<end>\d+))?)?$")


def parse_evidence(text: str) -> tuple[str, int | None, int | None]:
    """A reviewer's evidence reference as (path, first line, last line)."""
    m = _EVIDENCE.match(text.strip())
    if m is None:
        raise ValueError(f"evidence {text!r} is not file:line, file:start-end or a file")
    path = m["path"].strip()
    if not path or path.startswith(("/", "../")) or "\\" in path:
        raise ValueError(f"evidence {text!r}: the path must be relative to the tool, with /")
    start = int(m["start"]) if m["start"] else None
    end = int(m["end"]) if m["end"] else None
    if start is not None and (start < 1 or (end is not None and end < start)):
        raise ValueError(f"evidence {text!r}: lines start at 1 and run forwards")
    return path, start, end


class ReviewerFinding(BaseModel):
    """A finding the reviewer adds, from an interview or a walkthrough (UNVAR-132)."""

    tool: str
    title: str = Field(min_length=1)
    severity: Severity
    summary: str = Field(min_length=1)
    category: Category = Category.process
    impact: str | None = None
    remediation: str | None = None
    effort: Effort | None = None
    evidence: list[str] = Field(default_factory=list)  # "path:line", "path:start-end", "path"
    note: str | None = None  # where it came from, such as "interview with the ops lead"
    by: str | None = None

    @model_validator(mode="after")
    def _grounded(self) -> ReviewerFinding:
        if not self.evidence and not (self.note and self.note.strip()):
            raise ValueError("a reviewer finding needs at least one file:line in evidence, or "
                             "a note saying where it came from (such as an interview)")
        for e in self.evidence:
            parse_evidence(e)
        return self


class TriageConfig(BaseModel):
    """The reviewer's triage (UNVAR-132): applied at render and export time, so it survives
    every rerun and needs no model call."""

    reviewer: str | None = None  # default name for every entry; else `consultant`
    findings: dict[str, TriageEntry] = Field(default_factory=dict)  # by finding id
    added: list[ReviewerFinding] = Field(default_factory=list)

    def is_empty(self) -> bool:
        return not (self.reviewer or self.findings or self.added)

    def does_nothing(self) -> bool:
        return not (self.findings or self.added)


def active_triage(config: EngagementConfig) -> TriageConfig | None:
    """The triage to apply, with `consultant` as the default reviewer; None when it changes
    nothing, so an engagement without one renders exactly as before."""
    t = config.triage
    if t.does_nothing():
        return None
    if t.reviewer or not config.consultant:
        return t
    return t.model_copy(update={"reviewer": config.consultant})


class EngagementConfig(BaseModel):
    schema_version: int = 1
    client: str | None = None
    consultant: str | None = None
    tools: list[str] = Field(default_factory=list)
    backends: dict[str, BackendConfig] = Field(default_factory=dict)
    models: ModelsConfig = Field(default_factory=ModelsConfig)
    pipeline: PipelineConfig = Field(default_factory=PipelineConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    scanners: dict[str, dict[str, Any]] = Field(
        default_factory=lambda: copy.deepcopy(DEFAULT_SCANNER_OPTIONS)
    )
    report: ReportConfig = Field(default_factory=ReportConfig)
    ask: AskConfig = Field(default_factory=AskConfig)
    consolidation: ConsolidationConstraints = Field(default_factory=ConsolidationConstraints)
    baseline: BaselineConfig = Field(default_factory=BaselineConfig)
    # Left out of a saved engagement.yaml when empty, so `init` writes what it always did.
    triage: TriageConfig = Field(default_factory=TriageConfig,
                                 exclude_if=lambda v: v.is_empty())
    # Business context per tool, by tool name (UNVAR-135); left out of a saved file when empty.
    context: dict[str, ToolBusinessContext] = Field(default_factory=dict,
                                                    exclude_if=lambda v: not v)

    @model_validator(mode="after")
    def _triage_named(self) -> EngagementConfig:
        t = self.triage
        if t.reviewer or self.consultant:
            return self
        unnamed = ([i for i, e in t.findings.items() if not e.by]
                   + [a.title for a in t.added if not a.by])
        if unnamed:
            raise ValueError("triage: no reviewer name for " + ", ".join(unnamed) + "; set "
                             "`by` on each, `triage.reviewer` or `consultant`")
        return self

    @field_validator("tools")
    @classmethod
    def _tool_names_allowed(cls, v: list[str]) -> list[str]:
        """A hand-edited name with a pipe or backtick would reach prose and mermaid labels
        that assume the rule `ingest` enforces (UNVAR-141). `fullmatch`: the pattern's `$`
        also matches before a final newline, which a YAML block scalar (`- |`) keeps."""
        from unvarnish.engagement import TOOL_NAME_RE  # import cycle

        for name in v:
            if not TOOL_NAME_RE.fullmatch(name):
                raise ValueError(f"tool name {name!r} must match {TOOL_NAME_RE.pattern} "
                                 "(lowercase, digits, - and _)")
        return v

    @field_validator("context", mode="before")
    @classmethod
    def _bare_tool_names(cls, v: Any) -> Any:
        """`context: {alpha: }` (a tool named with nothing under it) records nothing."""
        if v is None:
            return {}
        if isinstance(v, dict):
            return {k: ({} if x is None else x) for k, x in v.items()}
        return v

    @field_validator("scanners", mode="before")
    @classmethod
    def _merge_scanner_defaults(cls, v: Any) -> Any:
        from unvarnish.scanners.effort import validate_effort_overrides  # import cycle
        from unvarnish.scanners.external import (  # import cycle
            validate_external_effort,
            validate_sarif_entries,
        )

        if v is not None and not isinstance(v, dict):
            return v  # the field's own type check names scanners (UNVAR-50)
        merged = validate_effort_overrides(deep_merge(copy.deepcopy(DEFAULT_SCANNER_OPTIONS),
                                                      v or {}))
        external = merged.get("external")
        if isinstance(external, dict) and "sarif" in external:
            validate_sarif_entries(external["sarif"])
        if isinstance(external, dict):
            validate_external_effort(external.get("effort"))
        return merged


def user_config_path() -> Path:
    base = os.environ.get("UNVARNISH_CONFIG_DIR")
    root = Path(base) if base else Path.home() / ".config" / "unvarnish"
    return root / "config.yaml"


def _load_yaml(path: Path, label: str) -> dict:
    if not path.exists():
        return {}
    data = read_yaml(path, label) or {}
    if not isinstance(data, dict):
        raise ConfigError([f"{label}: must contain a mapping at top level"])
    return data


def has_key(data: Any, dotted: str) -> bool:
    """Whether a parsed YAML mapping sets the dotted key itself."""
    for part in dotted.split("."):
        if not isinstance(data, dict) or part not in data:
            return False
        data = data[part]
    return True


# Overrides for unattended runs (UNVAR-228): the model and the token cap from the environment,
# over both files, for every command; `run --model` and `--max-tokens` over the environment.
MODEL_ENV = "UNVARNISH_MODEL"
MAX_TOKENS_ENV = "UNVARNISH_MAX_TOKENS"
# The phases that take a model: the tool pipeline's, the engagement's, and `ask`.
MODEL_PHASE_NAMES = ("extract", "rollup_modules", "rollup_tool", "verify", "render",
                     "compare", "render_comparison", "render_brief", "ask")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
_SPEC_SHAPE = "[PHASE=]BACKEND:MODEL[@EFFORT]"


def parse_model_spec(spec: str, source: str) -> tuple[str | None, str, str, str | None]:
    """`[PHASE=]BACKEND:MODEL[@EFFORT]` as (phase, backend, model, effort). The backend ends
    at the first colon, so a model id may hold colons (a local model's tag) and slashes; an
    `@` suffix is an effort only when it is one of the effort words."""
    def bad(why: str) -> ConfigError:
        return ConfigError([f"{source}: {spec!r} {why}; expected {_SPEC_SHAPE}"])

    phase, sep, rest = spec.partition("=")
    if not sep:
        phase, rest = None, spec
    elif phase not in MODEL_PHASE_NAMES:
        raise ConfigError([f"{source}: {spec!r} names phase {phase or '(none)'!r}; phases "
                           f"that take a model: {', '.join(MODEL_PHASE_NAMES)}"])
    backend, colon, model = rest.partition(":")
    if not colon or not backend or not model:
        raise bad("needs a backend and a model")
    effort = None
    head, at, tail = model.rpartition("@")
    if at and head and tail in EFFORTS:
        model, effort = head, tail
    return phase, backend, model, effort


def parse_max_tokens(value: str | int, source: str) -> int:
    try:
        n = value if isinstance(value, int) else int(str(value).strip().replace(",", ""))
    except ValueError:
        n = None
    if n is None or isinstance(n, bool) or n <= 0:
        raise ConfigError([f"{source}: {value!r} is not a whole number of tokens above 0"])
    return n


def apply_overrides(data: dict, *, models: list[str], max_tokens: str | int | None,
                    model_source: str, max_tokens_source: str) -> dict:
    """`data` (a merged configuration mapping) with the overrides applied: each model spec
    sets that phase's model, or `models.default` when it names no phase; a phase's own entry
    in the files wins over a spec without a phase. A spec naming a backend the configuration
    does not define is refused here, so every command stops on it the same way (exit 2)."""
    if not models and max_tokens is None:
        return data
    out = copy.deepcopy(data)
    if max_tokens is not None:
        budget = out.get("budget") if isinstance(out.get("budget"), dict) else {}
        out["budget"] = {**budget, "max_tokens": parse_max_tokens(max_tokens,
                                                                   max_tokens_source)}
    if models:
        backends = out.get("backends") if isinstance(out.get("backends"), dict) else {}
        section = dict(out.get("models")) if isinstance(out.get("models"), dict) else {}
        phases = dict(section.get("phases") or {})
        for spec in models:
            phase, backend, model, effort = parse_model_spec(spec, model_source)
            if backend not in backends:
                known = ", ".join(backends) or "none"
                raise ConfigError([f"{model_source}: {spec!r} names backend {backend!r}, "
                                   f"which the configuration does not define; known: {known}"])
            ref = {"backend": backend, "model": model, "effort": effort}
            if phase is None:
                section["default"] = ref
            else:
                phases[phase] = ref
        section["phases"] = phases
        out["models"] = section
    return out


def has_overrides() -> bool:
    """Whether the environment sets a model or a cap override."""
    return bool(os.environ.get(MODEL_ENV, "").strip()
                or os.environ.get(MAX_TOKENS_ENV, "").strip())


def env_overrides(data: dict) -> dict:
    """`data` with UNVARNISH_MODEL (specs separated by spaces) and UNVARNISH_MAX_TOKENS
    applied; an empty variable counts as unset."""
    models = os.environ.get(MODEL_ENV, "").split()
    max_tokens = os.environ.get(MAX_TOKENS_ENV, "").strip() or None
    return apply_overrides(data, models=models, max_tokens=max_tokens,
                           model_source=MODEL_ENV, max_tokens_source=MAX_TOKENS_ENV)


def load_config(engagement_file: Path, *, overrides: bool = True) -> EngagementConfig:
    """The engagement's configuration: the user config with engagement.yaml over it, and the
    environment's model and cap overrides over both. A file that cannot be parsed, a value
    that does not validate or a bad override raises ConfigError."""
    user_file = user_config_path()
    user = _load_yaml(user_file, str(user_file))
    own = _load_yaml(engagement_file, engagement_file.name)
    merged = deep_merge(user, own)
    if overrides:
        merged = env_overrides(merged)
    raw = merged.get("schema_version", 1)
    try:  # compare as a number whatever YAML type it arrived as ("2", 2.0, 2)
        version = float(raw)
    except (TypeError, ValueError):
        version = None
    if version is not None and version > SUPPORTED_SCHEMA_VERSION:
        raise UnsupportedSchemaVersion(
            f"{engagement_file} has schema_version {raw}, written by a newer Unvarnish; "
            f"this version supports {SUPPORTED_SCHEMA_VERSION}. Upgrade Unvarnish to work on "
            "this engagement.")
    for key in unknown_keys(merged):
        log.warning("%s: unknown setting %s is ignored", engagement_file.name,
                    redact_secrets(repr(key)))
    try:
        return EngagementConfig.model_validate(merged)
    except ValidationError as exc:
        def blame(key: str) -> str:  # the user config, when only it sets the key
            if key and not has_key(own, key) and has_key(user, key):
                return str(user_file)
            return engagement_file.name
        raise ConfigError(validation_problems(exc, blame)) from exc


FREE_FORM = {"scanners"}  # scanner options are each scanner's own
# Options checked by their own validator, not by their default's type: the SARIF import's
# list of {tool, file} entries (UNVAR-178).
OWN_CHECK = {("external", "sarif")}


def _option_type(default: Any) -> tuple[str, Any] | None:
    """What a built-in scanner option must be, judged by its default: (description, check),
    or None for a default of another type, which is not checked."""
    if isinstance(default, bool):
        return "true or false", lambda v: isinstance(v, bool)
    if isinstance(default, int):
        return "a whole number", lambda v: isinstance(v, int) and not isinstance(v, bool)
    if isinstance(default, float):
        return "a number", lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
    if isinstance(default, list):
        return "a list of strings", lambda v: isinstance(v, list) and all(
            isinstance(x, str) for x in v)
    if isinstance(default, str):
        return "a string", lambda v: isinstance(v, str)
    return None


def scanner_option_problems(scanners: dict[str, Any]) -> list[tuple[str, str]]:
    """Built-in scanner options whose value is not of the default's type, as (dotted key,
    problem). Scanner options are free-form, so loading accepts them; a scanner given one then
    fails at run time (UNVAR-50)."""
    out: list[tuple[str, str]] = []
    for scanner, defaults in DEFAULT_SCANNER_OPTIONS.items():
        options = scanners.get(scanner)
        if not isinstance(options, dict):
            continue
        for key, default in defaults.items():
            if key not in options or (scanner, key) in OWN_CHECK:
                continue
            kind = _option_type(default)
            if kind is None:
                continue
            what, ok = kind
            if not ok(options[key]):
                dotted = f"scanners.{scanner}.{key}"
                out.append((dotted, f"{dotted}: expected {what} "
                                    f"(got {shown_value(options[key])})"))
    options = scanners.get("sensitive_data")
    if isinstance(options, dict) and "patterns" in options:
        from unvarnish.scanners.sensitive_data import pattern_problems  # import cycle

        problems = pattern_problems(options["patterns"])
        if problems:
            dotted = "scanners.sensitive_data.patterns"
            out.append((dotted, f"{dotted}: " + "; ".join(problems)))
    options = scanners.get("hidden_text")
    if isinstance(options, dict) and "reviewer_patterns" in options:
        from unvarnish.scanners import reviewer_text  # import cycle

        problems = reviewer_text.pattern_problems(options["reviewer_patterns"])
        if problems:
            out.append((reviewer_text.DOTTED,
                        f"{reviewer_text.DOTTED}: " + "; ".join(problems)))
    return out


def unknown_keys(data: Any, model: type[BaseModel] | None = None, prefix: str = "") -> list[str]:
    """Dotted paths of keys the configuration model does not define (typos are otherwise
    silently ignored)."""
    model = model or EngagementConfig
    if not isinstance(data, dict):
        return []
    out: list[str] = []
    for key, value in data.items():
        field = model.model_fields.get(key)
        path = f"{prefix}{key}"
        if field is None:
            out.append(path)
            continue
        if key in FREE_FORM and not prefix:
            continue
        inner = _dict_value_model(field.annotation)
        if inner is not None:
            if isinstance(value, dict):
                for k, v in value.items():
                    out += unknown_keys(v, inner, f"{path}.{k}.")
            continue
        sub = _model_of(field.annotation)
        if sub is not None:
            out += unknown_keys(value, sub, path + ".")
    return out


def _model_of(annotation: Any) -> type[BaseModel] | None:
    import typing

    if typing.get_origin(annotation) is dict:
        return None
    for cand in (annotation, *typing.get_args(annotation)):
        if isinstance(cand, type) and issubclass(cand, BaseModel):
            return cand
    return None


def _dict_value_model(annotation: Any) -> type[BaseModel] | None:
    import typing

    for cand in (annotation, *typing.get_args(annotation)):
        if typing.get_origin(cand) is dict:  # dict[str, Model], possibly inside Optional
            args = typing.get_args(cand)
            if len(args) == 2:
                return _model_of(args[1])
    return None
