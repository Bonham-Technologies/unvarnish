from __future__ import annotations

import re
import unicodedata
from pathlib import Path

import yaml

from unvarnish.config import EngagementConfig, has_overrides, load_config

TOOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
CONFIG_NAME = "engagement.yaml"
TOOL_NAME_MAX = 64


def tool_name_from(folder: str) -> str | None:
    """A tool name under TOOL_NAME_RE derived from a folder name (`add --from-dir`, UNVAR-233):
    accents folded to ASCII, lower case, every run of other characters one `-`, no leading or
    trailing `-` or `_`, at most 64 characters. None when nothing usable is left."""
    ascii_ = unicodedata.normalize("NFKD", folder).encode("ascii", "ignore").decode("ascii")
    name = re.sub(r"[^a-z0-9_-]+", "-", ascii_.lower())
    name = re.sub(r"-{2,}", "-", name).strip("-_")[:TOOL_NAME_MAX].rstrip("-_")
    return name if name and TOOL_NAME_RE.fullmatch(name) else None


class EngagementError(Exception):
    pass


class NotAnEngagement(EngagementError):
    pass


class EngagementExists(EngagementError):
    pass


class ToolPaths:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.source = root / "source"
        self.inventory = root / "inventory"
        self.analysis = root / "analysis"
        self.docs = root / "docs"
        self.meta_file = root / "tool.yaml"
        self.census = self.inventory / "census.json"
        self.metrics = self.inventory / "metrics.json"
        self.dependencies = self.inventory / "dependencies.json"
        self.git = self.inventory / "git.json"
        self.scanner_findings = self.inventory / "scanner-findings.json"
        self.ai_usage = self.inventory / "ai-usage.json"  # written by scan (UNVAR-91)
        # written by scan (UNVAR-100)
        self.sensitive_data = self.inventory / "sensitive-data.json"
        self.runtime = self.inventory / "runtime.json"  # written by scan (UNVAR-253)
        self.duplication = self.inventory / "duplication.json"  # written by scan (UNVAR-136)
        # SARIF files to import (UNVAR-178): copies made by `add-results`, and the mirrors of
        # the files `scanners.external.sarif` lists.
        self.results = root / "results"
        self.results_added = self.results / "added"
        self.results_config = self.results / "config"
        self.failures = self.analysis / "failures.json"
        self.findings_doc = self.docs / "findings.md"
        self.render_state = self.docs / "render-state.json"
        self.run_record = self.analysis / "run-record.json"
        self.units_index = self.analysis / "units.json"
        self.unit_dir = self.analysis / "units"
        self.extract_state = self.analysis / "extract-state.json"
        self.module_dir = self.analysis / "modules"
        self.modules_index = self.analysis / "modules.json"
        self.tool_model = self.analysis / "tool.json"
        self.capabilities = self.analysis / "capabilities.json"
        self.model_findings = self.analysis / "findings.json"
        self.architecture_doc = self.docs / "architecture.md"
        self.requirements_doc = self.docs / "requirements.md"
        self.diagrams = self.docs / "diagrams.json"
        self.baseline = self.analysis / "baseline.json"  # run --baseline's snapshot (UNVAR-40)
        self.delta = self.analysis / "delta.json"

    def batch_state(self, phase: str) -> Path:
        """The message batches a phase has submitted and not yet collected (UNVAR-94)."""
        return self.analysis / "batches" / f"{phase}.json"

    def ensure_dirs(self) -> None:
        for d in (self.root, self.inventory, self.analysis, self.docs):
            d.mkdir(parents=True, exist_ok=True)


class Engagement:
    def __init__(self, root: Path, config: EngagementConfig,
                 file_config: EngagementConfig | None = None) -> None:
        self.root = root.resolve()
        self.config = config
        # The configuration as the files hold it, when overrides from the environment or a
        # flag changed `config` (UNVAR-228): what `save_config` keeps for the model and cap.
        self.file_config = file_config

    # --- construction -----------------------------------------------------
    @classmethod
    def create(
        cls, root: Path, client: str | None = None, consultant: str | None = None
    ) -> Engagement:
        root = root.resolve()
        if (root / CONFIG_NAME).exists():
            raise EngagementExists(f"{root} already contains {CONFIG_NAME}")
        root.mkdir(parents=True, exist_ok=True)
        eng = cls(root, EngagementConfig(client=client, consultant=consultant))
        for d in (eng.tools_dir, eng.comparison_dir, eng.exports_dir, eng.cache_dir, eng.logs_dir,
                  eng.ask_sessions_dir):
            d.mkdir(exist_ok=True)
        eng.save_config()
        return eng

    @classmethod
    def load(cls, root: Path) -> Engagement:
        root = root.resolve()
        cfg_file = root / CONFIG_NAME
        if not cfg_file.exists():
            raise NotAnEngagement(f"{root} has no {CONFIG_NAME}")
        config = load_config(cfg_file)
        file_config = load_config(cfg_file, overrides=False) if has_overrides() else None
        return cls(root, config, file_config)

    @classmethod
    def find(cls, start: Path) -> Engagement:
        for candidate in [start.resolve(), *start.resolve().parents]:
            if (candidate / CONFIG_NAME).exists():
                return cls.load(candidate)
        raise NotAnEngagement(f"no {CONFIG_NAME} found at or above {start}")

    # --- paths ------------------------------------------------------------
    @property
    def config_file(self) -> Path:
        return self.root / CONFIG_NAME

    @property
    def tools_dir(self) -> Path:
        return self.root / "tools"

    @property
    def comparison_dir(self) -> Path:
        return self.root / "comparison"

    @property
    def exports_dir(self) -> Path:
        return self.root / "exports"

    @property
    def cache_dir(self) -> Path:
        return self.root / "cache"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def cost_file(self) -> Path:
        return self.root / "cost.json"

    @property
    def model_selftest_file(self) -> Path:
        """The latest `unvarnish model selftest` result (UNVAR-103)."""
        return self.root / "model-selftest.json"

    @property
    def last_run_file(self) -> Path:
        """How the latest `run` ended (UNVAR-228); see schemas.cost.RunOutcome."""
        return self.root / ".unvarnish" / "last-run.json"

    @property
    def lock_file(self) -> Path:
        """Held by run, compare and ask; see unvarnish.lock."""
        return self.root / ".unvarnish" / "run.lock"

    @property
    def comparison_file(self) -> Path:
        return self.comparison_dir / "comparison.json"

    @property
    def comparison_doc(self) -> Path:
        return self.comparison_dir / "comparison.md"

    @property
    def brief_doc(self) -> Path:
        """The leadership brief across every tool (UNVAR-99)."""
        return self.comparison_dir / "brief.md"

    @property
    def brief_render_state(self) -> Path:
        return self.comparison_dir / "brief-state.json"

    @property
    def comparison_render_state(self) -> Path:
        return self.comparison_dir / "render-state.json"

    @property
    def comparison_failures(self) -> Path:
        return self.comparison_dir / "failures.json"

    @property
    def comparison_diagrams(self) -> Path:
        return self.comparison_dir / "diagrams.json"

    @property
    def index_dir(self) -> Path:
        return self.cache_dir / "index"

    @property
    def index_file(self) -> Path:
        return self.index_dir / "index.json"

    @property
    def ask_sessions_dir(self) -> Path:
        return self.root / "ask-sessions"

    def tool_paths(self, name: str) -> ToolPaths:
        return ToolPaths(self.tools_dir / name)

    # --- tools ------------------------------------------------------------
    def tool_names(self) -> list[str]:
        return list(self.config.tools)

    def register_tool(self, name: str) -> None:
        if not TOOL_NAME_RE.fullmatch(name):
            raise ValueError(
                f"tool name {name!r} must match {TOOL_NAME_RE.pattern} (lowercase, digits, - and _)"
            )
        if name not in self.config.tools:
            self.config.tools.append(name)
            self.save_config()

    # --- persistence ------------------------------------------------------
    def save_config(self) -> None:
        data = self.config.model_dump(mode="json")
        if self.file_config is not None:  # an override is for this process, never saved
            saved = self.file_config.model_dump(mode="json")
            data["models"] = saved["models"]
            data["budget"]["max_tokens"] = saved["budget"]["max_tokens"]
        self.config_file.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
