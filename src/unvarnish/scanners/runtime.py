"""What it takes to run a tool, from its code alone (UNVAR-253): the commands that start it,
the environment variables it reads, the schedules it runs on and whether anything reports its
errors. The inventory goes to `inventory/runtime.json` and the report's "Running it" section,
and two low findings to the findings.

Offline and deterministic, and nothing is executed. No value of a variable is read into the
inventory, every command and name goes through `mask_command`, and the findings carry no
excerpt."""

from __future__ import annotations

import ast
import json
import re
import tomllib
import warnings
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import partial
from pathlib import PurePosixPath
from typing import Any

import yaml

from unvarnish.analysis.languages import Classification
from unvarnish.analysis.notebooks import is_notebook
from unvarnish.analysis.workbooks import read_file_text
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.command_mask import (
    MASK,
    ends_open,
    mask_command,
    mask_label,
    plain,
    readable,
)
from unvarnish.scanners.deployment_exposure import (
    K8S_HINT_RE,
    K8S_KIND_RE,
    YAML_WORK_BUDGET,
    DeploymentExposureScanner,
    YamlTooComplex,
    _budget,
    _instructions,
    _k8s_objects,
    deployment_files,
    get,
    items,
    line_of,
    load_yaml,
    scalar,
    seq,
)
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.runtime_env import (
    FAMILIES,
    JS_LANGUAGES,
    code_text,
    env_reads,
    is_system_name,
    is_template,
    line_finder,
    template_names,
    words,
)
from unvarnish.scanners.secrets import redact_text, tree_skip_reason
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.schemas.inventory import FileRecord
from unvarnish.schemas.runtime import (
    EnvVar,
    HealthSignal,
    Place,
    RunCommand,
    RuntimeInventory,
    Schedule,
)
from unvarnish.util.plural import plural

NAME = "runtime"
MAX_ITEMS = 500  # commands, and schedules, kept in the inventory
MAX_RECIPE_LINES = 5
MAX_AST_BYTES = 1_000_000

# --- schedules --------------------------------------------------------------------------------

_VALUE = r"(?:\*|\?|\d{1,4}[LW]?|[A-Za-z]{3}L?|LW?|H)"
_ATOM = rf"{_VALUE}(?:-{_VALUE})?(?:/\d{{1,4}})?(?:#\d)?"
_FIELD = rf"{_ATOM}(?:,{_ATOM}){{0,60}}"
MACROS = (r"@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly"
          r"|every[ \t]{1,4}(?:\d{1,5}[a-z]{1,2}){1,3})")
# Only text of this shape is ever shown as a cron expression.
CRON_RE = re.compile(rf"{_FIELD}(?:[ \t]{{1,20}}{_FIELD}){{4,6}}|{MACROS}")
FIELD_RE = re.compile(rf"{_ATOM}(?:,[ ]?{_ATOM}){{0,60}}")
CRONTAB_RE = re.compile(rf"[ \t]{{0,20}}+({MACROS}|{_FIELD}(?:[ \t]{{1,20}}{_FIELD}){{4}})"
                        r"[ \t]{1,20}(\S.{0,4000})")
NOT_CRON = "(not a literal cron expression)"
JS_CRON_LIBRARY_RE = re.compile(
    r"(?:\brequire\(|\bfrom|\bimport)\s{0,20}[\"'](node-cron|cron|node-schedule|croner"
    r"|@nestjs/schedule|cron-job-manager|toad-scheduler)[\"']")
JS_CRON_RE = re.compile(
    r"(?:\.\s{0,40}schedule(?:Job)?\s{0,40}\(|\bnew\s{1,20}CronJob\s{0,40}\(|\bCron\s{0,40}\("
    r"|\bcronTime\s{0,40}:)\s{0,40}(?:[\"'`][^\"'`\n]{0,80}[\"'`]\s{0,40},\s{0,40})?"
    r"([\"'`])([^\"'`\n]{5,200})\1(?:\s{0,40},\s{0,40}([A-Za-z_$][\w$.]{0,80})\s{0,40}[,)])?")
CELERY_FIELDS = ("minute", "hour", "day_of_month", "month_of_year", "day_of_week")
CELERY_ORDER = ("minute", "hour", "day_of_week", "day_of_month", "month_of_year")
APSCHEDULER_FIELDS = frozenset({"year", "month", "day", "week", "day_of_week", "hour", "minute",
                                "second"})

# --- health -----------------------------------------------------------------------------------

ERROR_TRACKING: tuple[tuple[str, str], ...] = (
    (r"sentry", "Sentry"), (r"rollbar", "Rollbar"), (r"bugsnag", "Bugsnag"),
    (r"honeybadger", "Honeybadger"), (r"airbrake", "Airbrake"), (r"raygun", "Raygun"),
    (r"newrelic|new-relic|new_relic", "New Relic"), (r"ddtrace|dd-trace|datadog", "Datadog"),
    (r"opentelemetry|\botel\b", "OpenTelemetry"),
    (r"applicationinsights|application-insights|opencensus", "Application Insights"),
    (r"elastic-?apm|apm-node", "Elastic APM"), (r"scout[-_]?apm", "Scout APM"),
    (r"appsignal", "AppSignal"), (r"logfire", "Logfire"), (r"logrocket", "LogRocket"),
    (r"highlight\.run|highlight-io", "Highlight"), (r"glitchtip", "GlitchTip"),
    (r"exceptionless", "Exceptionless"), (r"flare-client|laravel-ignition", "Flare"),
    (r"google-cloud-error-reporting|error-reporting", "Google Error Reporting"),
    (r"aws-xray|aws_xray", "AWS X-Ray"),
)
LOGGING: tuple[tuple[str, str], ...] = (
    (r"loguru", "Loguru"), (r"structlog", "structlog"), (r"json-?logger", "python-json-logger"),
    (r"\bwinston", "winston"), (r"\bpino\b", "pino"), (r"\bbunyan\b", "bunyan"),
    (r"log4js", "log4js"), (r"\bmorgan\b", "morgan"), (r"sirupsen/logrus", "logrus"),
    (r"uber\.org/zap", "zap"), (r"rs/zerolog", "zerolog"), (r"monolog", "Monolog"),
    (r"serilog", "Serilog"), (r"\bnlog\b", "NLog"), (r"log4net", "log4net"),
    (r"lograge", "Lograge"), (r"semantic_logger", "Semantic Logger"),
    (r"env_logger", "env_logger"), (r"tracing-subscriber|tracing_subscriber",
                                    "tracing-subscriber"),
    (r"\bfern\b", "fern"), (r"log4rs", "log4rs"),
)


def _table(rows: Iterable[tuple[str, str]]) -> list[tuple[re.Pattern[str], str]]:
    return [(re.compile(pattern, re.I), label) for pattern, label in rows]


ERROR_TRACKING_RES, LOGGING_RES = _table(ERROR_TRACKING), _table(LOGGING)
KNOWN_NAME_RE = re.compile("|".join(p for p, _ in (*ERROR_TRACKING, *LOGGING)), re.I)
# Any of the names above, looked for on lines that load a library.
IMPORT_RE = re.compile(r"\b(?:import|from|require|using|use|include)\b|\brequire_once\b")
# Logging set up in code, with what the standard library or the framework gives.
LOGGING_CODE: dict[str, re.Pattern[str]] = {
    "python": re.compile(r"\blogging\.(?:basicConfig|config\b|handlers\b|FileHandler"
                         r"|StreamHandler)|\b(?:dictConfig|fileConfig)\(|\.addHandler\("
                         r"|^LOGGING\s{0,20}="),
    "go": re.compile(r"\bslog\.(?:New|SetDefault)|\blog\.(?:SetOutput|SetFlags|New)\("),
    "ruby": re.compile(r"\bLogger\.new\b|\bconfig\.(?:log_level|logger)\b"),
    "php": re.compile(r"\bini_set\(\s{0,20}[\"']error_log[\"']"),
    # .NET's own host and web builders log to the console unless told otherwise.
    "c_sharp": re.compile(r"\bAddLogging\(|\bLoggerFactory\.Create\(|\.AddConsole\("
                          r"|\bWebApplication\.Create(?:Slim)?Builder\("
                          r"|\bHost\.Create(?:Default|Application)Builder\("),
    # Fastify's `logger: true` and Nest's Logger.
    "js": re.compile(r"\blogger\s{0,20}:\s{0,20}(?:true\b|\{)|\bnew Logger\(|\.useLogger\("),
}
LOGGING_FILE_RE = re.compile(
    r"(?i)(?:logging|log4j2?|logback(?:-spring)?|nlog)\.(?:conf|cfg|ini|ya?ml|json|xml|properties"
    r"|config|php)")
# Manifests the dependency reader does not parse, searched as text for the names above.
TEXT_MANIFEST_RE = re.compile(
    r"(?i)gemfile|pipfile|setup\.(?:py|cfg)|packages\.config|directory\.packages\.props"
    r"|.{1,100}\.(?:csproj|fsproj|vbproj|gemspec)|environment\.ya?ml|deno\.jsonc?"
    r"|.{0,100}requirements.{0,100}\.(?:txt|in)")

# --- commands ---------------------------------------------------------------------------------

MAKEFILES = frozenset({"makefile", "gnumakefile"})
MAKE_TARGET_RE = re.compile(
    r"([A-Za-z0-9_$][\w./%${}()-]{0,80})(?:[ \t][^:=#\t]{0,200})?::?(?![:=])")
RECIPE_PREFIX_RE = re.compile(r"[@+\-\s]{0,40}+")
PROCFILE_RE = re.compile(r"([A-Za-z0-9_-]{1,60}):[ \t]{0,20}(\S.*)")
JSON_KEY_RE = re.compile(r'("(?:[^"\\\n]|\\.){0,200}+")\s{0,20}:')
TOML_KEY_RE = re.compile(r"(?m)^[ \t]{0,20}[\"']?([\w.-]{1,200}+)[\"']?[ \t]{0,20}=")
ENTRY_POINT_RE = re.compile(r"[A-Za-z_][\w.]{0,120}(?::[A-Za-z_][\w.]{0,120})?")


@dataclass(frozen=True)
class Rule:
    """A rule as `scanners list` shows it, with the title of its finding."""
    id: str
    family: str
    severity: Severity
    title: str


RULES: dict[str, Rule] = {r.id: r for r in (
    Rule("undocumented_env", "environment", Severity.low, "Undocumented environment variables"),
    Rule("no_error_tracking", "health", Severity.low,
         "No error tracking or logging configuration"),
)}


def _label(name: str) -> str:
    """The name of a script, target or service: as written when it reads as one."""
    if len(name) <= 80 and re.fullmatch(r"[\w:./@%${}()-]+", name) and plain(name) and readable(
            re.sub(r"[${}()]", "", name)) and redact_text(name) == name:
        return name
    return mask_label(name)


def _recipe(lines: list[str]) -> str:
    """A target's first recipe lines, each masked on its own. Under .ONESHELL what a line leaves
    open goes on in the next ones, which then are text and not commands."""
    kept = next((i for i, line in enumerate(lines[:MAX_RECIPE_LINES], start=1)
                 if ends_open(line)), MAX_RECIPE_LINES)
    shown = "; ".join(filter(None, map(mask_command, lines[:kept])))
    if len(lines) > kept:
        shown += f"; {MASK}"
    return shown if len(shown) <= 300 else shown[:299] + MASK


def _runs_nothing(command: str | list[str]) -> bool:
    """Whether a command is blank or a comment, which the masker shows as nothing."""
    if isinstance(command, list):
        return not any(command)
    return all(not line or line[0] == "#" for line in map(str.strip, command.split("\n")))


def _crontab_command(text: str) -> str:
    command, stdin, _ = _cut_stdin(text)
    shown = mask_command(command)
    return f"{shown} {MASK}" if stdin else shown


def _expression(value: str | None) -> str:
    text = " ".join((value or "").split())
    return text if CRON_RE.fullmatch(text) else NOT_CRON


@dataclass
class _Env:
    places: list[Place] = field(default_factory=list)
    has_default: bool = False


class RuntimeScanner:
    """`notes` says what was not read or not listed."""

    name = NAME
    category = Category.process
    rules = RULES

    def __init__(self) -> None:
        self.notes: list[str] = []

    def run(self, ctx: ScanContext) -> list[Finding]:
        """The findings of every rule `ignore_rules` does not name. The inventory is built
        whatever it says."""
        self._ctx = ctx
        self.notes = []
        ignored = [str(r) for r in (ctx.options.get("ignore_rules") or [])]
        unknown = [r for r in ignored if r not in RULES]
        if unknown:
            raise ValueError(f"scanners.{NAME}.ignore_rules: unknown rule {unknown[0]!r}; "
                             "rules: " + ", ".join(RULES))
        max_evidence = int(ctx.options.get("max_evidence", 25))
        if max_evidence < 1:
            raise ValueError(f"scanners.{NAME}.max_evidence must be at least 1")
        self._env: dict[str, _Env] = {}
        self._documents: dict[str, list[str]] = {}
        # Masking is the slow part, so it waits until the ones that are kept are known.
        self._commands: list[tuple[str, int, str, str, Callable[[], str]]] = []
        self._schedules: list[tuple[str, int, str, str, Callable[[], str]]] = []
        self._unread: list[str] = []
        self._inventory = RuntimeInventory(tool=ctx.tool)
        include_tests = bool(ctx.options.get("include_tests", False))
        covered = False  # whether any code here could report its errors
        for rec in ctx.census.files:
            if rec.excluded or tree_skip_reason(rec) or (
                    rec.classification == Classification.test and not include_tests):
                continue
            covered = covered or (rec.classification == Classification.source
                                  and rec.language in FAMILIES and rec.bytes > 0
                                  and not rec.path.endswith(".d.ts"))
            self._file(rec)
        self._deployment(include_tests)
        self._dependencies()
        inventory = self._finish()
        self._add_notes(inventory)
        ctx.inventory = inventory
        findings = []
        undocumented = inventory.undocumented()
        if undocumented and "undocumented_env" not in ignored:
            findings.append(self._undocumented(undocumented, max_evidence))
        if (covered and not (inventory.error_tracking or inventory.logging)
                and "no_error_tracking" not in ignored):
            findings.append(self._no_error_tracking())
        return findings

    def _text(self, path: str) -> str | None:
        try:
            return read_file_text(self._ctx.source_root / path)
        except OSError:
            return None

    def _finish(self) -> RuntimeInventory:
        inv = self._inventory
        for name in sorted(self._env):
            read, files = self._env[name], self._documents.get(name, [])
            inv.env.append(EnvVar(name=name, places=read.places, has_default=read.has_default,
                                  documented=bool(files), documented_in=files,
                                  system=is_system_name(name)))
        for path, line, name, kind, masked in sorted(self._commands, key=lambda c: c[:4]):
            if len(inv.commands) == MAX_ITEMS:
                break
            if shown := masked():
                inv.commands.append(RunCommand(path=path, line=line, name=_label(name), kind=kind,
                                               command=shown))
        inv.schedules = [
            Schedule(path=path, line=line, expression=expression, kind=kind, name=masked())
            for path, line, expression, kind, masked in sorted(
                self._schedules, key=lambda s: s[:4])[:MAX_ITEMS]]
        return inv

    def _add_notes(self, inv: RuntimeInventory) -> None:
        if n := inv.computed_env_reads:
            self.notes.append(f"{NAME}: {plural(n, 'environment variable read')} "
                              f"{'uses' if n == 1 else 'use'} a name built at run time and "
                              f"{'is' if n == 1 else 'are'} not listed")
        for name, found in (("commands", self._commands), ("schedules", self._schedules)):
            if len(getattr(inv, name)) == MAX_ITEMS < len(found):
                self.notes.append(f"{NAME}: only the first {MAX_ITEMS} of {len(found):,} "
                                  f"{name} are listed")
        if self._unread:
            shown = ", ".join(code_span(p) for p in self._unread[:3])
            rest = f" and {len(self._unread) - 3} more" if len(self._unread) > 3 else ""
            self.notes.append(f"{NAME}: not read for commands and schedules (not valid JSON, "
                              f"TOML or YAML): {shown}{rest}")

    # --- files --------------------------------------------------------------------------------

    def _file(self, rec: FileRecord) -> None:
        path, name = rec.path, PurePosixPath(rec.path).name
        low = name.lower()
        readers = []
        if rec.language in FAMILIES and not is_notebook(path):
            readers.append(self._code)
        if is_template(name):
            readers.append(self._template)
        elif low.startswith("readme"):
            readers.append(self._readme)
        elif low == "package.json":
            readers.append(self._package_json)
        elif low == "pyproject.toml":
            readers.append(self._pyproject)
        elif low in MAKEFILES:
            readers.append(self._makefile)
        elif low == "procfile" or low.startswith("procfile."):
            readers.append(self._procfile)
        elif _is_crontab(path):
            readers.append(self._crontab)
        if LOGGING_FILE_RE.fullmatch(name):
            self._signal(self._inventory.logging, "logging configuration file", path, None)
        if TEXT_MANIFEST_RE.fullmatch(name):
            readers.append(self._text_manifest)
        if not readers or (text := self._text(path)) is None:
            return
        for reader in readers:
            reader(path, text, rec.language or "")

    def _template(self, path: str, text: str, _: str) -> None:
        self._documented(path, template_names(text))

    def _readme(self, path: str, text: str, _: str) -> None:
        self._documented(path, words(text))

    def _documented(self, path: str, names: Iterable[str]) -> None:
        for name in names:
            files = self._documents.setdefault(name, [])
            if path not in files:
                files.append(path)

    def _code(self, path: str, text: str, language: str) -> None:
        for read in env_reads(text, language):
            if read.name is None:
                self._inventory.computed_env_reads += 1
                continue
            entry = self._env.setdefault(read.name, _Env())
            place = Place(path=path, line=read.line)
            if place not in entry.places[-1:]:
                entry.places.append(place)
            entry.has_default = entry.has_default or read.has_default
        if language in JS_LANGUAGES:
            self._js_schedules(path, text, language)
        elif language == "python" and len(text) <= MAX_AST_BYTES:
            self._python_schedules(path, text)
        self._health_in_code(path, text, language)

    # --- commands -----------------------------------------------------------------------------

    def _command(self, path: str, line: int, kind: str, name: str,
                 command: str | list[str]) -> None:
        if not _runs_nothing(command):  # so that the note counts what the list would hold
            self._commands.append((path, line, name, kind, partial(mask_command, command)))

    def _package_json(self, path: str, text: str, _: str) -> None:
        try:
            data = json.loads(text.removeprefix("\ufeff"))
        except (ValueError, RecursionError):
            self._unread.append(path)
            return
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return
        lines, table = _key_lines(JSON_KEY_RE, text, '"scripts"')
        for name, command in scripts.items():
            if isinstance(command, str):
                line = lines.get(json.dumps(name, ensure_ascii=False), table)
                self._command(path, line, "package.json script", name, command)

    def _pyproject(self, path: str, text: str, _: str) -> None:
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError):
            self._unread.append(path)
            return
        tool = data.get("tool")
        poetry = tool.get("poetry") if isinstance(tool, dict) else None
        for table, header in ((data.get("project"), "[project.scripts]"),
                              (poetry, "[tool.poetry.scripts]")):
            scripts = table.get("scripts") if isinstance(table, dict) else None
            if not isinstance(scripts, dict):
                continue
            lines, start = _key_lines(TOML_KEY_RE, text, header)
            for name, target in scripts.items():
                if isinstance(target, dict):  # Poetry's {reference = "..."} form
                    target = target.get("reference") or target.get("callable")
                if not isinstance(target, str):
                    continue
                line = lines.get(name, start)
                if ENTRY_POINT_RE.fullmatch(target) and readable(target) \
                        and redact_text(target) == target:
                    self._commands.append((path, line, name, "pyproject script",
                                           partial(str, target)))
                else:
                    self._command(path, line, "pyproject script", name, target)

    def _makefile(self, path: str, text: str, _: str) -> None:
        """Each target with its first recipe lines, each masked on its own."""
        target: tuple[int, str] | None = None
        recipe: list[str] = []

        def flush() -> None:
            if target is not None and not all(map(_runs_nothing, recipe)):
                self._commands.append((path, target[0], target[1], "make target",
                                       partial(_recipe, recipe[:MAX_RECIPE_LINES + 1])))
            recipe.clear()

        for number, line in _joined(text):
            if line.startswith("\t"):
                if target is not None and (body := line[RECIPE_PREFIX_RE.match(line).end():]):
                    recipe.append(body)
                continue
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            flush()
            m = MAKE_TARGET_RE.match(line)
            target = (number, m.group(1)) if m else None
        flush()

    def _procfile(self, path: str, text: str, _: str) -> None:
        for number, line in enumerate(text.split("\n"), start=1):
            if (m := PROCFILE_RE.match(line)) is not None:
                self._command(path, number, "Procfile process", m.group(1), m.group(2))

    # --- deployment files ---------------------------------------------------------------------

    def _deployment(self, include_tests: bool) -> None:
        candidates = deployment_files(self._ctx.census, {"include_tests": include_tests})
        texts = DeploymentExposureScanner._sort_pipelines(self._ctx, candidates)
        for path in candidates["dockerfile"]:
            if (text := self._text(path)) is not None:
                self._dockerfile(path, text)
        for family, read in (("compose", self._compose), ("github_actions", self._workflow),
                             ("kubernetes", self._cronjobs)):
            for path in candidates[family]:
                text = texts.get(path) or self._text(path)
                if text is None or family == "kubernetes" and not (
                        "CronJob" in text and K8S_HINT_RE.search(text)
                        and K8S_KIND_RE.search(text)):
                    continue
                token = _budget.set([YAML_WORK_BUDGET])
                try:
                    docs = load_yaml(text)
                    if docs is None:
                        self._unread.append(path)
                    for doc in docs or []:
                        read(path, doc)
                except (YamlTooComplex, RecursionError):
                    self._unread.append(path)
                finally:
                    _budget.reset(token)

    def _dockerfile(self, path: str, text: str) -> None:
        for line, _, instruction in _instructions(text.split("\n")):
            word, _, args = instruction.replace("\t", " ").partition(" ")
            word, args = word.upper(), args.strip()
            if word == "HEALTHCHECK" and args.upper() != "NONE":
                self._inventory.healthchecks.append(Place(path=path, line=line))
            elif word in ("CMD", "ENTRYPOINT") and args:
                self._command(path, line, f"Dockerfile {word}", "", _exec_form(args))

    def _compose(self, path: str, doc: yaml.Node) -> None:
        for name, service in items(get(doc, "services")):
            for key in ("entrypoint", "command"):
                node = get(service, key)
                if node is None or node.tag == "tag:yaml.org,2002:null":
                    continue
                command: str | list[str] = scalar(node) or ""
                if isinstance(node, yaml.SequenceNode):
                    command = [scalar(n) or "" for n in seq(node)]
                self._command(path, line_of(node), f"Compose {key}", name, command)
            environment = get(service, "environment")
            names = [k for k, _ in items(environment)] or [
                (scalar(n) or "").partition("=")[0].strip() for n in seq(environment)]
            self._documented(path, names)

    def _workflow(self, path: str, doc: yaml.Node) -> None:
        name = scalar(get(doc, "name")) or ""
        for entry in seq(get(doc, "on", "schedule")):
            if (cron := get(entry, "cron")) is not None:
                self._schedule(path, line_of(cron), "GitHub Actions", name,
                               _expression(scalar(cron)))

    def _cronjobs(self, path: str, doc: yaml.Node) -> None:
        for obj in _k8s_objects(doc):
            schedule = get(obj, "spec", "schedule")
            if scalar(get(obj, "kind")) == "CronJob" and schedule is not None:
                self._schedule(path, line_of(schedule), "Kubernetes CronJob",
                               scalar(get(obj, "metadata", "name")) or "",
                               _expression(scalar(schedule)))

    # --- schedules ----------------------------------------------------------------------------

    def _schedule(self, path: str, line: int, kind: str, name: str, expression: str) -> None:
        self._schedules.append((path, line, expression, kind, partial(mask_label, name)))

    def _crontab(self, path: str, text: str, _: str) -> None:
        for number, line in enumerate(text.split("\n"), start=1):
            m = CRONTAB_RE.match(line)
            if m is None:
                continue
            self._schedules.append((path, number, _expression(m.group(1)), "crontab",
                                    partial(_crontab_command, m.group(2))))

    def _js_schedules(self, path: str, text: str, language: str) -> None:
        library = JS_CRON_LIBRARY_RE.search(text)
        if library is None:
            return
        code = code_text(text, language)
        line_at = line_finder(code)
        for m in JS_CRON_RE.finditer(code):
            if CRON_RE.fullmatch(" ".join(m.group(2).split())):
                self._schedule(path, line_at(m.start(2)), library.group(1),
                               m.group(3) or "", _expression(m.group(2)))

    def _python_schedules(self, path: str, text: str) -> None:
        celery, apscheduler = "celery" in text, "apscheduler" in text
        if not (celery or apscheduler) or not re.search(r"(?i)cron", text):
            return
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self._unread.append(path)
            return
        names = _scheduled_names(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            called = _dotted(node.func).rpartition(".")[2]
            if called == "crontab" and celery:
                kind, expression = "Celery beat", _celery_expression(node)
            elif not apscheduler:
                continue
            elif called == "from_crontab" and node.args:
                kind, expression = "APScheduler", _expression(_string(node.args[0]))
            elif called == "CronTrigger" or called in ("add_job", "scheduled_job") \
                    and _is_cron_job(node):
                kind, expression = "APScheduler", _cron_arguments(node)
            else:
                continue
            self._schedule(path, node.lineno, kind, names.get(id(node), ""),
                           expression)

    # --- health -------------------------------------------------------------------------------

    @staticmethod
    def _signal(found: list[HealthSignal], name: str, path: str, line: int | None) -> None:
        """One row per name: the first place is enough to say that it is there."""
        if all(s.name != name for s in found):
            found.append(HealthSignal(name=name, path=path, line=line))

    def _match(self, text: str, path: str, line: int | None) -> None:
        if not KNOWN_NAME_RE.search(text):
            return
        for table, found in ((ERROR_TRACKING_RES, self._inventory.error_tracking),
                             (LOGGING_RES, self._inventory.logging)):
            for pattern, label in table:
                if pattern.search(text):
                    self._signal(found, label, path, line)

    def _dependencies(self) -> None:
        for dep in self._ctx.dependencies.dependencies:
            # a .NET manifest is read line by line below, which also gives the line
            read = dep.ecosystem == "nuget" and TEXT_MANIFEST_RE.fullmatch(
                PurePosixPath(dep.manifest).name)
            if dep.direct and not dep.dev and not read:
                self._match(dep.name, dep.manifest, None)

    def _text_manifest(self, path: str, text: str, _: str) -> None:
        for number, line in enumerate(text.split("\n"), start=1):
            if not line.lstrip().startswith(("#", "//")):
                self._match(line[:400], path, number)

    def _health_in_code(self, path: str, text: str, language: str) -> None:
        configured = LOGGING_CODE.get(FAMILIES[language])
        for number, line in enumerate(text.split("\n"), start=1):
            if len(line) > 400 or line.lstrip().startswith(("#", "//", "*")):
                continue
            if configured is not None and configured.search(line):
                self._signal(self._inventory.logging, "logging set up in code", path, number)
            if IMPORT_RE.search(line):
                self._match(line, path, number)

    # --- findings -----------------------------------------------------------------------------

    def _undocumented(self, names: list[EnvVar], max_evidence: int) -> Finding:
        # Every name's first place comes before any name's second.
        places = sorted(((i, v.name, p) for v in names for i, p in enumerate(v.places)),
                        key=lambda row: (row[0] > 0, row[1], row[0]))
        n = len(names)
        summary = (f"The code reads {plural(n, 'environment variable')} that no env template, "
                   "README or Compose file names.")
        if len(places) > max_evidence:
            summary += f" The first {max_evidence} of {len(places)} places are listed."
        return Finding(
            tool=self._ctx.tool, category=Category.process, severity=Severity.low,
            title=RULES["undocumented_env"].title, summary=summary,
            impact=("Whoever sets the tool up next learns about each variable when something "
                    "fails for the lack of it."),
            remediation=("List every variable in an `.env.example` with what it is for and a "
                         "placeholder, never a real value."),
            evidence=[Evidence(path=p.path, line_start=p.line, note=f"reads {code_span(name)}")
                      for _, name, p in places[:max_evidence]],
            source=Source.scanner, scanner=NAME,
            tags=["group:undocumented_env", f"count:{n}"],
            **rule_effort(self._ctx, NAME, "undocumented_env"))

    def _no_error_tracking(self) -> Finding:
        return Finding(
            tool=self._ctx.tool, category=Category.reliability, severity=Severity.low,
            title=RULES["no_error_tracking"].title,
            summary=("No error-tracking or tracing SDK is declared or imported, and no logging "
                     "configuration was found."),
            impact=("When the tool fails in use, nobody is told and nothing is left to work "
                    "out why."),
            remediation=("Add an error-tracking SDK, or configure logging to a place somebody "
                         "reads."),
            evidence=[Evidence(path=".", note="repository root")],
            source=Source.scanner, scanner=NAME,
            **rule_effort(self._ctx, NAME, "no_error_tracking"))


# --- helpers ----------------------------------------------------------------------------------

def reads_by_name(path: str) -> bool:
    """Whether `RuntimeScanner._file` opens a file of this name, whatever its language."""
    name = PurePosixPath(path).name
    low = name.lower()
    return (is_template(name) or low.startswith(("readme", "procfile."))
            or low in MAKEFILES | {"package.json", "pyproject.toml", "procfile"}
            or _is_crontab(path) or TEXT_MANIFEST_RE.fullmatch(name) is not None)


def _is_crontab(path: str) -> bool:
    pure = PurePosixPath(path)
    name = pure.name.lower()
    return (name == "crontab" or name.startswith("crontab.")
            or name.endswith((".crontab", ".cron"))
            or pure.parent.name in ("cron.d", "crontabs"))


def _key_lines(pattern: re.Pattern[str], text: str, table: str) -> tuple[dict[str, int], int]:
    """The line of each key written after `table` opens, and the line it opens on."""
    line_at, start = line_finder(text), max(text.find(table), 0)
    lines: dict[str, int] = {}
    for m in pattern.finditer(text, start + len(table)):
        lines.setdefault(m.group(1), line_at(m.start(1)))
    return lines, line_at(start)


def _joined(text: str) -> Iterator[tuple[int, str]]:
    """(first line number, line) with backslash continuations joined."""
    first, parts = 0, []
    for number, line in enumerate(text.split("\n"), start=1):
        first = first if parts else number
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        yield first, " ".join([*parts, line])
        parts = []
    if parts:
        yield first, " ".join(parts)


def _exec_form(args: str) -> str | list[str]:
    """A Dockerfile's `["a", "b"]` as its words. One that is not valid JSON is not read as
    shell text, as Docker does: its words would run together."""
    if not args.startswith("["):
        return args
    try:
        listed = json.loads(args)
    except (ValueError, RecursionError):
        return [MASK]
    return listed if all(isinstance(w, str) for w in listed) else [MASK]


def _cut_stdin(command: str) -> tuple[str, str, str]:
    """A crontab command up to its first plain `%`: cron sends the rest to it as input."""
    m = re.search(r"(?<!\\)%", command)
    return (command, "", "") if m is None else (command[:m.start()], "%", command[m.end():])


def _dotted(node: ast.AST | None) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute) and len(parts) < 10:
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _string(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keywords(call: ast.Call) -> dict[str, ast.expr]:
    return {k.arg: k.value for k in call.keywords if k.arg}


def _is_cron_job(call: ast.Call) -> bool:
    """`add_job(work, "cron", ...)`, `scheduled_job("cron", ...)` or `trigger="cron"`."""
    given = [*call.args[:2], _keywords(call).get("trigger")]
    return any(_string(node) == "cron" for node in given)


def _field(node: ast.expr | None) -> str:
    """One literal schedule field; anything else shows as masked."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int | str):
        value = str(node.value).strip()
        if FIELD_RE.fullmatch(value):
            return value.replace(" ", "")
    return MASK


def _celery_expression(call: ast.Call) -> str:
    """`crontab(minute=0, hour=3)` as the cron expression it stands for: `0 3 * * *`."""
    given = dict(zip(CELERY_ORDER, call.args, strict=False)) | _keywords(call)
    return " ".join(_field(given[f]) if f in given else "*" for f in CELERY_FIELDS)


def _cron_arguments(call: ast.Call) -> str:
    """APScheduler's fields as written: what it assumes for the others is its own rule."""
    shown = [f"{k}={_field(v)}" for k, v in _keywords(call).items() if k in APSCHEDULER_FIELDS]
    return ", ".join(shown) or NOT_CRON


def _scheduled_names(tree: ast.AST) -> dict[int, str]:
    """What each schedule call runs, by the call's id: the function a job is given, the one a
    decorator stands on, or a beat entry's task."""
    names: dict[int, str] = {}

    def claim(node: ast.AST | None, name: str) -> None:
        if name:
            for call in ast.walk(node) if node is not None else ():
                if isinstance(call, ast.Call):
                    names.setdefault(id(call), name)

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for decorator in node.decorator_list:
                claim(decorator, node.name)
        elif isinstance(node, ast.Dict):
            entry: dict[Any, ast.expr] = {_string(k): v for k, v in
                                          zip(node.keys, node.values, strict=True)}
            claim(entry.get("schedule"), _string(entry.get("task")) or "")
        elif isinstance(node, ast.Call):
            called = _dotted(node.func).rpartition(".")[2]
            if called == "add_job" and node.args:
                name = _dotted(node.args[0]) or _string(node.args[0]) or ""
                names.setdefault(id(node), name)
                for argument in [*node.args[1:], *(k.value for k in node.keywords)]:
                    claim(argument, name)
            elif called == "add_periodic_task" and len(node.args) > 1:
                task = node.args[1]
                claim(node.args[0], _dotted(task.func).removesuffix(".s").removesuffix(".si")
                      if isinstance(task, ast.Call) else "")
    return names
