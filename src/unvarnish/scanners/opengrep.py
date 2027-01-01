"""Running Opengrep for the `sast` scanner (UNVAR-89): the bundled rule pack (UNVAR-254) and
the consultant's own local rules, never the network."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from unvarnish.analysis.languages import VENDORED_DIRS
from unvarnish.model.budget import RunInterrupted
from unvarnish.model.limit import new_calls_stopped
from unvarnish.scanners.gitleaks import _relative
from unvarnish.scanners.secrets import MAX_SCAN_BYTES
from unvarnish.util.env import env_flag
from unvarnish.util.gitcmd import GitError, git_env
from unvarnish.util.process import run_group

DISABLE_ENV = "UNVARNISH_DISABLE_OPENGREP"

RULE_SUFFIXES = (".yml", ".yaml")
# Checked against Opengrep's own CLI source (Scan_CLI.ml and CLI_common.ml on main, November
# 2026) and run against the 2.2.0 and 1.27.1 binaries (UNVAR-254). Opengrep has no metrics and
# no `--metrics` flag: passing one fails the run. `--disable-version-check` is accepted and
# inert (Opengrep never checks), and is kept so a semgrep-compatible build stays offline too.
# The other three stop the vetted repository's own files from hiding results: `.gitignore`,
# `.semgrepignore` and inline `nosem`/`nosemgrep` comments. Unvarnish's census decides which
# files count instead.
# `--verbose` adds `paths.skipped`, the files it did not read and why (UNVAR-287); its log goes
# to stderr, which only a failed run's note reads.
OPENGREP_FLAGS = ["--json", "--verbose", "--disable-version-check", "--no-git-ignore",
                  "--x-ignore-semgrepignore-files", "--disable-nosem"]
# Exit codes 0 and 1 carry results; anything else is a fatal error (a bad rule, a crash).
OK_CODES = (0, 1)
# Joins the scan's inputs hash when rules are in force: bump it when what a run reads changes.
RUN_VERSION = "large-files.1"  # UNVAR-287
NO_RULES = ("no rules directory configured; set scanners.sast.rules to a local Opengrep "
            "rules directory")
# How resolve_rules' notes start when the folder is missing or holds no rule files, and where
# Opengrep comes from: `unvarnish doctor` shares them (UNVAR-145).
RULES_NOT_FOUND = "rules directory not found"
NO_RULE_FILES = f"no rule files ({', '.join(RULE_SUFFIXES)})"
RELEASES = "https://github.com/opengrep/opengrep/releases"
NOT_INSTALLED = "opengrep not installed"

# The rule pack shipped in the package (UNVAR-254). Each run copies it into its own temporary
# working directory under this name and passes the name, because Opengrep puts the whole
# --config path, with dots, before every rule id: an install path never reaches an id, and the
# prefix to strip is always the same.
BUNDLED_RULES = Path(__file__).with_name("sast_rules")
BUNDLED_CONFIG = "unvarnish-rules"
BUNDLED_PREFIX = f"{BUNDLED_CONFIG}."
# Opengrep before 2.0 has no cross-file taint tracking and refuses the flag (exit 2). The
# bundled rules ask for it with `options: {interfile: true}`, which older versions ignore.
MIN_INTERFILE = (2, 0)
INTERFILE_FLAG = "--enable-interfile"
TIMEOUT = 1800
# Cross-file tracking follows calls through the whole repository; a run that does not finish in
# this time, or fails, is done again within each file only, so its results are never lost.
INTERFILE_TIMEOUT = 900
# The largest file read, as by every other scanner. Opengrep's own default, 1 MB, left the one
# huge file of a tool unread and unsaid (UNVAR-287). Following input across files costs far more
# per byte: a one-line file of 4.9 MB took 14 minutes that way and 32 seconds on its own, and a
# run that reaches its 15 minutes loses the whole repository's cross-file results. So that run
# keeps Opengrep's default, and a larger file is read after it, on its own.
INTERFILE_MAX_BYTES = 1_000_000
TOO_LARGE = "exceeded_size_limit"
# Not news: folders `_vendored_excludes` names, and files no rule is written for.
EXPECTED_SKIPS = frozenset({"cli_exclude_flags_match", "always_skipped", "wrong_language",
                            "irrelevant_rule", "excluded_by_config"})
# Opengrep warns about its own fixed limit on how many calls deep it searches, once per rule and
# on most repositories: a limit of the method (docs/known-issues.md), not of one run.
DEPTH_WARNING = "the interfile search stopped at depth"
VERSION_RE = re.compile(r"\d{1,6}(?:\.\d{1,6}){1,3}")


def is_registry_value(value: str) -> bool:
    """A value Opengrep would fetch over the network: `auto`, a registry pack (`p/...`),
    rule (`r/...`) or snippet (`s/...`), a URL, or a remote git repository (`git+...`)."""
    v = value.strip()
    return (v.lower() == "auto" or v.startswith(("p/", "r/", "s/", "git+"))
            or "://" in v)


def resolve_rules(value: object, base: Path | None) -> tuple[Path | None, str | None]:
    """(the rules directory, None), or (None, why it cannot be used). A relative path is
    relative to `base` (the engagement folder)."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None, NO_RULES
    if not isinstance(value, (str, os.PathLike)):
        return None, (f"scanners.sast.rules is not a path but {type(value).__name__}; set it "
                      "to a local Opengrep rules directory")
    text = str(value).strip()
    if is_registry_value(text):
        return None, (f"scanners.sast.rules is not a local rules directory: {text!r}; "
                      "registry names and URLs are never fetched")
    # An unknown ~user, a NUL byte or an over-long name raises here; this runs in the scan's
    # inputs hash, outside the per-scanner guard, so it must degrade, never raise.
    try:
        path = Path(text).expanduser()
        if not path.is_absolute():
            path = (base or Path.cwd()) / path
        path = path.resolve()
        if not path.is_dir():
            return None, f"{RULES_NOT_FOUND}: {path}"
        if not rule_files(path):
            return None, f"{NO_RULE_FILES} in {path}"
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"rules directory not usable: {text!r} ({type(exc).__name__})"
    return path, None


def rule_files(rules: Path) -> list[Path]:
    return sorted(p for p in rules.rglob("*") if p.is_file() and p.suffix in RULE_SUFFIXES)


def bundled_rules() -> tuple[dict, ...]:
    """The bundled pack's rules as their files hold them."""
    return _load_rules(BUNDLED_RULES)


@functools.lru_cache(maxsize=1)
def _load_rules(folder: Path) -> tuple[dict, ...]:
    return tuple(rule for p in rule_files(folder)
                 for rule in yaml.safe_load(p.read_text(encoding="utf-8"))["rules"])


def bundled_rule_ids() -> frozenset[str]:
    return frozenset(str(r["id"]) for r in bundled_rules())


@functools.cache
def _version_of(resolved: str, binary: str) -> str | None:
    """`binary --version`, asked again only when what it resolves to changes. Run as found on
    PATH, not as resolved: a version manager's shim picks the tool by the name it is run as."""
    try:
        done = subprocess.run([binary, "--version"], capture_output=True, timeout=30,
                              env=_without_rule_variables(dict(os.environ)))
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    m = VERSION_RE.search((done.stdout + done.stderr).decode("utf-8", errors="replace"))
    return m.group(0) if m else None


def opengrep_version(which: Callable[[str], str | None] = shutil.which) -> str | None:
    """The version `opengrep --version` prints, or None (not installed, or unreadable). Asked
    once per process for each binary, since the scan's inputs hash needs it several times.
    Never raises."""
    path = which("opengrep")
    if path is None:
        return None
    try:
        resolved = str(Path(path).resolve())
    except (OSError, RuntimeError, ValueError):
        resolved = path
    return _version_of(resolved, path)


def has_interfile(version: str | None) -> bool:
    """Whether this Opengrep tracks input across files; an unreadable version does not."""
    return version is not None and tuple(int(x) for x in version.split(".")) >= MIN_INTERFILE


def rules_digest(value: object, base: Path | None, *, bundled: bool = False) -> str:
    """What the scan's freshness depends on beyond the options: the contents of both rule sets
    in force and which Opengrep would run them. Empty when no rules are in force. Never
    raises."""
    rules, _ = resolve_rules(value, base)
    folders = [("bundled", BUNDLED_RULES)] if bundled else []
    if rules is not None:
        folders.append(("configured", rules))
    if not folders:
        return ""
    h = hashlib.sha256()
    for label, folder in folders:
        h.update(label.encode("utf-8") + b"\0")
        try:
            files = rule_files(folder)
        except OSError:
            files = []
        for p in files:
            h.update(p.relative_to(folder).as_posix().encode("utf-8", "surrogateescape") + b"\0")
            try:
                h.update(p.read_bytes() + b"\0")
            except OSError:  # Opengrep reports it when it runs; the hash must not fail
                h.update(b"\0unreadable\0")
    h.update((unavailable() or opengrep_version() or "version unknown").encode("utf-8"))
    h.update(RUN_VERSION.encode("utf-8"))
    return h.hexdigest()[:16]


def unavailable(which: Callable[[str], str | None] = shutil.which) -> str | None:
    """Why Opengrep cannot run here at all, or None."""
    if env_flag(DISABLE_ENV):
        return f"disabled by {DISABLE_ENV}"
    return NOT_INSTALLED if which("opengrep") is None else None


def _vendored_excludes(root: Path) -> list[str]:
    """Flags that keep Opengrep out of dependency folders. The census never cites a file in
    one, and a committed node_modules can use up the whole cross-file time limit. None when the
    source itself lies under such a folder: Opengrep 1.x matches the whole path, so it would
    then scan nothing."""
    if VENDORED_DIRS & set(root.parts):
        return []
    return [f"--exclude={name}/" for name in sorted(VENDORED_DIRS)]


def opengrep_command(root: Path, rules: Path | str, interfile: bool = False,
                     files: Sequence[str] = ()) -> list[str]:
    """`files`, relative to `root`, are read in place of the whole of it."""
    limit = INTERFILE_MAX_BYTES if interfile else MAX_SCAN_BYTES
    return ["opengrep", "scan", "--config", str(rules), *OPENGREP_FLAGS,
            f"--max-target-bytes={limit}", *_vendored_excludes(root),
            *([INTERFILE_FLAG] if interfile else []),
            *([str(root / f) for f in files] or [str(root)])]


def _without_rule_variables(env: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in env.items()
            if not k.upper().startswith(("SEMGREP", "OPENGREP"))}


def _env(root: Path) -> dict[str, str]:
    """git's hardened environment (Opengrep may call git in the vetted repository), without
    any SEMGREP_*/OPENGREP_* variable: SEMGREP_RULES alone would add registry rules."""
    return _without_rule_variables(git_env(root))


def _first_error(data: object, stderr: bytes | None) -> str:
    errors = data.get("errors") if isinstance(data, dict) else None
    if isinstance(errors, list):
        for e in errors:
            msg = e.get("message") if isinstance(e, dict) else None
            if msg:
                return str(msg).strip().splitlines()[0]
    lines = (stderr or b"").decode("utf-8", "replace").strip().splitlines()
    return (lines or ["?"])[-1]


@dataclass
class OpengrepRun:
    """What one run of one rule set gave. A note means it did not run or failed, and nothing
    else is set."""
    results: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    note: str | None = None
    # Why input was not tracked across files, when it was not, and whether that was a cross-file
    # run that failed rather than an Opengrep too old to try one.
    interfile_note: str | None = None
    interfile_failed: bool = False
    # The files Opengrep did not read, or not with every rule: path to its reason.
    skipped: dict[str, str] = field(default_factory=dict)
    # Files too large for the cross-file run that could not be read on their own, and why.
    large_failed: list[str] = field(default_factory=list)
    large_note: str | None = None


def _stop_when_interrupted() -> None:
    if new_calls_stopped():
        raise RunInterrupted("interrupted")


# Opengrep 1.x is a wrapper that starts the scan as a second process, so a scan is stopped as a
# group (UNVAR-260). The tools of a run are scanned off the main thread, where only the run's
# stop flag says Ctrl-C.
run_scan = functools.partial(run_group, check=_stop_when_interrupted)


def run_bundled(root: Path, *, which: Callable[[str], str | None] = shutil.which,
                run: Callable[..., subprocess.CompletedProcess] = run_scan
                ) -> OpengrepRun:
    """The bundled rule pack over `root`, each result's `check_id` the rule's own id. Raises
    only `RunInterrupted`, on Ctrl-C."""
    def pack(tmp: Path) -> str:
        (tmp / BUNDLED_CONFIG).mkdir()
        for p in rule_files(BUNDLED_RULES):
            # Contents only: a read-only install must not make the copy undeletable.
            shutil.copyfile(p, tmp / BUNDLED_CONFIG / p.name)
        return BUNDLED_CONFIG  # relative to the working directory: see BUNDLED_PREFIX

    out = _run(root, pack, which, run)
    for r in out.results:
        r["check_id"] = str(r.get("check_id") or "").removeprefix(BUNDLED_PREFIX)
    out.errors = [e.replace(BUNDLED_PREFIX, "") for e in out.errors]
    return out


def run_opengrep(root: Path, rules: object, *, base: Path | None = None,
                 which: Callable[[str], str | None] = shutil.which,
                 run: Callable[..., subprocess.CompletedProcess] = run_scan,
                 ) -> OpengrepRun:
    """The rules directory `scanners.sast.rules` names over `root`. Raises only
    `RunInterrupted`, on Ctrl-C."""
    rules_dir, note = resolve_rules(rules, base)
    if rules_dir is None:
        return OpengrepRun(note=note)
    return _run(root, lambda tmp: str(rules_dir), which, run)


def _run(root: Path, config: Callable[[Path], str], which: Callable[[str], str | None],
         run: Callable[..., subprocess.CompletedProcess]) -> OpengrepRun:
    if (why := unavailable(which)) is not None:
        return OpengrepRun(note=why)
    version = opengrep_version(which)
    if not has_interfile(version):
        older = (f"Opengrep {version} is older than {'.'.join(map(str, MIN_INTERFILE))}"
                 if version else "Opengrep's version could not be read")
        out = _once(root, config, run, interfile=False, timeout=TIMEOUT)
        out.interfile_note = older
        return out
    out = _once(root, config, run, interfile=True, timeout=INTERFILE_TIMEOUT)
    if out.note is None:
        return _with_large_files(out, root, config, run)
    again = _once(root, config, run, interfile=False, timeout=TIMEOUT)
    if again.note is None:
        again.interfile_note, again.interfile_failed = out.note, True
    return again


def _with_large_files(out: OpengrepRun, root: Path, config: Callable[[Path], str],
                      run: Callable[..., subprocess.CompletedProcess]) -> OpengrepRun:
    """A cross-file run with the files it left out for their size read too, each on its own."""
    sizes = {p: _size(root / p) for p, why in out.skipped.items() if why == TOO_LARGE}
    for path in [p for p, size in sizes.items() if size is None]:
        out.skipped[path] = "nonexistent_file"  # naming it would fail the run for the others
    large = sorted(p for p, size in sizes.items() if size is not None and size <= MAX_SCAN_BYTES)
    if not large:
        return out
    more = _once(root, config, run, interfile=False, timeout=TIMEOUT, files=large)
    for path in large:
        del out.skipped[path]
    if more.note is not None:
        out.large_failed, out.large_note = large, more.note
        return out
    out.results += more.results
    out.errors += more.errors
    out.skipped |= more.skipped
    return out


def _size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except (OSError, ValueError):
        return None  # gone since the first run


def _skipped(data: dict, root: Path) -> dict[str, str]:
    """`paths.skipped` of Opengrep's output, without what is skipped on purpose."""
    paths = data.get("paths")
    entries = paths.get("skipped") if isinstance(paths, dict) else None
    out: dict[str, str] = {}
    for e in entries if isinstance(entries, list) else []:
        if isinstance(e, dict) and e.get("path") and e.get("reason") not in EXPECTED_SKIPS:
            # Empty for a path outside the source, which joined to it would name all of it.
            if path := _relative(str(e["path"]), root):
                out.setdefault(path, str(e.get("reason") or "unknown"))
    return out


def _once(root: Path, config: Callable[[Path], str],
          run: Callable[..., subprocess.CompletedProcess], *, interfile: bool,
          timeout: int, files: Sequence[str] = ()) -> OpengrepRun:
    try:
        env = _env(root)
    except GitError as exc:
        return OpengrepRun(note=f"opengrep not run: {exc}"[:300])
    root = root.resolve()  # Opengrep runs in its own folder, so a relative root would break
    try:
        # A process still dying may write here: a failed removal must not hide a stop.
        with tempfile.TemporaryDirectory(prefix="unvarnish-opengrep-",
                                         ignore_cleanup_errors=True) as tmp:
            # A working directory of its own: no ignore file of the consultant's folder applies.
            command = opengrep_command(root, config(Path(tmp)), interfile, files)
            # Opengrep 1.x writes a debug log that quotes the source, by default in the user's
            # home folder, and leaves files in the temporary one: both go with this folder.
            env |= {"SEMGREP_LOG_FILE": str(Path(tmp) / "opengrep.log"), "TMPDIR": tmp}
            proc = run(command, capture_output=True, timeout=timeout, env=env, cwd=tmp)
    except subprocess.TimeoutExpired:
        return OpengrepRun(note=f"opengrep failed: not finished after {timeout // 60} minutes")
    except (OSError, subprocess.SubprocessError) as exc:
        return OpengrepRun(note=f"opengrep failed: {exc}"[:300])
    try:
        data = json.loads(proc.stdout or b"{}")
    except ValueError as exc:
        data = None
        if proc.returncode in OK_CODES:
            return OpengrepRun(note=f"opengrep output unreadable: {exc}"[:300])
    if proc.returncode not in OK_CODES:
        why = _first_error(data, proc.stderr).replace(f"{root}/", "")
        return OpengrepRun(note=f"opengrep failed: {why}"[:300])
    if not isinstance(data, dict) or not isinstance(data.get("results", []), list):
        return OpengrepRun(note="opengrep output unreadable: no results list")
    results = [r for r in data.get("results", []) if isinstance(r, dict)]
    for r in results:
        r["path"] = _relative(str(r.get("path", "")), root)
    raw_errors = data.get("errors")
    errors = [str(e.get("message") or e.get("type") or "error").strip().replace(f"{root}/", "")
              for e in (raw_errors if isinstance(raw_errors, list) else [])
              if isinstance(e, dict)]
    return OpengrepRun(results=results, errors=[e for e in errors if DEPTH_WARNING not in e],
                       skipped=_skipped(data, root))


def trace_source(result: dict, root: Path) -> tuple[str, int] | None:
    """Where the input a taint result reports was read, as (path relative to `root`, line): the
    first `source` node of its nested dataflow trace. The trace's own text is raw source and is
    never used. None when there is none or it is malformed."""
    extra = result.get("extra")
    trace = extra.get("dataflow_trace") if isinstance(extra, dict) else None
    stack = list(reversed(trace)) if isinstance(trace, list) else []
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        if node.get("kind") == "source":
            place = node.get("location")
            start = place.get("start") if isinstance(place, dict) else None
            line = start.get("line") if isinstance(start, dict) else None
            path = place.get("path") if isinstance(place, dict) else None
            if isinstance(path, str) and path and isinstance(line, int) and line > 0:
                return _relative(path, root), line
            continue
        children = node.get("children")
        if isinstance(children, list):
            stack.extend(reversed(children))
    return None
