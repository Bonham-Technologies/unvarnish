"""SARIF import: results from scanners the client already runs (UNVAR-178).

An importer, not a registered scanner. `unvarnish add-results TOOL FILE` copies a SARIF 2.1.0
file into `tools/<tool>/results/added/`; the files `scanners.external.sarif` lists are mirrored
at scan time into `tools/<tool>/results/config/`. The scan phase then reads both folders and
adds their results to the scanner findings, so triage, the baseline delta, the documents, the
brief, `ask` and the exports take them like any other scanner finding.

Every string in a SARIF file is untrusted. Names that reach a finding's title (and so its id,
the baseline match and the SARIF export's rule id) keep a small character set; every other
string is redacted, put on one line, its hidden and control characters escaped, capped, and
escaped as inline Markdown (UNVAR-135's escaper) or set in a code span. The file's paths only
ever select a file of the census: the importer never opens a path a SARIF file names.
"""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import stat
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from unvarnish.analysis.languages import Classification
from unvarnish.analysis.metrics import count_lines_in_file
from unvarnish.analysis.notebooks import is_notebook
from unvarnish.analysis.workbooks import is_workbook, read_file_text
from unvarnish.analysis.workflows import is_workflow_name
from unvarnish.render.markdown import code_span, plain_text
from unvarnish.scanners.line_mask import mask_bearer_tokens, safe_excerpt
from unvarnish.scanners.secrets import MAX_SCAN_BYTES, mask_named_values, redact_text
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    Category,
    Effort,
    Evidence,
    Finding,
    Severity,
    Source,
)
from unvarnish.schemas.scan import ImportedSarif
from unvarnish.util.cwe import MAX_SAST_CWE, normalise_cwe, parse_cwe
from unvarnish.util.hidden_text import escape_hidden
from unvarnish.util.plural import is_are, plural

if TYPE_CHECKING:
    from unvarnish.engagement import ToolPaths
    from unvarnish.scanners.base import ScanContext
    from unvarnish.schemas.inventory import Census

NAME = "external"
LABEL = "external (SARIF import)"  # how `scanners list` names it

MAX_FILE_BYTES = 32 * 1024 * 1024  # per SARIF file
MAX_FILES = 50  # per results folder
MAX_RUNS = 20  # per file
MAX_RESULTS = 25_000  # per file
MAX_RULES = 5_000  # per tool component
MAX_EXTENSIONS = 100
DIGEST_BUDGET = 256 * 1024 * 1024  # bytes hashed per tool; past it, name, size and mtime
MAX_LINE = 10_000_000
MESSAGE_CHARS = 400
NAME_CHARS = 64
VERSION_CHARS = 32
NOTE_CHARS = 200
EXCERPT_CHARS = 200
PRE_CAP = 4096  # text looked at before redaction; well past every cap above
DEFAULT_BAND = Effort.M

# The characters a title may hold: no backtick, so each part stays inside its code span, and
# a producer without `:`, `/`, `@` or `+`, so no part reads as a link anywhere.
PRODUCER_DROP = re.compile(r"[^A-Za-z0-9._-]")
RULE_DROP = re.compile(r"[^A-Za-z0-9._:/@+-]")
VERSION_DROP = re.compile(r"[^A-Za-z0-9._+-]")
STORED_DROP = re.compile(r"[^a-z0-9._-]+")
STORED_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,90}\.sarif")
SURROGATE_RE = re.compile("[\ud800-\udfff]")
CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f]")
SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})")
LEVELS = {"error": Severity.high, "warning": Severity.medium, "note": Severity.low,
          "none": Severity.low}
CATEGORY_TAGS = {"security": Category.security, "correctness": Category.reliability,
                 "reliability": Category.reliability,
                 "maintainability": Category.maintainability}
SKIPPED_KINDS = {"pass", "notApplicable"}

_os_open = os.open  # one seam, so a test can make every open fail
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_FILE_FLAGS = (os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
               | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)


# --- text ----------------------------------------------------------------------------------

def _head(value: str) -> str:
    """The first PRE_CAP characters, less a word the limit cuts: whitespace collapses after
    this, so a cut secret could otherwise reach the capped text too short to be redacted."""
    if len(value) <= PRE_CAP:
        return value
    head = value[:PRE_CAP]
    if value[PRE_CAP].isspace():
        return head
    kept = head.rsplit(None, 1)
    return kept[0] if len(kept) > 1 else ""


def clean(value: object, cap: int) -> str:
    """An untrusted string as one line of plain text: surrogates replaced, whitespace
    collapsed, hidden and control characters shown as [U+XXXX], secrets redacted, capped.
    Anything but a string is empty. A scanner's message often quotes the value it flags
    (`password=...`, Bandit's `Possible hardcoded password: '...'`) where no rule fires, so
    bearer tokens and every secret-named value are masked too, on every line (UNVAR-236);
    bearer first, so `token: Bearer x` loses the token, not only the word "Bearer"."""
    if not isinstance(value, str):
        return ""
    text = SURROGATE_RE.sub("\ufffd", _head(value))
    text = escape_hidden(" ".join(text.split()), at_start=False)
    text = CONTROL_RE.sub(lambda m: f"[U+{ord(m.group()):04X}]", text)
    return mask_named_values(mask_bearer_tokens(redact_text(text)))[:cap]


def span(value: object, cap: int) -> str:
    """An untrusted string as one code span."""
    return code_span(clean(value, cap)) or "`?`"


def limited(value: object, drop: re.Pattern[str], cap: int = NAME_CHARS) -> str:
    """A name kept to a small character set, for titles, ids and tags: redacted first, every
    other character `_`, capped; empty or not a string is `unknown`."""
    if not isinstance(value, str):
        return "unknown"
    text = redact_text(SURROGATE_RE.sub("", _head(value)).strip())
    return drop.sub("_", text)[:cap] or "unknown"


def _version(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return limited(value, VERSION_DROP, VERSION_CHARS)


def _enc(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- names ---------------------------------------------------------------------------------

def stored_name(text: object) -> str | None:
    """The name a results file is stored under: the base name's stem, lower-cased (so a
    case-insensitive filesystem agrees), every run of characters outside [a-z0-9._-] one `-`,
    leading and trailing `-`, `.` and `_` dropped, at most 64 characters, then `.sarif`. None
    when nothing is left, so no stored name is empty or starts like an option."""
    if not isinstance(text, str):
        return None
    name = text.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".json", ".sarif"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    name = STORED_DROP.sub("-", name).strip("-._")[:NAME_CHARS].strip("-._")
    return f"{name}.sarif" if name else None


def mirror_name(rel: str) -> str:
    """A config mirror's name: a hash of the configured path, so two folders' results.sarif
    never collide, then the reduced stem."""
    stem = (stored_name(rel) or "results.sarif")[: -len(".sarif")]
    return f"{_sha(_enc(rel))[:12]}-{stem}.sarif"


def config_path_problem(rel: object) -> str | None:
    """Why a configured `file` is refused, or None: it must be relative to the engagement
    folder, with `/` between non-empty segments and no `.` or `..`."""
    if not isinstance(rel, str) or not rel:
        return "the path is empty"
    if rel.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", rel):
        return "an absolute path"
    if CONTROL_RE.search(rel) or SURROGATE_RE.search(rel):
        return "the path holds control characters"
    if "\\" in rel:
        return "the path holds a backslash"
    if any(part in ("", ".", "..") for part in rel.split("/")):
        return "the path has an empty, `.` or `..` segment"
    return None


def validate_sarif_entries(value: Any) -> None:
    """`scanners.external.sarif`: a list of {tool, file} mappings. Raises ValueError; the
    paths themselves are checked at scan time, where a refusal is a note."""
    from unvarnish.engagement import TOOL_NAME_RE  # import cycle

    where = "scanners.external.sarif"
    if not isinstance(value, list):
        raise ValueError(f"{where} must be a list of {{tool, file}} entries")
    for i, entry in enumerate(value):
        if not isinstance(entry, dict) or set(entry) != {"tool", "file"}:
            raise ValueError(f"{where}[{i}] must have exactly the keys tool and file")
        tool, rel = entry["tool"], entry["file"]
        if not isinstance(tool, str) or not TOOL_NAME_RE.fullmatch(tool):
            raise ValueError(f"{where}[{i}].tool must be a tool name")
        if not isinstance(rel, str) or not rel.strip() or len(rel) > 1024:
            raise ValueError(f"{where}[{i}].file must be a path relative to the engagement "
                             "folder")


EFFORT_KEYS = ("rule", "suppression")  # the bands `scanners.external.effort` may set


def validate_external_effort(value: Any) -> None:
    """`scanners.external.effort`: bands for `rule` and `suppression` only, so a typo fails
    the configuration as it does for a built-in scanner (whose bands are already checked)."""
    if isinstance(value, dict):
        for key in value:
            if key not in EFFORT_KEYS:
                raise ValueError(f"scanners.external.effort: unknown rule {key!r}; rules: "
                                 + ", ".join(EFFORT_KEYS))


def configured_files(options: dict, tool: str) -> list[str]:
    """The `file` strings `scanners.external.sarif` lists for `tool`, each once."""
    entries = options.get("sarif") if isinstance(options, dict) else None
    out: list[str] = []
    for entry in entries if isinstance(entries, list) else []:
        if (isinstance(entry, dict) and entry.get("tool") == tool
                and isinstance(entry.get("file"), str) and entry["file"] not in out):
            out.append(entry["file"])
    return out


# --- reading files without following links -------------------------------------------------

class Refused(Exception):
    """A file the importer will not read: `placeholder` is what the inputs digest records,
    `reason` what a note or error line says."""

    def __init__(self, placeholder: str, reason: str) -> None:
        super().__init__(reason)
        self.placeholder = placeholder
        self.reason = reason


MISSING = ("missing", "not found")
NOT_A_FILE = ("not-a-file", "not a regular file")
SYMLINK = ("symlink", "a symbolic link, which is not followed")
UNREADABLE = ("unreadable", "unreadable")


def _check_stat(st: os.stat_result) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise Refused(*SYMLINK)
    if not stat.S_ISREG(st.st_mode):
        raise Refused(*NOT_A_FILE)


def _open_error(exc: OSError) -> Refused:
    if isinstance(exc, FileNotFoundError) or exc.errno == errno.ENOTDIR:
        return Refused(*MISSING)
    if exc.errno == errno.ELOOP:
        return Refused(*SYMLINK)
    return Refused(*UNREADABLE)


def _checked_fd(fd: int) -> tuple[int, os.stat_result]:
    try:
        st = os.fstat(fd)
        _check_stat(st)
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _open_regular(path: Path) -> tuple[int, os.stat_result]:
    """An open descriptor on a regular file that is not a link, and its stat. A FIFO is
    refused before it is opened, and opened without blocking if it appears in between."""
    try:
        _check_stat(os.lstat(path))
        fd = _os_open(path, _FILE_FLAGS)
    except OSError as exc:
        raise _open_error(exc) from exc
    return _checked_fd(fd)


def _open_config(root: Path, rel: str) -> tuple[int, os.stat_result]:
    """`rel` opened from the engagement folder one component at a time, none followed: a
    link anywhere on the way, a directory or a device is refused."""
    parts = rel.split("/")
    if os.open not in os.supports_dir_fd or not _NOFOLLOW:  # not POSIX: checked, then opened
        path = root
        for part in parts:
            path = path / part
            try:
                st = os.lstat(path)
            except OSError as exc:
                raise _open_error(exc) from exc
            if stat.S_ISLNK(st.st_mode):
                raise Refused(*SYMLINK)
        return _open_regular(path)
    try:
        dfd = _os_open(root, _DIR_FLAGS)
    except OSError as exc:
        raise _open_error(exc) from exc
    try:
        for part in parts[:-1]:
            st = os.stat(part, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise Refused(*SYMLINK)
            if not stat.S_ISDIR(st.st_mode):
                raise Refused(*MISSING)
            nfd = _os_open(part, _DIR_FLAGS | _NOFOLLOW, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        _check_stat(os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False))
        fd = _os_open(parts[-1], _FILE_FLAGS, dir_fd=dfd)
    except OSError as exc:
        raise _open_error(exc) from exc
    finally:
        os.close(dfd)
    return _checked_fd(fd)


def _over_cap(size: int) -> Refused:
    return Refused(f"over-cap:{size}", "larger than the 32 MiB cap")


def _read_fd(fd: int, st: os.stat_result, cap: int) -> bytes:
    """At most `cap` bytes; more is refused, whatever the stat said."""
    try:
        if st.st_size > cap:
            raise _over_cap(st.st_size)
        chunks: list[bytes] = []
        got = 0
        while got <= cap:
            chunk = os.read(fd, min(1 << 20, cap + 1 - got))
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
        if got > cap:
            raise _over_cap(got)
        return b"".join(chunks)
    except OSError as exc:
        raise Refused(*UNREADABLE) from exc
    finally:
        os.close(fd)


def read_regular(path: Path, cap: int | None = None) -> bytes:
    fd, st = _open_regular(path)
    return _read_fd(fd, st, MAX_FILE_BYTES if cap is None else cap)


def read_config_file(root: Path, rel: str) -> bytes:
    fd, st = _open_config(root, rel)
    return _read_fd(fd, st, MAX_FILE_BYTES)


def stored_files(folder: Path) -> list[Path]:
    """Every results file in a folder: a regular file, not a link, with a stored name;
    sorted. Nothing when the folder is missing or is not a real folder."""
    try:
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return []
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    out = []
    for name in names:
        if not STORED_RE.fullmatch(name):
            continue
        try:
            if stat.S_ISREG(os.lstat(folder / name).st_mode):
                out.append(folder / name)
        except OSError:
            continue
    return out


def _results_files(folder: Path) -> tuple[list[Path], int]:
    """The files the digest and the importer read from a folder, the first MAX_FILES, and how
    many more there are."""
    files = stored_files(folder)
    return files[:MAX_FILES], max(0, len(files) - MAX_FILES)


def _write_atomic(target: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _real_dir(path: Path) -> bool:
    """Whether `path` is a folder and not a link to one; creates it (and its parent) when
    missing. False for anything else in its place."""
    for p in (path.parent, path):
        try:
            if not stat.S_ISDIR(os.lstat(p).st_mode):
                return False
        except FileNotFoundError:
            try:
                p.mkdir()
            except OSError:
                return False
        except OSError:
            return False
    return True


# --- the inputs digest ---------------------------------------------------------------------

def _digest_open(opener: Callable[[], tuple[int, os.stat_result]], budget: list[int]) -> str:
    try:
        fd, st = opener()
    except Refused as r:
        return r.placeholder
    except (OSError, ValueError, MemoryError):
        return UNREADABLE[0]
    if st.st_size > MAX_FILE_BYTES:
        os.close(fd)
        return f"over-cap:{st.st_size}"
    if st.st_size > budget[0]:
        os.close(fd)
        return f"stat:{st.st_size}:{st.st_mtime_ns}"
    try:
        data = _read_fd(fd, st, MAX_FILE_BYTES)
    except Refused as r:
        return r.placeholder
    except (OSError, ValueError, MemoryError):
        return UNREADABLE[0]
    budget[0] -= len(data)
    return _sha(data)


def external_inputs_digest(engagement_root: Path, paths: ToolPaths, tool: str,
                           options: dict) -> str:
    """What the import reads, for the scan phase's inputs hash: every configured file's
    bytes (read in place) and every stored copy. Never raises: a file it cannot read is a
    placeholder (`missing`, `not-a-file`, `symlink`, `unreadable`, `over-cap:<size>`), and past
    DIGEST_BUDGET bytes a file counts by its size and modification time."""
    try:
        h = hashlib.sha256()
        budget = [DIGEST_BUDGET]
        for rel in configured_files(options, tool):
            h.update(b"config:" + _enc(rel) + b"=")
            if config_path_problem(rel):
                h.update(b"refused;")
                continue
            h.update(_digest_open(lambda rel=rel: _open_config(engagement_root, rel),
                                  budget).encode() + b";")
        for folder in (paths.results_added, paths.results_config):
            files, more = _results_files(folder)
            h.update(f"[{folder.name}]".encode())
            for f in files:
                h.update(f.name.encode() + b"="
                         + _digest_open(lambda f=f: _open_regular(f), budget).encode() + b";")
            h.update(f"more:{more};".encode())
        return h.hexdigest()
    except Exception:  # pragma: no cover - a last guard: the freshness check must not fail
        return "external:unreadable"


# --- add-results ---------------------------------------------------------------------------

class AddResultsError(Exception):
    """One line for `add-results` to print; it names no absolute path."""


@dataclass
class StoredFile:
    name: str
    origin: str  # "added" or "config"
    configured: str | None = None


def list_results(paths: ToolPaths, options: dict, tool: str) -> list[StoredFile]:
    by_mirror = {mirror_name(rel): rel for rel in configured_files(options, tool)}
    out = [StoredFile(p.name, "added") for p in stored_files(paths.results_added)]
    out += [StoredFile(p.name, "config", by_mirror.get(p.name))
            for p in stored_files(paths.results_config)]
    return out


def add_result(paths: ToolPaths, source: Path, *, name: str | None = None,
               replace: bool = False) -> tuple[str, str]:
    """Copy a SARIF file into `results/added/`: (stored name, "added" | "replaced" |
    "unchanged"). The file is checked like one the scan reads, then validated as SARIF 2.1.0;
    different bytes under a stored name need `replace`."""
    shown = clean(source.name, NAME_CHARS) or "the file"
    try:
        data = read_regular(source)
    except Refused as r:
        raise AddResultsError(f"{shown}: {r.reason}") from None
    try:
        load_sarif(data)
    except SarifError as exc:
        raise AddResultsError(f"{shown}: {clean(str(exc), NOTE_CHARS)}") from None
    stored = stored_name(name if name is not None else source.name)
    if stored is None:
        what = "--as" if name is not None else "the file name"
        raise AddResultsError(f"{what} leaves no usable name once reduced to a-z, 0-9, ., _ "
                              "and -; pick one with --as NAME")
    folder = paths.results_added
    if not _real_dir(folder):
        raise AddResultsError("the tool's results/added folder is not a plain folder")
    target = folder / stored
    existing = {p.name for p in stored_files(folder)}
    status = "added"
    if stored in existing or os.path.lexists(target):
        try:
            same = _sha(read_regular(target)) == _sha(data)
        except Refused:
            same = False
        if same:
            return stored, "unchanged"
        if not replace:
            raise AddResultsError(f"a different results file is already stored as {stored}; "
                                  "pass --replace to overwrite it, or --as NAME to keep both")
        status = "replaced"
        try:
            if not stat.S_ISREG(os.lstat(target).st_mode):
                target.unlink()
        except OSError:
            raise AddResultsError(f"{stored} in the tool's results/added folder is not a "
                                  "file and cannot be replaced; move it away first") from None
    elif len(existing) >= MAX_FILES:
        raise AddResultsError(f"the tool already holds {MAX_FILES} added results files, the "
                              "most a scan reads; remove one first (--list, --remove)")
    try:
        _write_atomic(target, data)
    except OSError as exc:
        raise AddResultsError(f"cannot store {stored}: {clean(exc.strerror, 80)}") from None
    return stored, status


def remove_result(paths: ToolPaths, name: str) -> bool:
    """Delete the added results file named exactly `name`, matched against the listing only.
    False when no listed file has that name."""
    for p in stored_files(paths.results_added):
        if p.name == name:
            try:
                p.unlink()
            except OSError as exc:
                raise AddResultsError(
                    f"cannot remove {name}: {clean(exc.strerror, 80)}") from None
            return True
    return False


# --- parsing -------------------------------------------------------------------------------

class SarifError(ValueError):
    """Why a file is not a readable SARIF 2.1.0 log; fixed text and charset-limited values."""


def _int(text: str) -> int:
    if len(text) > 20:
        raise ValueError("a number too long to read")
    return int(text)


def _constant(name: str) -> float:
    raise ValueError(f"{name} is not allowed")


def load_sarif(data: bytes) -> dict:
    """A SARIF 2.1.0 log as a dict with a `runs` list; SarifError for anything else, never
    another exception."""
    if len(data) > MAX_FILE_BYTES:
        raise SarifError("larger than the 32 MiB cap")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SarifError("not UTF-8 text") from None
    try:
        doc = json.loads(text, parse_int=_int, parse_constant=_constant)
    except RecursionError:
        raise SarifError("nested too deeply to read") from None
    except MemoryError:
        raise SarifError("too large to read") from None
    except json.JSONDecodeError as exc:
        raise SarifError(f"not valid JSON ({exc.msg} at line {exc.lineno}, column "
                         f"{exc.colno})") from None
    except ValueError as exc:
        raise SarifError(f"not valid JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise SarifError("not a SARIF log: the top level is not an object")
    version = doc.get("version")
    if version != "2.1.0":
        shown = _version(version) or "with no version"
        raise SarifError(f"SARIF {shown} is not supported; only SARIF 2.1.0 is")
    if not isinstance(doc.get("runs"), list):
        raise SarifError("no list of runs")
    return doc


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value: object) -> object:
    """A SARIF message or multiformat string's text."""
    return _dict(value).get("text")


def _rule_at(component: dict | None, index: object) -> dict | None:
    if component is None or not _is_int(index):
        return None
    rules = _list(component.get("rules"))
    if 0 <= index < min(len(rules), MAX_RULES) and isinstance(rules[index], dict):
        return rules[index]
    return None


class _Rules:
    """A run's rules, under the driver or a tool extension (CodeQL keeps them in its query
    packs), found by a result's rule reference, its rule index or its rule id."""

    def __init__(self, tool: dict) -> None:
        self.driver = _dict(tool.get("driver"))
        self.extensions = [e if isinstance(e, dict) else {}
                           for e in _list(tool.get("extensions"))[:MAX_EXTENSIONS]]
        self._by_id: dict[str, dict] | None = None

    def _component(self, ref: object) -> dict | None:
        if ref is None:
            return self.driver
        ref = _dict(ref)
        index = ref.get("index")
        if _is_int(index):
            return self.extensions[index] if 0 <= index < len(self.extensions) else None
        name = ref.get("name")
        if isinstance(name, str):
            return next((c for c in (self.driver, *self.extensions) if c.get("name") == name),
                        None)
        return None

    def by_id(self) -> dict[str, dict]:
        if self._by_id is None:
            self._by_id = {}
            for comp in (self.driver, *self.extensions):
                for rule in _list(comp.get("rules"))[:MAX_RULES]:
                    if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                        self._by_id.setdefault(rule["id"], rule)
        return self._by_id

    def lookup(self, res: dict) -> tuple[dict, str]:
        """The result's rule (empty when not found) and its rule id ("" when none)."""
        ref = _dict(res.get("rule"))
        rid = res.get("ruleId") if isinstance(res.get("ruleId"), str) else ref.get("id")
        rid = rid if isinstance(rid, str) else None
        rule = None
        if "index" in ref:
            rule = _rule_at(self._component(ref.get("toolComponent")), ref.get("index"))
        if rule is None:
            rule = _rule_at(self.driver, res.get("ruleIndex"))
        if rule is not None and rid is not None and rule.get("id") not in (None, rid):
            rule = None  # an index that points at another rule: trust the id
        if rule is None and rid is not None:
            rule = self.by_id().get(rid)
        if rid is None and rule is not None and isinstance(rule.get("id"), str):
            rid = rule["id"]
        return rule or {}, rid or ""


def _score(props: object) -> float | None:
    value = _dict(props).get("security-severity")
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        score = float(value)
    elif isinstance(value, str):
        try:
            score = float(value.strip()[:32])
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(score):
        return None
    score = min(10.0, max(0.0, score))
    return score if score > 0 else None


def severity_of(res: dict, rule: dict) -> Severity:
    """From a finite security-severity (the result's, then the rule's), clamped to 0-10: 9 and
    up critical, 7 high, 4 medium, above 0 low. Otherwise from the level (the result's, then
    the rule's default; SARIF's own default is warning): error high, warning medium, note and
    none low."""
    score = _score(res.get("properties"))
    if score is None:
        score = _score(rule.get("properties"))
    if score is not None:
        return (Severity.critical if score >= 9 else Severity.high if score >= 7
                else Severity.medium if score >= 4 else Severity.low)
    level = res.get("level")
    if not (isinstance(level, str) and level in LEVELS):
        level = _dict(rule.get("defaultConfiguration")).get("level")
    return LEVELS.get(level, Severity.medium) if isinstance(level, str) else Severity.medium


def _tags(props: object) -> list[str]:
    return [t for t in _list(_dict(props).get("tags"))[:50] if isinstance(t, str)]


def cwe_of(res: dict, rule: dict) -> list[str]:
    """CWE ids from tags that name a CWE ("external/cwe/cwe-079") and from relationships to
    the CWE taxonomy; a bare number in a tag is never one."""
    ids: set[str] = set()
    for tag in _tags(rule.get("properties")) + _tags(res.get("properties")):
        if "cwe" in tag.lower():
            ids.update(normalise_cwe(tag[:200]))
    for rel in _list(rule.get("relationships"))[:50]:
        target = _dict(_dict(rel).get("target"))
        comp = _dict(target.get("toolComponent")).get("name")
        if isinstance(comp, str) and comp.lower() == "cwe":
            if (one := parse_cwe(target.get("id"))) is not None:
                ids.add(one)
    return normalise_cwe(sorted(ids))[:MAX_SAST_CWE]


def _category(rule: dict) -> Category:
    for tag in _tags(rule.get("properties")):
        if (cat := CATEGORY_TAGS.get(tag.lower())) is not None:
            return cat
    return Category.security


def run_date(run: dict) -> str | None:
    """The run's start time (or end time) from its first invocation, when it is a strict
    ISO 8601 date-time with a zone: as UTC, to the second."""
    inv = _dict(next(iter(_list(run.get("invocations"))), None))
    for key in ("startTimeUtc", "endTimeUtc"):
        value = inv.get(key)
        if not isinstance(value, str) or len(value) > 40:
            continue
        m = ISO_RE.fullmatch(value)
        if m is None:
            continue
        frac = f".{m.group(2)[:6]}" if m.group(2) else ""
        zone = "+00:00" if m.group(3) == "Z" else m.group(3)
        try:
            when = datetime.fromisoformat(m.group(1) + frac + zone)
            # A valid offset can still carry the instant past datetime's range in UTC.
            return when.astimezone(UTC).isoformat(timespec="seconds")
        except (ValueError, OverflowError):
            continue
    return None


def _line(value: object) -> int | None:
    return value if _is_int(value) and 1 <= value <= MAX_LINE else None


class _Census:
    """Which census path a SARIF location names, if any. Census membership is the only
    check: the filesystem is never touched through a SARIF path."""

    def __init__(self, census: Census) -> None:
        self.paths = {r.path for r in census.files}
        self.skipped = {r.path for r in census.files
                        if r.excluded or r.classification in (Classification.binary,
                                                              Classification.vendored)}

    def resolve(self, uri: object) -> str | None:
        if not isinstance(uri, str) or not uri or len(uri) > PRE_CAP:
            return None
        text = uri
        m = SCHEME_RE.match(text)
        if m:
            if len(m.group(1)) == 1 or m.group(1).lower() != "file":
                return None  # another scheme, or a drive letter
            text = text[m.end():]
            if text.startswith("//"):
                host, _, rest = text[2:].partition("/")
                if host not in ("", "localhost"):
                    return None
                text = "/" + rest
        if "?" in text or "#" in text:
            return None
        try:
            text = unquote(text, errors="strict")  # percent-decoded once
        except UnicodeDecodeError:
            return None
        if CONTROL_RE.search(text) or SURROGATE_RE.search(text) or "\\" in text:
            return None
        absolute = text.startswith("/")
        parts = (text[1:] if absolute else text).split("/")
        if any(p in ("", ".", "..") for p in parts):
            return None
        if absolute and re.match(r"[A-Za-z]:$", parts[0]):
            parts = parts[1:]
        # The path itself, else the longest census path it ends with (an absolute path, or
        # one relative to a folder above the tool).
        for i in range(len(parts)):
            candidate = "/".join(parts[i:])
            if candidate in self.paths:
                return candidate
        return None


@dataclass
class _Hit:
    producer_raw: str
    producer: str
    version: str | None
    rule_raw: str
    rule: str
    rule_name: str
    severity: Severity
    category: Category
    cwe: list[str]
    path: str
    line_start: int | None
    line_end: int | None
    message: str
    suppressed: bool = False
    justification: str = ""
    past_end: bool = False  # the line is past the end of our copy (UNVAR-238)


def _suppression(res: dict) -> tuple[bool, str]:
    """Whether the client's scan suppressed the result: a suppression whose status is absent
    or `accepted` (`underReview` and `rejected` do not count), and its justification."""
    for sup in _list(res.get("suppressions"))[:20]:
        sup = _dict(sup)
        if "status" not in sup or sup.get("status") == "accepted":
            return True, clean(sup.get("justification"), NOTE_CHARS)
    return False, ""


def _location(res: dict, run: dict, census: _Census) -> tuple[str | None, int | None,
                                                              int | None]:
    loc = _dict(next(iter(_list(res.get("locations"))), None))
    phys = _dict(loc.get("physicalLocation"))
    art = _dict(phys.get("artifactLocation"))
    uri = art.get("uri")
    if not isinstance(uri, str) and _is_int(art.get("index")):
        artifacts = _list(run.get("artifacts"))
        if 0 <= art["index"] < len(artifacts):
            uri = _dict(_dict(artifacts[art["index"]]).get("location")).get("uri")
    path = census.resolve(uri)
    if path is None:
        return None, None, None
    region = _dict(phys.get("region"))
    start, end = _line(region.get("startLine")), _line(region.get("endLine"))
    if start is None:
        end = None
    elif end is None or end < start:
        end = start
    return path, start, end


def _read_run(run: dict, rec: ImportedSarif, census: _Census, budget: list[int],
              past_end_of: Callable[[str, int], bool]) -> list[_Hit]:
    tool = _dict(run.get("tool"))
    rules = _Rules(tool)
    driver = rules.driver
    producer_raw = driver.get("name") if isinstance(driver.get("name"), str) else ""
    rec.producer = limited(producer_raw, PRODUCER_DROP)
    rec.version = _version(driver.get("semanticVersion")) or _version(driver.get("version"))
    rec.run_date = run_date(run)
    hits: list[_Hit] = []
    for res in _list(run.get("results")):
        if budget[0] <= 0:
            rec.over_cap += 1
            continue
        budget[0] -= 1
        if not isinstance(res, dict):
            continue
        if isinstance(res.get("kind"), str) and res["kind"] in SKIPPED_KINDS:
            rec.skipped += 1
            continue
        path, start, end = _location(res, run, census)
        if path is None:
            rec.outside_source += 1
            continue
        if path in census.skipped:
            rec.excluded += 1
            continue
        rule, rule_raw = rules.lookup(res)
        message = _text(res.get("message"))
        if not isinstance(message, str) or not message.strip():
            message = _text(rule.get("shortDescription"))
        name = _text(rule.get("shortDescription"))
        if not isinstance(name, str) or not name.strip():
            name = rule.get("name")
        suppressed, why = _suppression(res)
        past_end = start is not None and past_end_of(path, start)
        hits.append(_Hit(
            producer_raw=producer_raw, producer=rec.producer, version=rec.version,
            rule_raw=rule_raw, rule=limited(rule_raw, RULE_DROP), rule_name=clean(name,
                                                                                 NAME_CHARS),
            severity=severity_of(res, rule), category=_category(rule), cwe=cwe_of(res, rule),
            path=path, line_start=start, line_end=end,
            message=clean(message, MESSAGE_CHARS).rstrip(".") or "no message",
            suppressed=suppressed, justification=why, past_end=past_end))
        rec.kept += 1
        rec.past_end += int(past_end)
        rec.suppressed += int(suppressed)
    return hits


# --- findings ------------------------------------------------------------------------------

IMPACT = ("Each place matches a rule of a scanner the client already runs; the evidence "
          "notes carry that scanner's own message for each place. Unvarnish imported the "
          "results as reported and did not rerun or re-check that scanner.")
REMEDIATION = ("Fix each place as the producing scanner's rule describes, rerun that scanner "
               "and import its new results. Close a false positive in that scanner's own "
               "configuration, with the reason, or dismiss it here in triage.")
SUPPRESSION_IMPACT = ("A suppression can silence a real flaw for everyone who relies on the "
                      "client's own scans.")
SUPPRESSION_REMEDIATION = ("Review every entry. Each should name a confirmed false positive "
                           "and the reason; fix and remove entries that hide real issues.")


def group_key(producer_raw: str, rule_raw: str) -> str:
    """The group tag's key: a hash of the exact producer and rule id, so two rules whose
    shown names reduce alike never share a group."""
    return _sha(_enc(f"{producer_raw}\x00{rule_raw}"))[:16]


class _Excerpts:
    """Lines of our own copy of the source, read once per file within the scan byte cap;
    the SARIF file's own snippets are never used."""

    def __init__(self, ctx: ScanContext) -> None:
        self.root = ctx.source_root
        self.sizes = {r.path: r.bytes for r in ctx.census.files}
        self.census_lines = {r.path: r.lines for r in ctx.census.files}
        self.cache: dict[str, list[str] | None] = {}
        self.raw_lines: dict[str, int | None] = {}

    def past_end(self, path: str, line: int) -> bool:
        """Whether `line` is past the end of our copy of the file (UNVAR-238). A SARIF result
        cites a line of the file on disk (`cites_raw_file`): a plain file's census lines are
        that count, but a notebook's or an n8n export's are its view's, so those files are
        counted as they are on disk. A workbook's raw lines are never placed (its evidence
        loses the line), so it is not judged, nor is a file that cannot be read."""
        if is_workbook(path):
            return False
        if is_notebook(path) or is_workflow_name(path):
            if path not in self.raw_lines:
                try:
                    self.raw_lines[path] = count_lines_in_file(self.root / path)
                except OSError:
                    self.raw_lines[path] = None
            count = self.raw_lines[path]
        else:
            count = self.census_lines.get(path)
        return count is not None and line > count

    def line(self, path: str, line: int | None) -> str | None:
        if line is None:
            return None
        if path not in self.cache:
            lines = None
            if self.sizes.get(path, MAX_SCAN_BYTES + 1) <= MAX_SCAN_BYTES:
                try:
                    lines = read_file_text(self.root / path).split("\n")
                except OSError:
                    lines = None
            self.cache[path] = lines
        lines = self.cache[path]
        if lines is None or line > len(lines):
            return None
        return safe_excerpt(lines[line - 1].strip())[:EXCERPT_CHARS] or None


def _effort(ctx: ScanContext, rule: str, band: Effort, why: str) -> dict[str, Any]:
    override = (ctx.options.get("effort") or {}).get(rule)
    if override:
        band = Effort(override)
        why = f"{why}; band set by scanners.{NAME}.effort.{rule}"
    return {"effort": band, "effort_note": f"{why} (imported results, {NAME}.{rule})"}


def _places(items: list[_Hit]) -> list[_Hit]:
    """One hit per place (file and first line), an unsuppressed one first."""
    places: dict[tuple[str, int | None], _Hit] = {}
    for h in sorted(items, key=lambda h: (h.path, h.line_start or 0, h.suppressed)):
        places.setdefault((h.path, h.line_start), h)
    return list(places.values())


def _evidence(hits: list[_Hit], key: str, excerpts: _Excerpts, max_evidence: int,
              suppression: bool = False) -> list[Evidence]:
    out = []
    for h in hits[:max_evidence]:
        if suppression:
            note = f"suppressed rule `{h.rule}`" + (f": {plain_text(h.justification)}"
                                                     if h.justification else "")
        else:
            note = plain_text(h.message)
            if h.suppressed:
                note += "; suppressed in the client's results" + (
                    f": {plain_text(h.justification)}" if h.justification else "")
        if h.past_end:
            note += "; the line is past the end of our copy"
        out.append(Evidence(path=h.path, line_start=h.line_start, line_end=h.line_end,
                            excerpt=excerpts.line(h.path, h.line_start), fingerprint=key,
                            note=note))
    return out


def _rule_finding(ctx: ScanContext, items: list[_Hit], excerpts: _Excerpts,
                  max_evidence: int) -> Finding:
    first = items[0]
    key = group_key(first.producer_raw, first.rule_raw)
    hits = _places(items)
    n = len(hits)
    files = len({h.path for h in hits})
    severity = min((h.severity for h in items), key=SEVERITY_ORDER.__getitem__)
    version = f" `{first.version}`" if first.version else ""
    name = next((h.rule_name for h in items if h.rule_name), "")
    named = f" ({plain_text(name)})" if name and name != first.rule_raw else ""
    message = plain_text(hits[0].message)
    more = f", and {plural(n - 1, 'more result')}" if n > 1 else ""
    shown = f" Showing the first {max_evidence} of {n}." if n > max_evidence else ""
    suppressed = sum(1 for h in hits if h.suppressed)
    supp = (f" {plural(suppressed, 'place')} of these {is_are(suppressed)} marked suppressed "
            "in the client's results; Unvarnish reports them anyway." if suppressed else "")
    cwe = next((h.cwe for h in items if h.cwe), [])
    tags = [f"group:{key}", "sarif", f"producer:{first.producer}"]
    if first.version:
        tags.append(f"producer-version:{first.version}")
    tags.append(f"count:{n}")
    return Finding(
        tool=ctx.tool, category=first.category, severity=severity,
        title=f"Imported scanner result: `{first.producer}` rule `{first.rule}`",
        summary=(f"`{first.producer}`{version} reported rule `{first.rule}`{named} at "
                 f"{plural(n, 'place')} in {plural(files, 'file')}: {message}{more}."
                 f"{shown}{supp}"),
        impact=IMPACT, remediation=REMEDIATION,
        evidence=_evidence(hits, key, excerpts, max_evidence), source=Source.scanner,
        scanner=NAME, tags=tags, cwe=cwe,
        **_effort(ctx, "rule", DEFAULT_BAND, "fix each place the imported rule flags"),
    )


def _suppression_finding(ctx: ScanContext, items: list[_Hit], excerpts: _Excerpts,
                         max_evidence: int) -> Finding:
    first = items[0]
    key = group_key(first.producer_raw, "\x00suppression")
    hits = _places(items)
    n = len(hits)
    shown = f" Showing the first {max_evidence} of {n}." if n > max_evidence else ""
    return Finding(
        tool=ctx.tool, category=Category.security, severity=Severity.low,
        title=f"Suppressions in `{first.producer}`'s imported results",
        summary=(f"The client's `{first.producer}` results mark {plural(n, 'place')} as "
                 "suppressed (a suppression accepted, or with no status). Unvarnish reports "
                 f"each anyway, in its rule's finding, so a flaw a suppression hides stays "
                 f"visible.{shown}"),
        impact=SUPPRESSION_IMPACT, remediation=SUPPRESSION_REMEDIATION,
        evidence=_evidence(hits, key, excerpts, max_evidence, suppression=True),
        source=Source.scanner, scanner=NAME,
        tags=[f"group:{key}", "sarif", "suppression", f"producer:{first.producer}",
              f"count:{n}"],
        **_effort(ctx, "suppression", Effort.S, "review each suppression entry"),
    )


# --- the import ----------------------------------------------------------------------------

@dataclass
class ImportOutcome:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    imports: list[ImportedSarif] = field(default_factory=list)


def _label(rec: ImportedSarif) -> str:
    label = code_span(rec.file)
    if rec.configured is not None:
        label += f" (from {span(rec.configured, NOTE_CHARS)})"
    return label


def past_end_text(count: int) -> str:
    """The sentence for results that cite a line past the end of our copy (UNVAR-238)."""
    return (f"{plural(count, 'result')} {'cites' if count == 1 else 'cite'} a line past the "
            "end of our copy; the scan may be from another revision")


def _drop_note(rec: ImportedSarif) -> str | None:
    parts = []
    if rec.excluded:
        parts.append(plural(rec.excluded, "result") + (
            " in a file the census excludes" if rec.excluded == 1
            else " in files the census excludes"))
    if rec.outside_source:
        parts.append(f"{plural(rec.outside_source, 'result')} outside the source")
    if rec.over_cap:
        parts.append(f"{plural(rec.over_cap, 'result')} over the cap of {MAX_RESULTS:,} "
                     "per file")
    if not parts:
        return None
    listed = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
    total = rec.excluded + rec.outside_source + rec.over_cap
    return (f"external: {_label(rec)} ({code_span(rec.producer or 'unknown')}): {listed} "
            f"{'was' if total == 1 else 'were'} not imported.")


def mirror_config(engagement_root: Path, paths: ToolPaths, tool: str, options: dict
                  ) -> tuple[dict[str, str], list[str]]:
    """Copy each file `scanners.external.sarif` lists for `tool` into `results/config/`,
    rewriting a mirror only when its bytes differ, and delete every other mirror: a listed
    file that is gone or refused leaves no stale results. Returns mirror name -> configured
    path, and notes naming only the configured relative path."""
    wanted: dict[str, str] = {}
    notes: list[str] = []
    folder = paths.results_config
    for rel in configured_files(options, tool):
        problem = config_path_problem(rel)
        if problem == "an absolute path":  # never echoed: it names the consultant's machine
            notes.append("external: an absolute path listed in `scanners.external.sarif` for "
                         "this tool was not imported; list files relative to the engagement "
                         "folder.")
            continue
        shown = span(rel, NOTE_CHARS)
        if problem:
            notes.append(f"external: the configured file {shown} was not imported: "
                         f"{problem}.")
            continue
        try:
            data = read_config_file(engagement_root, rel)
        except Refused as r:
            notes.append(f"external: the configured file {shown} was not imported: "
                         f"{r.reason}.")
            continue
        name = mirror_name(rel)
        target = folder / name
        try:
            same = _sha(read_regular(target)) == _sha(data)
        except Refused:
            same = False
        if not same:
            if not _real_dir(folder):
                notes.append("external: the tool's results/config folder is not a plain "
                             "folder; the configured files were not imported.")
                return {}, notes
            try:
                if os.path.lexists(target) and not stat.S_ISREG(os.lstat(target).st_mode):
                    target.unlink()
                _write_atomic(target, data)
            except OSError:
                notes.append(f"external: the configured file {shown} could not be copied "
                             "into the tool folder.")
                continue
        wanted[name] = rel
    try:
        if stat.S_ISDIR(os.lstat(folder).st_mode):
            for entry in os.listdir(folder):
                p = folder / entry
                if entry not in wanted and not stat.S_ISDIR(os.lstat(p).st_mode):
                    p.unlink()
    except OSError:
        pass
    return wanted, notes


def import_results(ctx: ScanContext, paths: ToolPaths, configured: dict[str, str]
                   ) -> ImportOutcome:
    """Every results file of the tool's two folders as findings, one per producer and rule,
    one more per producer for its suppressions; a file that cannot be read is a note."""
    out = ImportOutcome()
    census = _Census(ctx.census)
    excerpts = _Excerpts(ctx)
    hits: list[_Hit] = []
    for origin, folder in (("added", paths.results_added), ("config", paths.results_config)):
        files, more = _results_files(folder)
        if more:
            out.notes.append(f"external: {plural(more, 'more results file')} in "
                             f"`results/{origin}` {'was' if more == 1 else 'were'} not read; "
                             f"a scan reads the first {MAX_FILES}.")
        for path in files:
            rec = ImportedSarif(file=path.name, origin=origin,  # type: ignore[arg-type]
                                configured=configured.get(path.name) if origin == "config"
                                else None)
            try:
                doc = load_sarif(read_regular(path))
            except (Refused, SarifError) as exc:
                rec.error = clean(exc.reason if isinstance(exc, Refused) else str(exc),
                                  NOTE_CHARS)
                out.imports.append(rec)
                out.notes.append(f"external: {_label(rec)} was not imported: "
                                 f"{plain_text(rec.error)}.")
                continue
            # One file's unexpected error is that file's note: it never drops the other
            # files' findings (AC7). Nothing from the file is kept unless all of it reads.
            file_hits: list[_Hit] = []
            file_imports: list[ImportedSarif] = []
            file_notes: list[str] = []
            try:
                runs = doc["runs"]
                if len(runs) > MAX_RUNS:
                    file_notes.append(f"external: {_label(rec)}: only the first {MAX_RUNS} "
                                      f"of its {len(runs)} runs were read.")
                budget = [MAX_RESULTS]
                for run in runs[:MAX_RUNS]:
                    if not isinstance(run, dict):
                        continue
                    run_rec = rec.model_copy()
                    file_hits.extend(_read_run(run, run_rec, census, budget,
                                               excerpts.past_end))
                    file_imports.append(run_rec)
                    if (note := _drop_note(run_rec)) is not None:
                        file_notes.append(note)
                    if run_rec.past_end:
                        file_notes.append(f"external: {_label(rec)} "
                                          f"({code_span(run_rec.producer or 'unknown')}): "
                                          f"{past_end_text(run_rec.past_end)}.")
            except Exception as exc:  # noqa: BLE001 - per-file guard; type name only
                rec.error = f"it could not be read ({type(exc).__name__})"
                out.imports.append(rec)
                out.notes.append(f"external: {_label(rec)} was not imported: "
                                 f"{plain_text(rec.error)}.")
                continue
            hits.extend(file_hits)
            out.imports.extend(file_imports or [rec])
            out.notes.extend(file_notes)
    max_evidence = max(1, int(ctx.options.get("max_evidence", 25)))
    by_rule: dict[tuple[str, str], list[_Hit]] = {}
    by_producer: dict[str, list[_Hit]] = {}
    for h in hits:
        by_rule.setdefault((h.producer_raw, h.rule_raw), []).append(h)
        if h.suppressed:
            by_producer.setdefault(h.producer_raw, []).append(h)
    for items in by_rule.values():
        out.findings.append(_rule_finding(ctx, items, excerpts, max_evidence))
    for items in by_producer.values():
        out.findings.append(_suppression_finding(ctx, items, excerpts, max_evidence))
    return out


def run_import(ctx: ScanContext, paths: ToolPaths) -> ImportOutcome:
    """The scan phase's step: mirror the configured files, then import both folders."""
    root = ctx.engagement_root or paths.root.parent.parent
    configured, notes = mirror_config(root, paths, ctx.tool, ctx.options)
    out = import_results(ctx, paths, configured)
    out.notes[:0] = notes
    return out


def run_date_text(value: str | None) -> str:
    """A run date as findings.md shows it."""
    if not value:
        return "run date not stated"
    try:
        return datetime.fromisoformat(value).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return "run date not stated"
