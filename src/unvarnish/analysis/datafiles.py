"""Data and model files committed with the code, by header and schema names only (UNVAR-231).

The sensitive_data scanner lists every file whose suffix is a data or model format
(`languages.DATA_EXTS`), whatever its census class: a SQLite database or a pickle is classed
`binary`, a CSV under tests/ is `test`. Of each, only this is read:

- CSV and TSV: the first line, at most `MAX_LINE_BYTES`. It counts as a header only when
  every cell reads as a column name (`is_header`); otherwise only its cell count is kept. Of a
  header cell that matches the pattern set, the text is kept only when the cell is one word with
  no digit; otherwise only the matched term and its class.
- SQLite: the table names in `sqlite_master` (never its `sql` column) and each table's column
  names (`pragma_table_info`, never `dflt_value`), opened read-only and immutable, so no
  journal, WAL or lock file is written. No row is read.
- Pickles (`.pkl`, `.pickle`, `.pt`, `.joblib`): never opened.
- Everything else (Parquet, Feather, Avro, NumPy, JSON Lines, spreadsheets ...): listed only.

Files deleted from the working tree but still in git history are listed "in history" from one
metadata-only `git log` (names and statuses, no contents), never opened. Stdlib only, offline
and deterministic."""

from __future__ import annotations

import csv
import os
import re
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import quote

from unvarnish.analysis.languages import (
    DATA_EXTS,
    GENERATED_NAME_RE,
    VENDORED_DIRS,
    Classification,
    build_output_dir,
)
from unvarnish.analysis.workbooks import is_workbook
from unvarnish.render.markdown import code_span
from unvarnish.schemas.inventory import FileRecord
from unvarnish.schemas.sensitive_data import DataColumn, DataFile, DataTable
from unvarnish.util.gitcmd import GitError, git, is_git_repo
from unvarnish.util.plural import plural

# (data class, matched pattern) for each class a name matches: `Patterns.classify`.
Classify = Callable[[str], list[tuple[str, str]]]

DELIMITERS = {".csv": ",", ".tsv": "\t"}
SQLITE_SUFFIXES = {".sqlite", ".sqlite3", ".db", ".db3"}
PICKLE_SUFFIXES = {".pkl", ".pickle", ".pt", ".joblib"}
SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_LINE_BYTES = 64 * 1024  # of a CSV or TSV file, the most read for its first line
MAX_TABLES = 200  # SQLite tables kept per database
MAX_COLUMNS = 200  # columns kept per table
MAX_NAME_CHARS = 128  # a longer table or column name is counted, not kept
MAX_HISTORY_FILES = 1000  # files kept from git history
# The schema read stops after PROGRESS_LIMIT callbacks, each PROGRESS_STEPS VM instructions.
PROGRESS_STEPS = 1000
PROGRESS_LIMIT = 10_000

NO_HEADER = "no header row recognised"
EMPTY = "empty file"
NEVER_OPENED = "never opened"
NOT_READ = "contents not read"
CELLS_NOT_READ = "cells not read"  # a spreadsheet; a macro workbook's VBA is read elsewhere
NOT_SQLITE = "not a SQLite database; contents not read"
WAL_NOTE = "schema may be in the WAL, not read"
SCHEMA_UNREADABLE = "schema could not be read"
HISTORY_NOTE = "only in git history; not read"
NO_REPOSITORY = "no repository"
HISTORY_UNREADABLE = "git history not readable"
NOT_IN_HISTORY = "not in git history"
ADD_NOT_HELD = "added before the history this clone holds"

# A header cell: a name of at most three words that starts with a letter or `_`, with no run
# of three digits (an id, a year, a phone number), no `@` or `:` (an address, a time, a URL)
# and no date. Every cell of the line must pass, with no name twice.
HEADER_CELL_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_ .\-#()/]*")
DIGIT_RUN_RE = re.compile(r"\d{3}")
DATE_RE = re.compile(r"(?i)(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?[\s/-]+\d")
MAX_HEADER_CELL = 64
MAX_HEADER_WORDS = 3
# A header cell whose text may be kept: one word, no digit (`ssn`, `customer_email`).
ONE_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")


def suffix_of(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def is_data_file(path: str) -> bool:
    return suffix_of(path) in DATA_EXTS


def skipped_as_records(path: str) -> bool:
    """Whether a file is never read as text by `ask`'s grep_source or split into extract units:
    every data suffix, except a macro workbook, which those readers see as its VBA modules
    alone (UNVAR-181)."""
    return is_data_file(path) and not is_workbook(path)


def _scanned_by_name(path: str) -> bool:
    """Whether a scanner opens a file by its name, though the census has no language for it:
    `Dockerfile.prod`, `App.csproj`, a Procfile or crontab, a Prisma schema, an AI rule file,
    Firebase Security Rules."""
    from unvarnish.scanners.deployment_exposure import family_of  # import cycles
    from unvarnish.scanners.end_of_life import may_declare
    from unvarnish.scanners.firebase_rules import rules_service
    from unvarnish.scanners.hidden_text import is_mcp_config, is_rule_file
    from unvarnish.scanners.runtime import reads_by_name
    from unvarnish.scanners.sensitive_data import opens

    return bool(family_of(path) or may_declare(path) or reads_by_name(path)
                or opens(path, None) or is_rule_file(path) or is_mcp_config(path)
                or rules_service(path, {}))


def is_unread_text(rec: FileRecord) -> bool:
    """Whether a live text file is read by no phase that analyses what it says (UNVAR-280): a
    data file, whose rows are never read, or one whose format the census has no name for and
    no scanner knows by its file name. The findings document lists it under "Not analysed",
    and no document counts it as analysed. The secrets scanner still reads it, as it reads
    every text file."""
    return (not rec.excluded and rec.classification != Classification.binary
            and (skipped_as_records(rec.path) or (rec.classification == Classification.data
                                                  and not _scanned_by_name(rec.path))))


def analysed_files(records: Iterable[FileRecord]) -> list[FileRecord]:
    """The files every "files analysed" count is made of."""
    return [r for r in records if not r.excluded and r.classification != Classification.binary
            and not is_unread_text(r)]


def kind_of(path: str, classification: str | None) -> str | None:
    """csv, tsv, sqlite, pickle or other; None for a file that is not a data file. A text `.pt`
    is a page template (Chameleon, Zope), not a PyTorch file: those are binary."""
    suffix = suffix_of(path)
    if suffix not in DATA_EXTS:
        return None
    if suffix in DELIMITERS:
        return suffix[1:]
    if suffix in SQLITE_SUFFIXES:
        return "sqlite"
    if suffix in PICKLE_SUFFIXES:
        if suffix == ".pt" and classification != Classification.binary:
            return None if classification is not None else "other"
        return "pickle"
    return "other"


def _not_analysed_path(path: str) -> bool:
    """A vendored, build-output or generated path, by name alone."""
    rel = PurePosixPath(path)
    return (any(p in VENDORED_DIRS for p in rel.parts[:-1])
            or build_output_dir(rel) is not None or GENERATED_NAME_RE.search(rel.name) is not None)


# --- CSV and TSV -----------------------------------------------------------------------------

def is_header_cell(cell: str) -> bool:
    return (1 <= len(cell) <= MAX_HEADER_CELL and HEADER_CELL_RE.fullmatch(cell) is not None
            and len(cell.split()) <= MAX_HEADER_WORDS and not DIGIT_RUN_RE.search(cell)
            and "@" not in cell and ":" not in cell and not DATE_RE.match(cell))


def is_header(cells: list[str]) -> bool:
    return bool(cells) and all(is_header_cell(c) for c in cells) \
        and len({c.lower() for c in cells}) == len(cells)


def first_line(path: Path) -> str | None:
    """A file's first line as text, BOM and line end removed; None when no line end comes in
    the first MAX_LINE_BYTES. Read as UTF-8, or as cp1252 when it is not UTF-8."""
    with path.open("rb") as fh:
        data = fh.read(MAX_LINE_BYTES)
    end = data.find(b"\n")
    if end < 0:
        if len(data) >= MAX_LINE_BYTES:
            return None
        end = len(data)
    raw = data[:end].removesuffix(b"\r").removeprefix(b"\xef\xbb\xbf")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _matches(name: str, classify: Classify, *, keep: bool,
             table: str | None = None) -> list[DataColumn]:
    return [DataColumn(data_class=key, matched=matched, name=name if keep else None,
                       table=table) for key, matched in classify(name)]


def keeps_text(cell: str) -> bool:
    """Whether a matching header cell's text is kept: one word with no digit. Otherwise only
    the matched term and its class are (the owner's ruling on UNVAR-231)."""
    return ONE_WORD_RE.fullmatch(cell) is not None and not any(c.isdigit() for c in cell)


def read_delimited(rec: DataFile, path: Path, classify: Classify) -> None:
    """Fill a CSV or TSV record from its first line."""
    if rec.bytes == 0:
        rec.columns, rec.header, rec.note = 0, False, EMPTY
        return
    line = first_line(path)
    if line is None:
        rec.header, rec.note = False, NO_HEADER
        return
    cells = [c.strip() for c in next(csv.reader([line], delimiter=DELIMITERS["." + rec.kind]),
                                     [])]
    rec.columns = len(cells)
    if not is_header(cells):
        rec.header, rec.note = False, NO_HEADER
        return
    rec.header = True
    for cell in cells:
        rec.matches += _matches(cell, classify, keep=keeps_text(cell))


# --- SQLite ----------------------------------------------------------------------------------

def _name_ok(name: object) -> bool:
    return isinstance(name, str) and 0 < len(name) <= MAX_NAME_CHARS and name.isprintable()


def read_sqlite(rec: DataFile, path: Path, classify: Classify) -> None:
    """Fill a SQLite record with its table and column names. The file is opened read-only and
    immutable (no journal, WAL or lock file), with untrusted schema functions off and a bound
    on the work; no row is read, and no SQLite error text is kept."""
    with path.open("rb") as fh:
        if fh.read(len(SQLITE_MAGIC)) != SQLITE_MAGIC:
            rec.kind, rec.note = "other", NOT_SQLITE
            return
    uri = f"file:{quote(path.resolve().as_posix())}?mode=ro&immutable=1"
    steps = 0

    def progress() -> int:
        nonlocal steps
        steps += 1
        return 1 if steps > PROGRESS_LIMIT else 0

    tables: list[DataTable] = []
    try:
        con = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        rec.note = SCHEMA_UNREADABLE
        return
    try:
        con.set_progress_handler(progress, PROGRESS_STEPS)
        con.execute("PRAGMA query_only = ON")
        con.execute("PRAGMA trusted_schema = OFF")
        names = [row[0] for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name")]
        rec.tables_total = len(names)
        for name in [n for n in names if _name_ok(n)][:MAX_TABLES]:
            table = DataTable(name=name)
            try:  # a virtual table whose module is not loaded cannot list its columns
                cols = [row[0] for row in con.execute(
                    "SELECT name FROM pragma_table_info(?)", (name,))]
            except sqlite3.Error:
                table.note = "columns not read"
                tables.append(table)
                continue
            table.columns_total = len(cols)
            table.columns = [c for c in cols if _name_ok(c)][:MAX_COLUMNS]
            tables.append(table)
    except sqlite3.Error:
        rec.tables, rec.tables_total, rec.note = [], 0, SCHEMA_UNREADABLE
        return
    finally:
        con.close()
    rec.tables = tables
    for table in tables:
        for col in table.columns:
            rec.matches += _matches(col, classify, keep=True, table=table.name)
    if path.with_name(path.name + "-wal").exists():
        rec.note = WAL_NOTE


# --- git history -------------------------------------------------------------------------------

@dataclass
class History:
    """What one metadata-only `git log` over the data suffixes says."""

    reason: str | None = None  # why there is no history: NO_REPOSITORY, HISTORY_UNREADABLE
    added: dict[str, str] = field(default_factory=dict)  # path -> the added_in text
    # Every path the log names, newest first, less those whose newest event renamed them
    # away: the file lives on under its new name.
    seen: list[str] = field(default_factory=list)


def _pathspecs() -> list[str]:
    return [f":(glob,icase)**/*{ext}" for ext in sorted(DATA_EXTS)]


def read_history(root: Path) -> History:
    """Which data files git history holds and the commit that added each. Only for a tool
    whose own root is a repository: a folder nested in another repository has none."""
    if not is_git_repo(root):
        return History(reason=NO_REPOSITORY)
    try:
        shallow = git(["rev-parse", "--is-shallow-repository"], root).strip() == "true"
        out = git(["log", "--all", "-z", "-M", "--diff-filter=ADR", "--name-status",
                   "--format=%x01%H", "--", *_pathspecs()], root)
    except (GitError, OSError):
        return History(reason=HISTORY_UNREADABLE)
    hist = History()
    latest: dict[str, str] = {}  # path -> its newest event: "A", "D", "moved" or "R"
    # Read the NUL-separated tokens in order: a commit marker (\x01 and the hash) where a
    # status may stand, then each status with its one path, or two for a rename. A path is
    # never read as a marker, whatever characters its name holds.
    tokens = out.split("\0")
    when: str | None = None
    i = 0
    while i < len(tokens):
        token = tokens[i].lstrip("\n")
        if token.startswith("\x01"):
            sha = token[1:].strip()
            when = f"at or before {sha[:12]}" if shallow else sha[:12]
            i += 1
            continue
        status = token.strip()
        if not status or when is None:
            i += 1
            continue
        if status[0] in "RC" and i + 2 < len(tokens):
            old, new = tokens[i + 1], tokens[i + 2]
            latest.setdefault(old, "moved")
            latest.setdefault(new, "R")
            hist.added.setdefault(new, when)
            i += 3
            continue
        if i + 1 < len(tokens):
            path = tokens[i + 1]
            latest.setdefault(path, status[0])
            if status[0] == "A":
                hist.added.setdefault(path, when)  # the newest add: the current content
        i += 2
    hist.seen = [p for p, event in latest.items() if event != "moved"]
    return hist


# --- the listing -------------------------------------------------------------------------------

def collect(root: Path, files: Iterable[FileRecord], classify: Classify) -> list[DataFile]:
    """Every data and model file in the tool's working tree and git history, in path order.
    Excluded, vendored and generated files are left out; files under tests/ and docs/ are
    listed with their class."""
    files = list(files)
    tree: list[DataFile] = []
    for rec in files:
        if rec.excluded or rec.classification in (Classification.vendored,
                                                  Classification.generated):
            continue
        kind = kind_of(rec.path, rec.classification)
        if kind is None:
            continue
        item = DataFile(path=rec.path, kind=kind, classification=rec.classification.value,
                        bytes=rec.bytes)
        path = root / rec.path
        try:
            inside = not path.is_symlink() and path.resolve().is_relative_to(root.resolve())
            if not inside:
                item.note = NOT_READ
            elif kind in ("csv", "tsv"):
                read_delimited(item, path, classify)
            elif kind == "sqlite":
                read_sqlite(item, path, classify)
            elif kind == "pickle":
                item.note = NEVER_OPENED
            else:
                item.note = CELLS_NOT_READ if is_workbook(rec.path) else NOT_READ
        except (OSError, csv.Error):  # a file that cannot be read is listed, not read
            item.note = NOT_READ
        tree.append(item)
    if not tree and not is_git_repo(root):
        return []
    hist = read_history(root)
    for item in tree:
        item.added_in = hist.added.get(item.path)
        if item.added_in is None:
            item.commit_unknown = hist.reason or NOT_IN_HISTORY
    known = {rec.path for rec in files}
    gone: list[DataFile] = []
    for path in hist.seen:
        if len(gone) >= MAX_HISTORY_FILES:
            break
        if path in known or _not_analysed_path(path) or os.path.lexists(root / path):
            continue
        kind = kind_of(path, None)
        if kind is None:
            continue
        gone.append(DataFile(path=path, kind=kind, location="history",
                             added_in=hist.added.get(path),
                             commit_unknown=None if path in hist.added else ADD_NOT_HELD,
                             note=NEVER_OPENED if kind == "pickle" else HISTORY_NOTE))
    return sorted(tree + gone, key=lambda d: (d.path, d.location))


# --- wording -----------------------------------------------------------------------------------

NAMES_SHOWN = 12  # matching names or terms per file in a note or a table cell
KIND_LABELS = {"csv": "CSV", "tsv": "TSV", "sqlite": "SQLite database", "pickle": "pickle"}


def size_text(n: int | None) -> str:
    if n is None:
        return "—"
    return f"{n / 1_000_000:,.1f} MB" if n >= 1_000_000 else f"{n / 1000:,.1f} KB"


def kind_label(d: DataFile) -> str:
    return KIND_LABELS.get(d.kind) or f"`{suffix_of(d.path)}` file"


def commit_text(d: DataFile) -> str:
    if d.added_in is None:
        return f"commit unknown ({d.commit_unknown or NOT_IN_HISTORY})"
    if d.added_in.startswith("at or before"):
        return f"added {d.added_in}"
    return f"added in {d.added_in}"


def match_text(m: DataColumn, labels: dict[str, str]) -> str:
    label = labels.get(m.data_class, m.data_class)
    if m.name is None:
        return f"term {code_span(m.matched)} ({label})"
    where = f" in {code_span(m.table)}" if m.table is not None else ""
    return f"{code_span(m.name)}{where} ({label})"


def names_text(d: DataFile, labels: dict[str, str]) -> str:
    """What was read from a file, in a few words: its column or table count and the names or
    terms that matched, or why nothing was read."""
    if d.location == "history" or d.kind in ("pickle", "other"):
        return d.note or NOT_READ
    items = list(dict.fromkeys(match_text(m, labels) for m in d.matches))
    shown = ", ".join(items[:NAMES_SHOWN])
    if len(items) > NAMES_SHOWN:
        shown += f", and {len(items) - NAMES_SHOWN} more"
    matched = shown or "no name matches the pattern set"
    if d.kind == "sqlite":
        if d.note in (SCHEMA_UNREADABLE, NOT_READ):
            return d.note
        text = f"{plural(d.tables_total, 'table')}; {matched}"
        return f"{text}; {d.note}" if d.note else text
    if d.note == EMPTY:
        return EMPTY
    if not d.header:
        return f"{plural(d.columns, 'column')}; {NO_HEADER}" if d.columns is not None \
            else (d.note or NO_HEADER)
    return f"{plural(d.columns or 0, 'column')}; {matched}"
