"""Data and model files committed with the code (UNVAR-231): reported by header and schema
names only. A CSV or TSV file's first line, a SQLite database's table and column names, and
nothing else: no row value is read, stored, rendered, exported or sent to a model."""

from __future__ import annotations

import csv
import io
import json
import pickle
import re
import sqlite3
import subprocess
from pathlib import Path

import pytest

from tests.conftest import _commit, _git
from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE
from tests.test_rollup_tool import DIRECTORY, TOOL
from tests.test_verify import _unit_reply
from unvarnish.analysis import datafiles
from unvarnish.artifacts import read_artifact
from unvarnish.ask.index import build_index
from unvarnish.ask.tools import AskTools
from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.export.findings_data import csv_text, load_findings, sarif_documents
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase, census_files
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import VerifyPhase
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.cwe import CWE_RULES
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.scanners.sensitive_data import SensitiveDataScanner
from unvarnish.schemas.analysis import UnitsIndex
from unvarnish.schemas.finding import Finding
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, Metrics
from unvarnish.schemas.sensitive_data import SensitiveData

ROOT = Path(__file__).resolve().parents[1]
# Row values: none may reach an artifact, a document, an export, a prompt or an ask answer.
SSN = "123-45-6789"
EMAIL = "jane.roe@example.com"
FIXTURE_SSN = "987-65-4321"
DB_EMAIL = "db.only.person@example.org"
DB_DEFAULT = "DefaultValueNeverRead"
DB_CHECK = "CheckLiteralNeverRead"
DB_PHONE = "PhoneRowValueX"
LAST_NAME = "Roebuckvalue"
ROW_VALUES = [SSN, EMAIL, FIXTURE_SSN, DB_EMAIL, DB_DEFAULT, DB_CHECK, DB_PHONE, LAST_NAME]
CUSTOMERS = (f"ssn,customer_email,last_name\n{SSN},{EMAIL},{LAST_NAME}\n"
             "555-01-2222,a@b.example,Doe\n")


def _write(root: Path, files: dict[str, str | bytes]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            p.write_bytes(body)
        else:
            p.write_text(body, encoding="utf-8")
    return root


def _ctx(root: Path, **options) -> ScanContext:
    census = Census(tool="t", files=census_files(root), totals=CensusTotals())
    return ScanContext(tool="t", source_root=root, census=census,
                       metrics=Metrics(tool="t", files=[]),
                       git=GitStats(tool="t", available=False),
                       dependencies=Dependencies(tool="t", dependencies=[]),
                       options={**DEFAULT_SCANNER_OPTIONS["sensitive_data"], **options})


def _scan(root: Path, **options) -> tuple[SensitiveData, list[Finding]]:
    ctx = _ctx(root, **options)
    findings = SensitiveDataScanner().run(ctx)
    assert isinstance(ctx.inventory, SensitiveData)
    return ctx.inventory, findings


def _dump(sd: SensitiveData, findings: list[Finding]) -> str:
    return sd.model_dump_json() + "".join(f.model_dump_json() for f in findings)


def _by_path(sd: SensitiveData) -> dict:
    return {d.path: d for d in sd.data_files}


def _rule(findings: list[Finding], rule: str) -> list[Finding]:
    return [f for f in findings if f.effort_note and f.effort_note.endswith(
        f"(scanner rule sensitive_data.{rule})")]


def _make_db(path: Path) -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, "
                f"phone TEXT DEFAULT '{DB_DEFAULT}', note TEXT CHECK (note <> '{DB_CHECK}'))")
    con.execute("CREATE TABLE orders (id INTEGER, total REAL)")
    con.execute("CREATE VIEW v_people AS SELECT email FROM customers")
    con.execute("INSERT INTO customers (email, phone, note) VALUES (?, ?, 'x')",
                (DB_EMAIL, DB_PHONE))
    con.commit()
    con.close()


# --- criterion 1: a CSV header is reported by name; no row value is kept --------------------

def test_csv_header_names_give_a_data_handling_finding(tmp_path):
    root = _write(tmp_path, {"exports/customers.csv": CUSTOMERS, "app.py": "x = 1\n"})
    sd, findings = _scan(root)
    rec = _by_path(sd)["exports/customers.csv"]
    assert (rec.kind, rec.location, rec.header, rec.columns) == ("csv", "tree", True, 3)
    assert {(m.name, m.data_class) for m in rec.matches} == {
        ("ssn", "government_id"), ("customer_email", "contact"), ("last_name", "identity")}
    [f] = _rule(findings, "data_file_columns")
    assert (f.category, f.severity, f.cwe) == ("data_handling", "medium", ["CWE-212"])
    assert f.effort == "M"
    [ev] = f.evidence
    assert ev.path == "exports/customers.csv"
    assert (ev.line_start, ev.line_end, ev.excerpt) == (None, None, None)
    assert "`ssn`" in ev.note and "`customer_email`" in ev.note
    assert "commit unknown (no repository)" in ev.note
    text = _dump(sd, findings)
    for value in ROW_VALUES + ["555-01-2222", "a@b.example", "Doe"]:
        assert value not in text, value


@pytest.mark.parametrize("first, absent", [
    ("Jane Doe,Password hunter2", ["Jane", "hunter2", "Doe"]),
    ("patient John Smith", ["John", "Smith"]),
    ("diagnosis HIV positive", ["HIV", "positive"]),
    ("passport K12", ["K12"]),
    ("Email jane", ["jane"]),
    ("admin,Password1", ["Password1", "admin"]),
    ("jane@example.com,ssn", ["jane@"]),
    ("12345,email", ["12345"]),
])
def test_a_first_row_of_values_records_no_cell_text(tmp_path, first, absent):
    root = _write(tmp_path, {"rows.csv": f"{first}\nmore,values\n"})
    sd, findings = _scan(root)
    rec = _by_path(sd)["rows.csv"]
    assert all(m.name is None for m in rec.matches), rec.matches
    text = _dump(sd, findings)
    for word in absent:
        assert word not in text, word


def test_a_multi_word_header_keeps_only_the_term_and_its_class(tmp_path):
    sd, findings = _scan(_write(tmp_path, {"people.csv": "id,Home Address,Region\n1,x,y\n"}))
    rec = _by_path(sd)["people.csv"]
    assert rec.header is True and rec.columns == 3
    assert [(m.name, m.matched, m.data_class) for m in rec.matches] == [
        (None, "address", "contact")]
    assert "Home Address" not in _dump(sd, findings)
    [f] = _rule(findings, "data_file_columns")
    assert "term `address`" in f.evidence[0].note


def test_lines_that_are_not_headers_keep_only_the_column_count(tmp_path):
    sd, _ = _scan(_write(tmp_path, {"a.csv": "Jane Doe,jane@example.com,42\n",
                                    "dup.csv": "email,email\n",
                                    "date.csv": "Mar 5,email\n",
                                    "nul.csv": "ssn\0,email\n"}))
    for path in ("a.csv", "dup.csv", "date.csv", "nul.csv"):
        rec = _by_path(sd)[path]
        assert rec.header is False and rec.matches == [], path
        assert rec.note == "no header row recognised"
    assert _by_path(sd)["a.csv"].columns == 3


def test_bom_crlf_cp1252_long_and_empty_files(tmp_path):
    root = _write(tmp_path, {
        "bom.csv": "\ufeffssn,email\r\n1,2\r\n".encode(),
        "cp.csv": b"ssn,email\n\x93Jos\xe9\x94,x\n",
        "cp_head.csv": b"Stra\xdfe,email\n1,2\n",
        "long.csv": ("email," * 20_000 + "x\n").encode(),
        "empty.csv": b"",
        "tabs.tsv": "ssn\tphone\n1\t2\n",
    })
    sd, findings = _scan(root)
    recs = _by_path(sd)
    assert [m.name for m in recs["bom.csv"].matches] == ["ssn", "email"]
    assert [m.name for m in recs["cp.csv"].matches] == ["ssn", "email"]
    assert recs["cp_head.csv"].header is False and recs["cp_head.csv"].columns == 2
    assert recs["long.csv"].header is False and recs["long.csv"].columns is None
    assert recs["long.csv"].note == "no header row recognised"
    assert recs["empty.csv"].columns == 0 and recs["empty.csv"].note == "empty file"
    assert recs["tabs.tsv"].kind == "tsv"
    assert [m.name for m in recs["tabs.tsv"].matches] == ["ssn", "phone"]
    assert "Jos" not in _dump(sd, findings) and "Stra" not in _dump(sd, findings)


def test_only_the_first_line_is_read(tmp_path, monkeypatch):
    real = Path.open
    reads: list[int] = []

    class Spy:
        def __init__(self, fh):
            self.fh = fh

        def read(self, n=-1):
            reads.append(n)
            return self.fh.read(n)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.fh.close()

    def spy_open(self, mode="r", *a, **kw):
        fh = real(self, mode, *a, **kw)
        return Spy(fh) if self.suffix == ".csv" else fh

    root = _write(tmp_path, {"big.csv": "ssn,email\n" + "1,2\n" * 100_000})
    ctx = _ctx(root)
    monkeypatch.setattr(Path, "open", spy_open)
    SensitiveDataScanner().run(ctx)
    assert reads and all(0 < n <= datafiles.MAX_LINE_BYTES for n in reads)


# --- criterion 2: SQLite reports table and column names only ---------------------------------

def test_sqlite_reports_table_and_column_names_only(tmp_path):
    db = tmp_path / "data" / "app.db"
    db.parent.mkdir()
    _make_db(db)
    before = (db.read_bytes(), db.stat().st_mtime_ns)
    sd, findings = _scan(tmp_path)
    rec = _by_path(sd)["data/app.db"]
    assert rec.kind == "sqlite" and rec.note is None
    assert [(t.name, t.columns) for t in rec.tables] == [
        ("customers", ["id", "email", "phone", "note"]), ("orders", ["id", "total"])]
    assert {(m.table, m.name, m.data_class) for m in rec.matches} == {
        ("customers", "email", "contact"), ("customers", "phone", "contact")}
    [f] = _rule(findings, "data_file_columns")
    assert "`email` in `customers`" in f.evidence[0].note
    text = _dump(sd, findings)
    for value in (DB_EMAIL, DB_DEFAULT, DB_CHECK, DB_PHONE, "v_people"):
        assert value not in text, value
    assert (db.read_bytes(), db.stat().st_mtime_ns) == before
    assert sorted(p.name for p in db.parent.iterdir()) == ["app.db"]  # no journal, WAL or shm


def test_sqlite_wal_sibling_and_non_sqlite_db(tmp_path):
    _make_db(tmp_path / "live.sqlite3")
    (tmp_path / "live.sqlite3-wal").write_bytes(b"\0" * 32)
    (tmp_path / "notes.db").write_text("not a database\n", encoding="utf-8")
    sd, _ = _scan(tmp_path)
    recs = _by_path(sd)
    assert recs["live.sqlite3"].kind == "sqlite"
    assert recs["live.sqlite3"].note == "schema may be in the WAL, not read"
    assert recs["notes.db"].kind == "other" and recs["notes.db"].tables == []
    assert recs["notes.db"].note == "not a SQLite database; contents not read"


def test_a_broken_sqlite_file_stores_no_error_text(tmp_path):
    (tmp_path / "bad.db").write_bytes(b"SQLite format 3\0" + b"\xff" * 200)
    sd, _ = _scan(tmp_path)
    rec = _by_path(sd)["bad.db"]
    assert rec.kind == "sqlite" and rec.tables == []
    assert rec.note == "schema could not be read"


def test_a_schema_read_past_its_bound_stops_and_keeps_nothing(tmp_path, monkeypatch):
    _make_db(tmp_path / "app.db")
    monkeypatch.setattr(datafiles, "PROGRESS_LIMIT", 0)
    monkeypatch.setattr(datafiles, "PROGRESS_STEPS", 1)
    sd, findings = _scan(tmp_path)
    rec = _by_path(sd)["app.db"]
    assert (rec.tables, rec.matches, rec.note) == ([], [], "schema could not be read")
    assert _rule(findings, "data_file_columns") == []


def test_a_virtual_table_whose_module_is_missing_keeps_its_name_only(tmp_path):
    db = tmp_path / "vt.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE people (email TEXT)")
    con.execute("PRAGMA writable_schema = ON")
    con.execute("INSERT INTO sqlite_master VALUES ('table', 'vt', 'vt', 0, "
                "'CREATE VIRTUAL TABLE vt USING nosuchmodule(ssn)')")
    con.commit()
    con.close()
    sd, _ = _scan(tmp_path)
    rec = _by_path(sd)["vt.db"]
    assert [(t.name, t.columns, t.note) for t in rec.tables] == [
        ("people", ["email"], None), ("vt", [], "columns not read")]
    assert [m.name for m in rec.matches] == ["email"]


def test_a_database_that_cannot_be_opened_stores_no_error_text(tmp_path, monkeypatch):
    _make_db(tmp_path / "app.db")

    def refuse(*a, **kw):
        raise sqlite3.OperationalError("unable to open /secret/path")

    monkeypatch.setattr(datafiles.sqlite3, "connect", refuse)
    sd, _ = _scan(tmp_path)
    assert _by_path(sd)["app.db"].note == "schema could not be read"
    assert "secret" not in sd.model_dump_json()


def test_sqlite_caps_tables_and_columns(tmp_path):
    con = sqlite3.connect(tmp_path / "wide.db")
    for i in range(datafiles.MAX_TABLES + 5):
        con.execute(f"CREATE TABLE t{i:03d} (a INTEGER)")
    cols = ", ".join(f"c{i} TEXT" for i in range(datafiles.MAX_COLUMNS + 3))
    con.execute(f"CREATE TABLE aaa_wide ({cols})")
    con.commit()
    con.close()
    sd, _ = _scan(tmp_path)
    rec = _by_path(sd)["wide.db"]
    assert len(rec.tables) == datafiles.MAX_TABLES
    assert rec.tables_total == datafiles.MAX_TABLES + 6
    wide = next(t for t in rec.tables if t.name == "aaa_wide")
    assert len(wide.columns) == datafiles.MAX_COLUMNS
    assert wide.columns_total == datafiles.MAX_COLUMNS + 3


# --- criterion 3: pickles are reported with CWE-502 and never unpickled ----------------------

class _Trap:
    def __init__(self, marker: Path) -> None:
        self.marker = marker

    def __reduce__(self):
        return (open, (str(self.marker), "w"))


def test_pickles_give_a_cwe_502_finding_and_are_never_loaded(tmp_path, monkeypatch):
    marker = tmp_path / "marker.txt"
    trap = pickle.dumps(_Trap(marker))
    root = _write(tmp_path / "src", {"model.pkl": trap, "models/weights.pt": trap,
                                     "est.joblib": trap, "cache.pickle": trap})

    def refuse(*a, **kw):
        raise AssertionError("a pickle was loaded")

    monkeypatch.setattr(pickle, "load", refuse)
    monkeypatch.setattr(pickle, "loads", refuse)
    monkeypatch.setattr(pickle, "Unpickler", refuse)
    sd, findings = _scan(root)
    assert not marker.exists()
    assert {d.path: d.kind for d in sd.data_files} == {
        "model.pkl": "pickle", "models/weights.pt": "pickle", "est.joblib": "pickle",
        "cache.pickle": "pickle"}
    assert all(d.note == "never opened" for d in sd.data_files)
    [f] = _rule(findings, "unsafe_model_files")
    assert (f.category, f.severity, f.cwe, f.effort) == ("data_handling", "medium",
                                                         ["CWE-502"], "M")
    assert sorted(e.path for e in f.evidence) == sorted(d.path for d in sd.data_files)
    assert all(e.line_start is None and e.excerpt is None for e in f.evidence)


def test_a_text_pt_file_is_a_page_template_not_a_model(tmp_path):
    sd, findings = _scan(_write(tmp_path, {"templates/page.pt": "<html tal:content='x'/>\n",
                                           "no_newline.csv": "ssn,email"}))
    assert set(_by_path(sd)) == {"no_newline.csv"}
    assert [m.name for m in _by_path(sd)["no_newline.csv"].matches] == ["ssn", "email"]
    assert _rule(findings, "unsafe_model_files") == []


def test_a_file_that_cannot_be_read_is_listed_not_read(tmp_path):
    from unvarnish.schemas.inventory import FileRecord

    (tmp_path / "real.csv").write_text("ssn\n1\n", encoding="utf-8")
    (tmp_path / "link.csv").symlink_to(tmp_path / "real.csv")
    recs = [FileRecord(path=p, bytes=10, lines=1, language=None, classification="data",
                       excluded=False, exclusion_reason=None)
            for p in ("gone.csv", "link.csv")]
    out = datafiles.collect(tmp_path, recs, lambda name: [])
    assert [(d.path, d.note, d.matches) for d in out] == [
        ("gone.csv", "contents not read", []), ("link.csv", "contents not read", [])]


def test_the_wording_of_each_kind():
    from unvarnish.schemas.sensitive_data import DataColumn, DataFile

    labels = {"contact": "Contact details"}
    hist = DataFile(path="old.csv", kind="csv", location="history",
                    added_in="at or before abc", note=datafiles.HISTORY_NOTE)
    assert (datafiles.size_text(hist.bytes), datafiles.commit_text(hist),
            datafiles.names_text(hist, labels)) == (
        "—", "added at or before abc", "only in git history; not read")
    many = DataFile(path="w.csv", kind="csv", header=True, columns=20, matches=[
        DataColumn(data_class="contact", matched="email", name=f"email{c}")
        for c in "abcdefghijklmnop"])
    assert datafiles.names_text(many, labels).endswith(", and 4 more")
    assert datafiles.names_text(DataFile(path="e.csv", kind="csv", bytes=0, columns=0,
                                         header=False, note="empty file"), labels) \
        == "empty file"
    assert datafiles.names_text(DataFile(path="b.db", kind="sqlite",
                                         note="schema could not be read"), labels) \
        == "schema could not be read"
    assert datafiles.size_text(2_500_000) == "2.5 MB"
    assert datafiles.kind_label(DataFile(path="x.parquet", kind="other")) == "`.parquet` file"


def test_other_data_files_are_listed_and_not_read(tmp_path, monkeypatch):
    root = _write(tmp_path, {"a.parquet": b"PAR1secretPAR1", "b.feather": b"x",
                             "c.npy": b"\x93NUMPY", "d.jsonl": '{"ssn": "1"}\n',
                             "e.avro": b"Obj\x01"})
    sd, findings = _scan(root)
    assert {d.path: (d.kind, d.note) for d in sd.data_files} == {
        p: ("other", "contents not read")
        for p in ("a.parquet", "b.feather", "c.npy", "d.jsonl", "e.avro")}
    assert findings == []


# --- tests and docs folders --------------------------------------------------------------------

def test_data_files_under_tests_are_listed_but_reported_only_with_include_tests(tmp_path):
    root = _write(tmp_path, {"tests/fixtures/users.csv": "email,ssn\nx,y\n",
                             "tests/model.pkl": b"\x80\x04N.", "docs/sample.csv": "phone\n1\n"})
    sd, findings = _scan(root)
    assert set(_by_path(sd)) == {"tests/fixtures/users.csv", "tests/model.pkl",
                                 "docs/sample.csv"}
    assert _by_path(sd)["tests/fixtures/users.csv"].classification == "test"
    [f] = _rule(findings, "data_file_columns")
    assert [e.path for e in f.evidence] == ["docs/sample.csv"]
    assert _rule(findings, "unsafe_model_files") == []
    _, findings = _scan(root, include_tests=True)
    [f] = _rule(findings, "data_file_columns")
    assert [e.path for e in f.evidence] == ["docs/sample.csv", "tests/fixtures/users.csv"]
    assert len(_rule(findings, "unsafe_model_files")) == 1


def test_vendored_and_excluded_data_files_are_not_listed(tmp_path):
    root = _write(tmp_path, {"node_modules/pkg/data.csv": "email\n", "dist/out.csv": "email\n",
                             "keep.csv": "id\n"})
    sd, _ = _scan(root)
    assert set(_by_path(sd)) == {"keep.csv"}


# --- criterion 4: a data file only in git history is reported "in history" -------------------

def _repo(root: Path) -> Path:
    root.mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")
    return root


def _head(root: Path) -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True,
                          text=True, check=True).stdout.strip()


def _history_repo(root: Path) -> tuple[Path, str, str]:
    _repo(root)
    _write(root, {"app.py": "x = 1\n", "old/customers.csv": CUSTOMERS,
                  "old/model.pkl": b"\x80\x04N."})
    _commit(root, "add", "a", "a@example.com", "2026-01-01T00:00:00")
    first = _head(root)
    (root / "old" / "customers.csv").unlink()
    (root / "old" / "model.pkl").unlink()
    _write(root, {"keep.csv": "id,total\n1,2\n"})
    _commit(root, "rm", "a", "a@example.com", "2026-01-02T00:00:00")
    return root, first, _head(root)


def test_a_data_file_removed_from_the_tree_is_reported_in_history(tmp_path, monkeypatch):
    root, first, second = _history_repo(tmp_path / "repo")
    opened: list[str] = []
    real_open = Path.open

    def spy(self, *a, **kw):
        opened.append(self.name)
        return real_open(self, *a, **kw)

    monkeypatch.setattr(Path, "open", spy)
    sd, findings = _scan(root)
    recs = _by_path(sd)
    old = recs["old/customers.csv"]
    assert (old.location, old.added_in, old.matches, old.columns) == (
        "history", first[:12], [], None)
    assert recs["old/model.pkl"].location == "history"
    assert recs["keep.csv"].location == "tree" and recs["keep.csv"].added_in == second[:12]
    assert "customers.csv" not in opened and "model.pkl" not in opened
    assert _rule(findings, "unsafe_model_files") == []  # every pickle is history-only
    assert _rule(findings, "data_file_columns") == []


def test_a_renamed_data_file_is_added_where_it_now_lives(tmp_path):
    root, _, _ = _history_repo(tmp_path / "repo")
    _git(root, "mv", "keep.csv", "kept.csv")
    _commit(root, "mv", "a", "a@example.com", "2026-01-03T00:00:00")
    sd, _ = _scan(root)
    assert _by_path(sd)["kept.csv"].added_in == _head(root)[:12]
    assert "keep.csv" not in _by_path(sd)  # the old name is the same file, renamed


def test_a_control_character_in_a_file_name_does_not_break_the_history(tmp_path):
    """The log's commit marker is a control character a file name can hold too: a name that
    holds it is still one path, and every other file keeps the commit that added it."""
    root, first, second = _history_repo(tmp_path / "repo")
    odd = "old/ctl\x01x.csv"
    _write(root, {odd: "id\n1\n", "old/later.csv": "id\n1\n"})
    _commit(root, "odd", "a", "a@example.com", "2026-01-03T00:00:00")
    third = _head(root)
    (root / odd).unlink()
    (root / "old" / "later.csv").unlink()
    _commit(root, "rm odd", "a", "a@example.com", "2026-01-04T00:00:00")
    hist = datafiles.read_history(root)
    assert hist.added == {"old/customers.csv": first[:12], "old/model.pkl": first[:12],
                          "keep.csv": second[:12], odd: third[:12],
                          "old/later.csv": third[:12]}
    assert set(hist.seen) == {"old/customers.csv", "old/model.pkl", "keep.csv", odd,
                              "old/later.csv"}


def test_vendored_history_is_skipped_and_history_is_capped(tmp_path, monkeypatch):
    root = _repo(tmp_path / "repo")
    _write(root, {"node_modules/pkg/data.csv": "email\n", "a.csv": "id\n", "b.csv": "id\n",
                  "keep.py": "x = 1\n"})
    _commit(root, "add", "a", "a@example.com", "2026-01-01T00:00:00")
    for rel in ("node_modules/pkg/data.csv", "a.csv", "b.csv"):
        (root / rel).unlink()
    _commit(root, "rm", "a", "a@example.com", "2026-01-02T00:00:00")
    sd, _ = _scan(root)
    assert set(_by_path(sd)) == {"a.csv", "b.csv"}
    assert all(d.location == "history" for d in sd.data_files)
    monkeypatch.setattr(datafiles, "MAX_HISTORY_FILES", 1)
    sd, _ = _scan(root)
    assert len(sd.data_files) == 1


def test_a_folder_nested_in_another_repo_lists_no_history(tmp_path):
    root, _, _ = _history_repo(tmp_path / "repo")
    _write(root, {"sub/inner.csv": "email\n1\n", "sub/gone.csv": "ssn\n1\n"})
    _commit(root, "sub", "a", "a@example.com", "2026-01-03T00:00:00")
    (root / "sub" / "gone.csv").unlink()
    _commit(root, "sub2", "a", "a@example.com", "2026-01-04T00:00:00")
    sd, findings = _scan(root / "sub")
    assert set(_by_path(sd)) == {"inner.csv"}
    assert _by_path(sd)["inner.csv"].added_in is None
    assert _by_path(sd)["inner.csv"].commit_unknown == "no repository"
    [f] = _rule(findings, "data_file_columns")
    assert "commit unknown (no repository)" in f.evidence[0].note


def test_a_shallow_clone_says_at_or_before(tmp_path):
    root, _, second = _history_repo(tmp_path / "repo")
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{root}", str(shallow))
    sd, _ = _scan(shallow)
    assert _by_path(sd)["keep.csv"].added_in == f"at or before {second[:12]}"
    assert "old/customers.csv" not in _by_path(sd)  # history the clone does not hold


def test_git_unavailable_leaves_the_commit_unknown(tmp_path, monkeypatch):
    root, _, _ = _history_repo(tmp_path / "repo")

    def no_git(*a, **kw):
        raise FileNotFoundError("git")

    monkeypatch.setattr(datafiles, "git", no_git)
    sd, _ = _scan(root)
    assert set(_by_path(sd)) == {"keep.csv"}
    assert _by_path(sd)["keep.csv"].commit_unknown == "git history not readable"


# --- criterion 5: requirements.md lists the files ----------------------------------------------

def _engagement_run(engagement, name, files, phases, kind="files"):
    src = _write(engagement.root.parent / f"{name}-src", files)
    ingest_tool(engagement, name, str(src), kind)
    ctx = build_context(engagement, name, budget=BudgetTracker(None))
    results = PhaseRunner(phases).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    return ctx


def _scan_phases():
    return [InventoryPhase(), GitPhase(), ScanPhase()]


def _section(doc: str) -> str:
    return doc.split(" Sensitive data\n", 1)[1].split("\n## ", 1)[0]


def test_requirements_md_lists_the_data_files_of_a_csv_only_tool(engagement):
    assert engagement.config.models.default is None
    ctx = _engagement_run(engagement, "exports", {"customers.csv": CUSTOMERS,
                                                  "totals.csv": "id,total\n1,2\n"},
                          [*_scan_phases(), RenderPhase()])
    assert ctx.paths.requirements_doc in RenderPhase().outputs(ctx)
    section = _section(ctx.paths.requirements_doc.read_text(encoding="utf-8"))
    table = section.split("**Data files in the repository**", 1)[1]
    assert ("| `customers.csv` | CSV | working tree | 0.1 KB | commit unknown (no repository) "
            "| 3 columns; `ssn` (Government identifier), `customer_email` (Contact details), "
            "`last_name` (Identity) |") in table
    assert "| `totals.csv` | CSV | working tree |" in table
    assert "2 columns; no name matches the pattern set" in table
    assert "Files only in git history" not in section
    # what is read now, said exactly
    assert "only the first line of a CSV or TSV file" in section
    assert "table and column names of a SQLite database" in section
    assert "never data files" not in section
    for value in ROW_VALUES:
        assert value not in section


def _summary(engagement, name: str, files: dict) -> str:
    """The sensitive data section's text above its first table and its file list."""
    ctx = _engagement_run(engagement, name, files, [*_scan_phases(), RenderPhase()])
    section = _section(ctx.paths.requirements_doc.read_text(encoding="utf-8"))
    return section.strip().split("\n\nClassification is by name alone", 1)[0]


THREE_CLASSES = ("CREATE TABLE people (id int, ssn text, email text, last_name text);\n")


def test_the_summary_of_a_tool_with_only_a_matching_csv_is_not_none(engagement):
    summary = _summary(engagement, "exports", {"customers.csv": CUSTOMERS,
                                               "totals.csv": "id,total\n1,2\n"})
    assert "none of the sensitive data classes" not in summary
    assert summary == (
        "The header and schema names of 1 data file committed with the tool suggest 3 classes "
        "of sensitive data; no field of the tables, models and types read (0) matched the "
        "pattern set.")


def test_the_summary_counts_the_classes_of_fields_and_data_files(engagement):
    summary = _summary(engagement, "both", {
        "m.sql": THREE_CLASSES, "a.tsv": "id\tdiagnosis\n1\tx\n",
        "b.csv": "email,diagnosis\na,b\n"})
    assert summary == (
        "Names suggest 4 classes of sensitive data: the tool stores 3 classes, in 3 fields, and "
        "the header and schema names of 2 data files committed with it match 2 classes.")


def test_the_summary_splits_the_fields_beside_a_data_file(engagement):
    summary = _summary(engagement, "split", {
        "m.sql": THREE_CLASSES, "t.ts": "export interface Visit { diagnosis: string }\n",
        "a.csv": "id,diagnosis\n1,x\n"})
    assert summary == (
        "Names suggest 4 classes of sensitive data: the tool stores or handles 4 classes, in 4 "
        "fields, and the header and schema names of 1 data file committed with it match 1 "
        "class. Of the fields, 3 are in tables, models and documents that persist data and 1 is "
        "in types and schemas for data in memory or in transit.")


@pytest.mark.parametrize("fields, said", [
    ("diagnosis: string", "The field is in types"),
    ("diagnosis: string; ssn: string", "The fields are all in types")])
def test_the_summary_of_fields_only_in_transit_beside_a_data_file(engagement, fields, said):
    summary = _summary(engagement, "transit", {
        "t.ts": f"export interface Visit {{ {fields} }}\n", "a.csv": "id,diagnosis\n1,x\n"})
    assert "the tool handles " in summary
    assert summary.endswith(f"{said} and schemas for data in memory or in transit.")


def test_the_summary_is_unchanged_when_no_data_file_matches(engagement):
    totals = {"totals.csv": "id,total\n1,2\n"}
    assert _summary(engagement, "none", totals) == (
        "Field names suggest none of the sensitive data classes: no field of the tables, models "
        "and types read (0) matched the pattern set.")
    fields = "Field names suggest the tool stores 3 classes of sensitive data, in 3 fields."
    assert _summary(engagement, "fields", {"m.sql": THREE_CLASSES}) == fields
    assert _summary(engagement, "fields-totals", {"m.sql": THREE_CLASSES, **totals}) == fields


def test_requirements_md_shows_25_data_files_then_points_to_the_inventory(engagement):
    files = {f"exports/e{i:02d}.csv": "id\n1\n" for i in range(30)}
    ctx = _engagement_run(engagement, "many", files, [*_scan_phases(), RenderPhase()])
    table = _section(ctx.paths.requirements_doc.read_text(encoding="utf-8")).split(
        "**Data files in the repository**", 1)[1]
    assert table.count("| `exports/e") == 25
    assert "5 more in `inventory/sensitive-data.json`" in table


# --- no row value reaches any prompt, artifact, export or ask answer --------------------------

def _verdict(req) -> str:
    return json.dumps({"verdict": "confirmed", "reason": "checked the lines"})


def test_no_row_value_reaches_any_prompt_artifact_export_or_ask(engagement, tmp_path):
    src = _write(tmp_path / "crm-src", {
        "app.py": "import csv\n\ndef load(path):\n    return list(csv.reader(open(path)))\n",
        "data/customers.csv": CUSTOMERS,
        "tests/fixtures/people.csv": f"ssn,email\n{FIXTURE_SSN},x@y.example\n",
        "docs/sample.tsv": f"ssn\tphone\n{SSN}\t{DB_PHONE}\n",
        "rows.jsonl": f'{{"email": "{EMAIL}"}}\n',
    })
    _make_db(src / "data" / "app.db")
    ingest_tool(engagement, "crm", str(src), "files")
    stub = StubBackend({"UnitExtraction": _unit_reply, "ModuleRollup": MODULE,
                        "ToolRollup": TOOL, "DirectoryRollup": DIRECTORY, "Verdict": _verdict,
                        "prose": lambda req: "PROSE"})
    ctx = build_context(engagement, "crm", budget=BudgetTracker(None))
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
                 ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
                 RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
                 RenderPhase(backend=stub)]).run(ctx)
    assert stub.count("UnitExtraction") >= 1
    prompts = [m.content for r in stub.requests for m in r.messages] + \
              [r.system or "" for r in stub.requests]
    for value in ROW_VALUES:
        assert not any(value in p for p in prompts), value
    # a data file is never an extract unit, whatever its class (tests/, docs/)
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    assert set(index.modules) == {"app.py"}

    for path in ctx.paths.root.rglob("*"):
        if path.is_file() and ctx.paths.source not in path.parents:
            text = path.read_text(encoding="utf-8", errors="replace")
            for value in ROW_VALUES:
                assert value not in text, (path, value)
    for path in engagement.cache_dir.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            for value in ROW_VALUES:
                assert value not in text, (path, value)

    exported = load_findings(ctx.paths)
    rows = list(csv.DictReader(io.StringIO(csv_text(exported))))
    assert any(r["Path"] == "data/app.db" for r in rows)  # the first file the finding cites
    sarif = json.dumps(sarif_documents("crm", exported))
    for value in ROW_VALUES:
        assert value not in sarif and not any(value in json.dumps(r) for r in rows)

    tools = AskTools(engagement, build_index(engagement))
    for value in (SSN, EMAIL, FIXTURE_SSN):
        assert tools.grep_source(re.escape(value), tool="crm")["matches"] == []
    assert tools.grep_source(r"csv\.reader", tool="crm")["matches"]


def test_grep_source_skips_every_data_file_but_reads_workbook_modules():
    assert datafiles.skipped_as_records("a/b.CSV")
    assert datafiles.skipped_as_records("x.jsonl") and datafiles.skipped_as_records("m.pkl")
    assert datafiles.skipped_as_records("db.sqlite3")
    assert not datafiles.skipped_as_records("legacy.xls")  # a macro workbook's VBA view
    assert not datafiles.skipped_as_records("app.py")


# --- registration -------------------------------------------------------------------------------

def test_rules_are_registered_with_cwe_and_effort():
    assert set(EFFORT_RULES["sensitive_data"]) == {"notebook_outputs", "data_file_columns",
                                                   "unsafe_model_files"}
    assert EFFORT_RULES["sensitive_data"]["data_file_columns"][0] == "M"
    assert EFFORT_RULES["sensitive_data"]["unsafe_model_files"][0] == "M"
    assert CWE_RULES["sensitive_data"]["data_file_columns"] == ("CWE-212",)
    assert CWE_RULES["sensitive_data"]["unsafe_model_files"] == ("CWE-502",)


def test_new_data_suffixes_are_data_extensions():
    from unvarnish.analysis.languages import DATA_EXTS

    assert {".sqlite3", ".db3", ".pickle", ".pt", ".joblib"} <= DATA_EXTS


# --- criterion 6: the docs say exactly what is read --------------------------------------------

def _readme_row() -> str:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    return next(line for line in readme.splitlines() if line.startswith("| `sensitive_data` |"))


def _ops_section() -> str:
    ops = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    return ops.split("\n## Sensitive data\n", 1)[1].split("\n## ", 1)[0]


@pytest.mark.parametrize("text", [_readme_row, _ops_section])
def test_docs_say_exactly_what_is_read_from_data_files(text):
    body = text()
    assert "never data files" not in body
    assert "first line of a CSV or TSV file" in body
    assert "table and column names" in body
    assert "pickle" in body.lower() and "never opened" in body


def test_operations_names_the_grep_source_narrowing():
    assert "grep_source" in _ops_section()


# --- UNVAR-244: with include_tests, no other scanner reads a data file's rows -------------------

ROW_EMAIL = "row.person@clientcorp.example"
ROW_HOST = "db-row-host.internal.clientcorp.com"
ROW_IP = "10.42.17.99"
ROW_HIDDEN = "Zero\u200bWidthRowValue"
ROW_KEY = "sk-ant-" + "api03-RowValueNotAKey0000000000000000000000000000"  # fragments: a fixture
ROW_DUP = "".join(f"repeated,row,value,{i},DupRowMarker\n" for i in range(40))
TEST_ROW_VALUES = [ROW_EMAIL, ROW_HOST, ROW_IP, "WidthRowValue", "RowValueNotAKey",
                   "DupRowMarker"]
INCLUDE_TESTS = ("hardcoded_infra", "hidden_text", "ai_usage", "client_exposure",
                 "duplication", "deployment_exposure", "sensitive_data")


def test_include_tests_never_reads_a_data_files_rows_in_any_scanner(engagement, tmp_path):
    rows = (f"name,email,host,ip,note,key\nJane,{ROW_EMAIL},{ROW_HOST},{ROW_IP},"
            f"{ROW_HIDDEN},{ROW_KEY}\n")
    src = _write(tmp_path / "crm-src", {
        "app.py": "import csv\n\ndef load(path):\n    return list(csv.reader(open(path)))\n",
        "tests/test_app.py": "from app import load\n\ndef test_load():\n    assert load\n",
        "tests/customers.csv": rows,
        "tests/fixtures/a.csv": ROW_DUP, "tests/fixtures/b.csv": ROW_DUP,
        "tests/rows.jsonl": f'{{"email": "{ROW_EMAIL}", "host": "{ROW_HOST}"}}\n',
    })
    for name in INCLUDE_TESTS:
        engagement.config.scanners.setdefault(name, {})["include_tests"] = True
    ingest_tool(engagement, "crm", str(src), "files")
    stub = StubBackend({"UnitExtraction": _unit_reply, "ModuleRollup": MODULE,
                        "ToolRollup": TOOL, "DirectoryRollup": DIRECTORY, "Verdict": _verdict,
                        "prose": lambda req: "PROSE"})
    ctx = build_context(engagement, "crm", budget=BudgetTracker(None))
    assert all(ctx.config.scanners[n]["include_tests"] for n in INCLUDE_TESTS)
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
                           ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
                           RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
                           RenderPhase(backend=stub)]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    # the test file itself is read: include_tests still counts its code
    sd = read_artifact(ctx.paths.root / "inventory" / "sensitive-data.json", SensitiveData).data
    assert "tests/customers.csv" in {d.path for d in sd.data_files}
    prompts = [m.content for r in stub.requests for m in r.messages] + \
              [r.system or "" for r in stub.requests]
    for value in TEST_ROW_VALUES:
        assert not any(value in p for p in prompts), value
    for path in ctx.paths.root.rglob("*"):
        if path.is_file() and ctx.paths.source not in path.parents:
            text = path.read_text(encoding="utf-8", errors="replace")
            for value in TEST_ROW_VALUES:
                assert value not in text, (path, value)
    exported = json.dumps(sarif_documents("crm", load_findings(ctx.paths)))
    for value in TEST_ROW_VALUES:
        assert value not in exported, value


def test_operations_states_the_data_file_rule_for_every_scanner():
    ops = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    assert ops.count("no scanner puts a data file's rows in a finding") == 1


DATA_ROW = ("host,ip,note\n"
            "db-row-host.internal.clientcorp.com,10.42.17.99,\u202eRowBidiValue\u202c "
            "Zero\u200bWidthRowValue\n" + ROW_DUP)


@pytest.mark.parametrize("name", ["hardcoded_infra", "hidden_text", "ai_usage",
                                  "client_exposure", "duplication"])
def test_include_tests_scanner_never_opens_a_data_file(tmp_path, monkeypatch, name):
    from unvarnish.scanners import load_scanners

    root = _write(tmp_path, {"src/tests/customers.csv": DATA_ROW, "tests/rows.csv": DATA_ROW,
                             "tests/test_app.py": "def test_x():\n    assert 1\n"})
    scanner = next(s for s in load_scanners() if s.name == name)
    ctx = _ctx(root)
    ctx.options = {**DEFAULT_SCANNER_OPTIONS[name], "include_tests": True}
    assert {r.path: r.classification for r in ctx.census.files}["tests/rows.csv"] == "test"
    opened: list[str] = []
    real_open = Path.open

    def spy(self, *a, **k):
        opened.append(self.as_posix())
        return real_open(self, *a, **k)

    monkeypatch.setattr(Path, "open", spy)
    findings = scanner.run(ctx)
    dump = "".join(f.model_dump_json() for f in findings) + (
        ctx.inventory.model_dump_json() if ctx.inventory is not None else "")
    assert not any(p.endswith(".csv") for p in opened), opened
    assert ".csv" not in dump


def test_hide_data_file_excerpts_keeps_workbooks_notebooks_and_code():
    from unvarnish.phases.scan import hide_data_file_excerpts
    from unvarnish.schemas.finding import Category, Evidence, Source

    paths = ["tests/rows.csv", "x.jsonl", "Book.xlsm", "legacy.xls", "nb.ipynb", "app.py"]
    f = Finding(tool="t", category=Category.security, severity="high", title="Key",
                summary="s", impact="i", remediation="r", source=Source.scanner,
                scanner="secrets", evidence=[Evidence(path=p, line_start=2, line_end=2,
                                                      excerpt="row text", note="n")
                                             for p in paths])
    hide_data_file_excerpts([f])
    kept = {e.path: e.excerpt for e in f.evidence}
    assert kept == {"tests/rows.csv": None, "x.jsonl": None, "Book.xlsm": "row text",
                    "legacy.xls": "row text", "nb.ipynb": "row text", "app.py": "row text"}
    assert all(e.note == "n" and e.line_start == 2 for e in f.evidence)
