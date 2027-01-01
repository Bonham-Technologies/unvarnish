"""The Opengrep `sast` scanner (UNVAR-89) with a stand-in binary. The bundled rules, on by
default, are in tests/test_sast_rules.py; here they are off unless a test turns them on."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from tests.conftest import LEAKED_DB_URL
from unvarnish.analysis.delta import group_of, match_findings
from unvarnish.cli import app
from unvarnish.model.budget import RunInterrupted
from unvarnish.scanners import opengrep, sast
from unvarnish.scanners.opengrep import opengrep_command, run_opengrep
from unvarnish.scanners.secrets import MAX_SCAN_BYTES
from unvarnish.schemas.scan import ScannerFindings

runner = CliRunner()


@pytest.fixture(autouse=True)
def opengrep_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(opengrep.DISABLE_ENV, raising=False)  # set for every other test
    opengrep._version_of.cache_clear()


APP_PY = (
    "from flask import request\n"
    "\n"
    "\n"
    "def find_user(db):\n"
    "    name = request.args.get('name')\n"
    "    return db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n"
    "\n"
    "\n"
    "def calc():\n"
    "    return eval(request.args.get('expr'))  # nosemgrep: rules.eval-request-input\n"
)
DB_PY = (
    "import psycopg\n"
    "\n"
    f"conn = psycopg.connect(\"{LEAKED_DB_URL}\"); conn.execute(\"DELETE FROM t WHERE id=\" + q)\n"
)
SQL_RULE = "rules.tainted-sql-string"
EVAL_RULE = "rules.eval-request-input"


def _result(rule: str, path: str, line: int, text: str, severity: str,
            ignored: bool = False) -> dict:
    return {
        "check_id": rule, "path": f"__ROOT__/{path}",
        "start": {"line": line, "col": 5, "offset": 0},
        "end": {"line": line, "col": 40, "offset": 0},
        "extra": {"message": f"{rule} matched: untrusted input reaches a dangerous call",
                  "severity": severity, "lines": text,
                  "metadata": {"category": "security", "cwe": ["CWE-89"]},
                  "is_ignored": ignored, "fingerprint": "requires login"},
    }


CANNED = {
    "version": "2.0.0",
    "results": [
        _result(SQL_RULE, "app.py", 6, APP_PY.splitlines()[5], "ERROR"),
        _result(SQL_RULE, "db.py", 3, DB_PY.splitlines()[2], "ERROR"),
        _result(EVAL_RULE, "app.py", 10, APP_PY.splitlines()[9], "WARNING", ignored=True),
        _result(SQL_RULE, "node_modules/x/index.js", 1, "q('x' + y)", "ERROR"),
    ],
    "errors": [],
    "paths": {"scanned": []},
}


def fake_opengrep(tmp_path: Path, output: dict | None = None, code: int = 0,
                  version: str = "2.2.0", bundled: dict | None = None) -> Path:
    """An `opengrep` on PATH that logs its argv, working directory and environment and prints
    canned Opengrep JSON with the scan root (its last argument) in place of __ROOT__. It
    answers `--version` without logging it, and prints `bundled` for the bundled rules."""
    bindir = tmp_path / "ogbin"
    bindir.mkdir(exist_ok=True)
    (tmp_path / "og-output.json").write_text(json.dumps(output or CANNED), encoding="utf-8")
    (tmp_path / "og-bundled.json").write_text(json.dumps(bundled or {"results": []}),
                                              encoding="utf-8")
    script = bindir / "opengrep"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"if sys.argv[1:] == ['--version']:\n    print({version!r})\n    sys.exit()\n"
        f"log = {str(tmp_path / 'og-calls.jsonl')!r}\n"
        "with open(log, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'argv': sys.argv[1:], 'cwd': os.getcwd(),\n"
        "                         'cwd_files': sorted(os.listdir('.')),\n"
        "                         'env': sorted(k for k in os.environ\n"
        "                                       if k.startswith(('SEMGREP', 'OPENGREP')))})\n"
        "             + '\\n')\n"
        f"output = {str(tmp_path / 'og-output.json')!r}\n"
        f"if {opengrep.BUNDLED_CONFIG!r} in sys.argv:\n"
        f"    output = {str(tmp_path / 'og-bundled.json')!r}\n"
        "text = open(output, encoding='utf-8').read()\n"
        "root = sys.argv[-1].rstrip('/')\n"
        "sys.stdout.write(text.replace('__ROOT__', root))\n"
        f"sys.exit({code})\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return bindir


def _calls(tmp_path: Path) -> list[dict]:
    log = tmp_path / "og-calls.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def _rules(tmp_path: Path) -> Path:
    rules = tmp_path / "rules"
    rules.mkdir(exist_ok=True)
    (rules / "python.yml").write_text(
        "rules:\n  - id: tainted-sql-string\n    languages: [python]\n    severity: ERROR\n"
        "    message: SQL built from input\n    pattern: $DB.execute($X + $Y)\n",
        encoding="utf-8")
    return rules


def _engagement(tmp_path: Path, sast: dict | None) -> Path:
    src = tmp_path / "vuln"
    (src / "node_modules" / "x").mkdir(parents=True)
    (src / "app.py").write_text(APP_PY, encoding="utf-8")
    (src / "db.py").write_text(DB_PY, encoding="utf-8")
    (src / ".semgrepignore").write_text("app.py\n", encoding="utf-8")
    (src / "node_modules" / "x" / "index.js").write_text("q('x' + y)\n", encoding="utf-8")
    eng = tmp_path / "acme"
    assert runner.invoke(app, ["init", str(eng), "--client", "Acme"]).exit_code == 0
    r = runner.invoke(app, ["add", "vuln", "--files", str(src), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    if sast is not None:
        cfg_file = eng / "engagement.yaml"
        cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
        cfg.setdefault("scanners", {})["sast"] = {"bundled": False, **sast}
        cfg_file.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return eng


def _scan(eng: Path, *extra: str) -> ScannerFindings:
    for phase in ("inventory", "git"):
        r = runner.invoke(app, ["run", "--phase", phase, "-e", str(eng)])
        assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["run", "--phase", "scan", *extra, "-e", str(eng)])
    assert r.exit_code == 0, r.output
    path = eng / "tools" / "vuln" / "inventory" / "scanner-findings.json"
    return ScannerFindings.model_validate(json.loads(path.read_text(encoding="utf-8"))["data"])


def _sast(scan: ScannerFindings) -> list:
    return [f for f in scan.findings if f.scanner == "sast"]


# --- criterion 1: findings with path and line -----------------------------------------------

def test_scan_reports_planted_sql_injection_and_eval(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    scan = _scan(eng)
    found = {f.tags[1]: f for f in _sast(scan) if "opengrep" in f.tags}
    assert set(found) == {f"group:{SQL_RULE}", f"group:{EVAL_RULE}"}
    sql = found[f"group:{SQL_RULE}"]
    assert sql.source == "scanner" and sql.scanner == "sast"
    assert sql.severity == "high" and sql.category == "security"
    assert "Tainted SQL string" in sql.title
    # node_modules is vendored in the census: its result is dropped
    assert [(e.path, e.line_start, e.line_end) for e in sql.evidence] == [
        ("app.py", 6, 6), ("db.py", 3, 3)]
    assert "count:2" in sql.tags and sql.effort and sql.effort_note
    ev = found[f"group:{EVAL_RULE}"]
    assert ev.severity == "medium"
    assert [(e.path, e.line_start) for e in ev.evidence] == [("app.py", 10)]
    assert "nosem" in (ev.evidence[0].note or "")
    assert not any(n.startswith("sast:") for n in scan.notes)


def test_excerpts_are_redacted(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    scan = _scan(eng)
    dumped = json.dumps([f.model_dump(mode="json") for f in _sast(scan)])
    assert "hunter2" not in dumped
    db = next(e for f in _sast(scan) for e in f.evidence if e.path == "db.py")
    # the URL's user and password are masked whole (UNVAR-127), before the secret rules run
    assert db.excerpt and "postgres://***@db.internal" in db.excerpt


# --- criterion 2: not checked without the binary or the rules -------------------------------

def _findings_doc(eng: Path) -> str:
    r = runner.invoke(app, ["run", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    return (eng / "tools" / "vuln" / "docs" / "findings.md").read_text(encoding="utf-8")


def test_with_no_rule_set_the_run_succeeds_and_says_not_checked(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    doc = _findings_doc(eng)
    not_analysed = doc.split("## Not analysed", 1)[1]
    assert "sast: not checked (the bundled rules are off and no rules directory" in not_analysed
    assert "scanners.sast.rules" in not_analysed
    assert _calls(tmp_path) == []  # never run without rules


def test_without_the_binary_the_run_succeeds_and_says_not_checked(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # no opengrep here
    doc = _findings_doc(eng)
    assert "sast: not checked (opengrep not installed" in doc.split("## Not analysed", 1)[1]


def test_missing_rules_directory_is_not_checked(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(tmp_path / "nowhere")})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    scan = _scan(eng)
    assert any(n.startswith("sast: not checked (rules directory not found") for n in scan.notes)
    assert _calls(tmp_path) == []


def test_relative_rules_resolve_against_the_engagement(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": "rules"})
    rules = eng / "rules"
    rules.mkdir()
    (rules / "r.yaml").write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    _scan(eng)
    argv = _calls(tmp_path)[0]["argv"]
    assert argv[argv.index("--config") + 1] == str(rules.resolve())


def test_failed_or_garbled_opengrep_is_a_note(tmp_path, monkeypatch):
    rules = _rules(tmp_path)
    bad = subprocess.CompletedProcess([], 2, b'{"results": [], "errors": [{"message": "bad '
                                             b'rule"}]}', b"")
    note = run_opengrep(tmp_path, rules, which=lambda t: t, run=lambda *a, **k: bad).note
    assert note == "opengrep failed: bad rule"
    garbled = subprocess.CompletedProcess([], 0, b"not json", b"")
    note = run_opengrep(tmp_path, rules, which=lambda t: t, run=lambda *a, **k: garbled).note
    assert note and note.startswith("opengrep output unreadable")


# --- criterion 3: no network ----------------------------------------------------------------

def test_command_uses_only_the_local_rules_and_stays_offline(tmp_path):
    rules = _rules(tmp_path)
    cmd = opengrep_command(tmp_path / "src", rules)
    assert cmd[:2] == ["opengrep", "scan"] and cmd[-1] == str(tmp_path / "src")
    assert cmd.count("--config") == 1 and cmd[cmd.index("--config") + 1] == str(rules)
    assert "--disable-version-check" in cmd and "--json" in cmd
    joined = " ".join(a for a in cmd if not a.startswith("--exclude="))
    for registry in ("auto", "p/", "r/", "s/", "://", "git+", "--metrics", "--pro"):
        assert registry not in joined.replace(str(tmp_path), "")


@pytest.mark.parametrize("value", ["auto", "p/python", "r/python.lang.security", "s/x",
                                   "https://example.com/rules.yml", "git+https://x.io/r.git",
                                   "http://intranet/rules"])
def test_registry_and_url_rules_are_rejected(tmp_path, monkeypatch, value):
    monkeypatch.chdir(tmp_path)  # a local folder named like the value must not count either
    Path(value.split(":", 1)[0]).mkdir(parents=True, exist_ok=True)
    calls = []
    out = run_opengrep(tmp_path, value, which=lambda t: t,
                       run=lambda *a, **k: calls.append(a))
    assert out.results == [] and calls == []
    assert out.note and "not a local rules directory" in out.note


def test_opengrep_runs_in_its_own_empty_directory_without_rule_variables(tmp_path,
                                                                         monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    here = tmp_path / "consultant"
    here.mkdir()
    (here / ".semgrepignore").write_text("*\n", encoding="utf-8")
    monkeypatch.chdir(here)
    monkeypatch.setenv("SEMGREP_RULES", "p/default")
    monkeypatch.setenv("OPENGREP_APP_TOKEN", "x")
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    _scan(eng)
    (call,) = _calls(tmp_path)
    assert Path(call["cwd"]).resolve() != here.resolve() and call["cwd_files"] == []
    assert not Path(call["cwd"]).exists()
    assert call["env"] == ["SEMGREP_LOG_FILE"]  # our own: in the run's folder


# --- criterion 4: ignore files and nosem comments are suppressions --------------------------

def test_ignore_files_and_nosem_comments_are_reported_and_disregarded(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    scan = _scan(eng)
    (sup,) = [f for f in _sast(scan) if "suppression" in f.tags]
    places = {(e.path, e.line_start) for e in sup.evidence}
    assert places == {(".semgrepignore", None), ("app.py", 10)}
    assert "nosemgrep" in next(e.excerpt for e in sup.evidence if e.path == "app.py")
    argv = _calls(tmp_path)[0]["argv"]
    for flag in ("--disable-nosem", "--x-ignore-semgrepignore-files", "--no-git-ignore"):
        assert flag in argv


def test_suppressions_are_reported_even_when_opengrep_did_not_run(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # no opengrep here
    scan = _scan(eng)
    assert [f.title for f in _sast(scan)] == ["Opengrep suppressions in the source"]


# --- criterion 5: grouped, capped, matched by scanner and rule ------------------------------

def test_results_are_capped_by_max_evidence(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path)), "max_evidence": 1})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    scan = _scan(eng)
    sql = next(f for f in _sast(scan) if f"group:{SQL_RULE}" in f.tags)
    assert len(sql.evidence) == 1 and "count:2" in sql.tags
    assert "first 1 of 2" in sql.summary


def test_reaudit_matches_by_scanner_and_rule(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    before = next(f for f in _sast(_scan(eng)) if f"group:{SQL_RULE}" in f.tags)
    assert group_of(before) == f"sast.{SQL_RULE}"
    moved = {**CANNED, "results": [_result(SQL_RULE, "db.py", 3, "x", "ERROR")]}
    fake_opengrep(tmp_path, moved)
    after = next(f for f in _sast(_scan(eng, "--force"))
                 if f"group:{SQL_RULE}" in f.tags)
    (entry,) = match_findings([before], [after], drift=5)
    assert entry.matched_by in ("id", "group") and entry.group == f"sast.{SQL_RULE}"
    assert entry.previous_count == 2 and entry.count == 1


def test_changed_rules_rescan(tmp_path, monkeypatch):
    rules = _rules(tmp_path)
    eng = _engagement(tmp_path, {"rules": str(rules)})
    monkeypatch.setenv("PATH", f"{fake_opengrep(tmp_path)}{os.pathsep}{os.environ['PATH']}")
    _scan(eng)
    _scan(eng)
    assert len(_calls(tmp_path)) == 1  # fresh: not rerun
    (rules / "python.yml").write_text("rules: []\n", encoding="utf-8")
    _scan(eng)
    assert len(_calls(tmp_path)) == 2


# --- criterion 6: scanners list -------------------------------------------------------------

def test_scanners_list_shows_sast_and_its_options():
    r = runner.invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    line = next(line for line in r.output.splitlines() if " sast " in line)
    assert "bundled=True" in line and "rules=" in line and "max_evidence=25" in line


# --- review fixes ----------------------------------------------------------------------------

def test_noopengrep_comments_are_suppressions_too(tmp_path):
    """Opengrep 1.15 added `noopengrep` to its default nosem markers (`nosem`, `nosemgrep`)."""
    eng = _engagement(tmp_path, None)
    src = eng / "tools" / "vuln" / "source"  # `add --files` copied the source here
    (src / "db.py").write_text(DB_PY + "x = eval(q)  # noopengrep: rules.eval\n",
                               encoding="utf-8")
    scan = _scan(eng)
    (sup,) = [f for f in _sast(scan) if "suppression" in f.tags]
    assert any("noopengrep" in (e.excerpt or "") for e in sup.evidence)


@pytest.mark.parametrize("errors", [5, "boom", {"message": "x"}, None])
def test_malformed_errors_never_raise(tmp_path, errors):
    rules = _rules(tmp_path)
    out = json.dumps({"results": [], "errors": errors}).encode()
    proc = subprocess.CompletedProcess([], 1, out, b"")
    out = run_opengrep(tmp_path, rules, which=lambda t: t, run=lambda *a, **k: proc)
    assert out.results == [] and out.note is None and isinstance(out.errors, list)


def test_unreadable_rule_file_does_not_break_the_inputs_hash(tmp_path, monkeypatch):
    from unvarnish.scanners.opengrep import rules_digest

    rules = _rules(tmp_path)
    good = rules_digest(str(rules), None)

    def boom(self):
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "read_bytes", boom)
    bad = rules_digest(str(rules), None)
    assert bad and bad != good


@pytest.mark.parametrize("value", ["~nosuchuser_zz_unvar/rules", "rules\x00dir", "x" * 5000])
def test_an_unusable_rules_path_is_not_checked_and_never_raises(tmp_path, value):
    # A config typo must not fail the scan phase: resolve_rules runs in the scan's inputs
    # hash, outside the per-scanner guard, so it degrades to "not checked" (QC on UNVAR-89).
    from unvarnish.scanners.opengrep import resolve_rules, rules_digest

    rules, note = resolve_rules(value, tmp_path)
    assert rules is None and note
    assert rules_digest(value, tmp_path) == ""



def test_a_message_from_a_data_file_never_reaches_the_finding(tmp_path, monkeypatch):
    # UNVAR-244: a rule's message can quote what it matched, and in a data file that is a row
    src = tmp_path / "vuln"
    src.mkdir()
    (src / "rows.csv").write_text("name,email\nalice,alice@client.example\n", encoding="utf-8")
    only_csv = _result("rules.email-in-data", "rows.csv", 2, "alice,alice@client.example",
                       "WARNING")
    only_csv["extra"]["message"] = "found alice@client.example"
    mixed_csv = _result(SQL_RULE, "rows.csv", 2, "alice,alice@client.example", "ERROR")
    mixed_csv["extra"]["message"] = "row alice@client.example"
    output = dict(CANNED, results=[only_csv, mixed_csv,
                                   _result(SQL_RULE, "db.py", 3, DB_PY.splitlines()[2],
                                           "ERROR")])
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    monkeypatch.setenv("PATH",
                       f"{fake_opengrep(tmp_path, output)}{os.pathsep}{os.environ['PATH']}")
    found = {f.tags[1]: f for f in _sast(_scan(eng)) if "opengrep" in f.tags}
    dumped = json.dumps([f.model_dump(mode="json") for f in found.values()])
    assert "alice@client.example" not in dumped
    # every message came from the data file: the rule id stands in
    assert "rules.email-in-data" in found["group:rules.email-in-data"].summary
    assert [e.path for e in found["group:rules.email-in-data"].evidence] == ["rows.csv"]
    # a message from a code file is still used
    assert "untrusted input reaches a dangerous call" in found[f"group:{SQL_RULE}"].summary


# --- UNVAR-287: files Opengrep does not read --------------------------------------------------

def _skip(path: str, reason: str = "exceeded_size_limit") -> dict:
    return {"path": f"__ROOT__/{path}", "reason": reason, "details": "x"}


def _fake_runs(root: Path, *outputs: dict):
    """A `run` that answers each Opengrep call with the next output, and the commands it got."""
    commands: list[list[str]] = []

    def run(command, **kw):
        out = outputs[len(commands)]
        commands.append(command)
        text = json.dumps(out).replace("__ROOT__", str(root.resolve()))
        return subprocess.CompletedProcess(command, out.get("code", 0), text.encode(), b"")
    return run, commands


def _limit(command: list[str]) -> str:
    flag = "--max-target-bytes="
    return next(a for a in command if a.startswith(flag)).removeprefix(flag)


@pytest.fixture
def version_2(monkeypatch):
    monkeypatch.setattr(opengrep, "opengrep_version", lambda which=None: "2.2.0")


def test_a_file_too_large_to_follow_across_files_is_read_on_its_own(tmp_path, version_2):
    root = tmp_path / "src"
    root.mkdir()
    (root / "big.php").write_bytes(b"x" * 1_000_001)
    (root / "huge.php").write_bytes(b"x" * 5_000_001)
    (root / "-odd.php").write_bytes(b"x" * 1_000_001)
    first = {"results": [_result("r", "a.php", 1, "a", "ERROR")], "errors": [],
             "paths": {"skipped": [_skip("big.php"), _skip("huge.php"), _skip("-odd.php"),
                                   _skip("vendor", "cli_exclude_flags_match")]}}
    second = {"results": [_result("r", "big.php", 9, "b", "ERROR")],
              "errors": [{"message": "Timeout"}],
              "paths": {"skipped": [_skip("-odd.php",
                                          "analysis_failed_parser_or_internal_error")]}}
    run, commands = _fake_runs(root, first, second)
    out = run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
    assert [r["path"] for r in out.results] == ["a.php", "big.php"]
    assert out.errors == ["Timeout"]
    assert out.skipped == {"huge.php": "exceeded_size_limit",
                           "-odd.php": "analysis_failed_parser_or_internal_error"}
    assert [_limit(c) for c in commands] == ["1000000", "5000000"]
    assert ["--enable-interfile" in c for c in commands] == [True, False]
    assert commands[0][-1] == str(root)
    assert commands[1][-2:] == [str(root / "-odd.php"), str(root / "big.php")]


def test_without_a_large_file_opengrep_runs_once(tmp_path, version_2):
    root = tmp_path / "src"
    root.mkdir()
    run, commands = _fake_runs(root, {"results": [], "paths": {"scanned": []}})
    out = run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
    assert len(commands) == 1 and "--verbose" in commands[0] and out.skipped == {}


def test_a_failed_run_of_the_large_files_keeps_the_rest(tmp_path, version_2):
    root = tmp_path / "src"
    root.mkdir()
    (root / "big.php").write_bytes(b"x" * 1_000_001)
    run, _ = _fake_runs(root, {"results": [_result("r", "a.php", 1, "a", "ERROR")],
                               "paths": {"skipped": [_skip("big.php")]}},
                        {"code": 2, "errors": [{"message": "out of memory"}]})
    out = run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
    assert out.note is None and len(out.results) == 1
    assert out.large_failed == ["big.php"] and "out of memory" in out.large_note


def test_a_large_file_gone_since_the_first_run_does_not_stop_the_others(tmp_path, version_2):
    """Opengrep refuses a whole run that names a missing file."""
    root = tmp_path / "src"
    root.mkdir()
    (root / "big.php").write_bytes(b"x" * 1_000_001)
    run, commands = _fake_runs(
        root, {"results": [], "paths": {"skipped": [_skip("big.php"), _skip("gone.php")]}},
        {"results": []})
    out = run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
    assert commands[1][-1] == str(root / "big.php") and str(root / "gone.php") not in commands[1]
    assert out.skipped == {"gone.php": "nonexistent_file"} and out.large_failed == []


def test_a_skipped_path_outside_the_source_is_never_read(tmp_path, version_2):
    root = tmp_path / "src"
    root.mkdir()
    (tmp_path / "other.php").write_bytes(b"x" * 1_000_001)
    run, commands = _fake_runs(
        root, {"results": [], "paths": {"skipped": [_skip("../other.php")]}})
    out = run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
    assert len(commands) == 1 and out.skipped == {}


@pytest.mark.parametrize("raised", [OSError(7, "Argument list too long"), RunInterrupted("x")])
def test_what_ends_the_run_of_the_large_files(tmp_path, version_2, monkeypatch, raised):
    """Too many names for one command line is a note; Ctrl-C stops the scan. Neither leaves the
    temporary folder."""
    root, temp = tmp_path / "src", tmp_path / "temp"
    root.mkdir()
    temp.mkdir()
    monkeypatch.setattr(opengrep.tempfile, "tempdir", str(temp))
    (root / "big.php").write_bytes(b"x" * 1_000_001)
    first, _ = _fake_runs(root, {"results": [], "paths": {"skipped": [_skip("big.php")]}})

    def run(command, **kw):
        if "--enable-interfile" in command:
            return first(command, **kw)
        raise raised

    if isinstance(raised, RunInterrupted):
        with pytest.raises(RunInterrupted):
            run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
    else:
        out = run_opengrep(root, _rules(tmp_path), which=lambda t: t, run=run)
        assert out.large_failed == ["big.php"] and "Argument list too long" in out.large_note
    assert list(temp.iterdir()) == []


def test_with_two_rule_sets_a_note_says_which_did_not_read_the_large_files(
        tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"bundled": True, "rules": str(_rules(tmp_path))})
    monkeypatch.setattr(sast, "unavailable", lambda: None)
    monkeypatch.setattr(sast, "run_bundled", lambda root: opengrep.OpengrepRun())
    monkeypatch.setattr(sast, "run_opengrep", lambda root, rules, base: opengrep.OpengrepRun(
        large_failed=["app.py"], large_note="opengrep failed: not finished after 30 minutes"))
    assert [n for n in _scan(eng).notes if n.startswith("sast: ")] == [
        "sast: 1 file over 1 MB not scanned with scanners.sast.rules (opengrep failed: not "
        "finished after 30 minutes): `app.py`"]


def test_a_within_file_run_reads_files_up_to_the_limit_of_the_other_scanners(tmp_path):
    assert _limit(opengrep_command(tmp_path, "rules")) == str(MAX_SCAN_BYTES)


@pytest.mark.parametrize("paths", [None, [], {"skipped": None}, {"skipped": "x"},
                                   {"skipped": [None, 3, {}, {"path": None}, {"path": "a"}]}])
def test_malformed_skips_never_raise(tmp_path, version_2, paths):
    run, _ = _fake_runs(tmp_path, {"results": [], "paths": paths})
    out = run_opengrep(tmp_path, _rules(tmp_path), which=lambda t: t, run=run)
    assert out.note is None and set(out.skipped.values()) <= {"unknown"}


def test_files_that_were_not_read_are_named_under_not_analysed(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})
    src = tmp_path / "acme" / "tools" / "vuln" / "source"
    for i in range(7):
        (src / f"huge{i}.py").write_text("x = 1\n" * 900_000, encoding="utf-8")
    (src / "rows.csv").write_text("a,b\n" * 1_300_000, encoding="utf-8")
    (src / "static").mkdir(exist_ok=True)
    (src / "static" / "app.min.js").write_text("a=1;\n", encoding="utf-8")
    skipped = [*(_skip(f"huge{i}.py") for i in range(7)), _skip("rows.csv"),
               _skip("node_modules/x/index.js"),
               _skip("app.py", "analysis_failed_parser_or_internal_error"),
               _skip("static/app.min.js", "always_skipped"),
               _skip("db.py", "insufficient_permissions")]
    bindir = fake_opengrep(tmp_path, {**CANNED, "paths": {"skipped": skipped}})
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    notes = [n for n in _scan(eng).notes if n.startswith("sast: ")]
    assert notes == [
        "sast: 1 file minified (`.min.js`), which Opengrep never reads: `static/app.min.js`",
        "sast: 1 file not scanned in full (a rule timed out or Opengrep could not read all the "
        "code): `app.py`",
        "sast: 7 files over 5 MB not scanned: `huge0.py`, `huge1.py`, `huge2.py`, `huge3.py`, "
        "`huge4.py` and 2 more",
        "sast: 1 file skipped by Opengrep (insufficient permissions): `db.py`"]
    doc = _findings_doc(eng)
    assert "7 files over 5 MB not scanned" in doc and "rows.csv" not in "".join(notes)


def test_a_stored_scan_runs_again_when_what_a_run_reads_changes(tmp_path, monkeypatch):
    rules = str(_rules(tmp_path))
    before = opengrep.rules_digest(rules, None)
    monkeypatch.setattr(opengrep, "RUN_VERSION", "before")
    assert opengrep.rules_digest(rules, None) != before
    assert opengrep.rules_digest(None, None) == ""
