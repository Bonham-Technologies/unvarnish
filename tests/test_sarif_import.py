"""SARIF import: results from scanners the client already runs (UNVAR-178).

Every string in a SARIF file is untrusted: the fixtures below carry headings, tables, links,
control and bidi characters and secrets in the places a hostile file could put them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from tests.conftest import LEAKED_KEY
from unvarnish.analysis.delta import group_of, match_findings
from unvarnish.cli import app
from unvarnish.config import ConfigError, load_config
from unvarnish.engagement import Engagement
from unvarnish.scanners import builtin_scanners
from unvarnish.scanners import external as ext
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.schemas.inventory import Census
from unvarnish.schemas.scan import ScannerFindings

runner = CliRunner()
FIXTURES = Path(__file__).parent / "fixtures" / "sarif"
HAVE_PANDOC = shutil.which("pandoc") is not None
TOOL = "vuln"

APP_PY = (
    "import sqlite3\n"
    "from flask import Flask, request\n"
    'PASSWORD = "changeme"\n'
    "app = Flask(__name__)\n"
    "def find(db):\n"
    "    return db.execute(\"SELECT * FROM users WHERE name = '\" + request.args[\"n\"] + \"'\")\n"
    '@app.route("/hello")\n'
    "def hello():\n"
    '    return "<p>" + request.args["name"] + "</p>"\n'
)
SOURCE = {
    "app.py": APP_PY,
    "requirements.txt": "flask==2.3.2\nrequests==2.25.0\n",
    "Dockerfile": 'FROM python:3.12\nCOPY . /app\nCMD ["python", "/app/app.py"]\n',
    "infra/main.tf": ('resource "aws_s3_bucket" "reports" {\n  bucket = "acme-reports"\n'
                      '  acl    = "public-read"\n}\n'),
    "node_modules/leftpad/index.js": "module.exports = s => s;\n",
}
TITLE_RE = re.compile(r"^Imported scanner result: `([^`]*)` rule `([^`]*)`$")


def _engagement(tmp_path: Path, external: dict | None = None) -> Path:
    src = tmp_path / "src"
    for rel, text in SOURCE.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(text, encoding="utf-8")
    eng = tmp_path / "acme"
    assert runner.invoke(app, ["init", str(eng), "--client", "Acme"]).exit_code == 0
    r = runner.invoke(app, ["add", TOOL, "--files", str(src), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    if external is not None:
        _set_external(eng, external)
    return eng


def _set_external(eng: Path, external: dict) -> None:
    cfg_file = eng / "engagement.yaml"
    cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    cfg.setdefault("scanners", {})["external"] = external
    cfg_file.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")


def _add(eng: Path, *args: str):
    return runner.invoke(app, ["add-results", *args, "-e", str(eng)])


def _added(eng: Path) -> Path:
    return eng / "tools" / TOOL / "results" / "added"


def _mirrors(eng: Path) -> Path:
    return eng / "tools" / TOOL / "results" / "config"


def _scan(eng: Path, *extra: str) -> ScannerFindings:
    for phase in ("inventory", "git"):
        r = runner.invoke(app, ["run", "--phase", phase, "-e", str(eng)])
        assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["run", "--phase", "scan", *extra, "-e", str(eng)])
    assert r.exit_code == 0, r.output
    return _artifact(eng)


def _artifact(eng: Path) -> ScannerFindings:
    path = eng / "tools" / TOOL / "inventory" / "scanner-findings.json"
    return ScannerFindings.model_validate(json.loads(path.read_text(encoding="utf-8"))["data"])


def _imported(scan: ScannerFindings) -> list:
    return [f for f in scan.findings if f.scanner == "external"]


def _by_rule(scan: ScannerFindings) -> dict[tuple[str, str], object]:
    out = {}
    for f in _imported(scan):
        m = TITLE_RE.match(f.title)
        if m:
            out[(m.group(1), m.group(2))] = f
    return out


def _doc(eng: Path) -> str:
    r = runner.invoke(app, ["run", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    return (eng / "tools" / TOOL / "docs" / "findings.md").read_text(encoding="utf-8")


def _sarif(results: list, rules: list | None = None, name: object = "Probe",
           version: object = "1.0.0", **run: object) -> dict:
    driver: dict = {"name": name, "version": version, "rules": rules or []}
    return {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results,
                                          **run}]}


def _result(rule_id: str, uri: object = "app.py", line: object = 6, message: object = "found it",
            **extra: object) -> dict:
    region = {"startLine": line} if line is not None else {}
    loc = {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}
    return {"ruleId": rule_id, "message": {"text": message}, "locations": [loc], **extra}


def _place(eng: Path, name: str, doc: object) -> Path:
    """A results file put into results/added by hand, past add-results' own checks."""
    folder = _added(eng)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    data = doc if isinstance(doc, bytes) else json.dumps(doc).encode("utf-8")
    path.write_bytes(data)
    return path


def _all_fixtures(eng: Path) -> None:
    for name in ("trivy", "checkov", "codeql", "bandit"):
        r = _add(eng, TOOL, str(FIXTURES / f"{name}.sarif"))
        assert r.exit_code == 0, r.output


# --- criterion 1: add-results copies the file into the tool folder --------------------------

def test_add_results_copies_the_file_into_the_tool_folder(tmp_path):
    eng = _engagement(tmp_path)
    r = _add(eng, TOOL, str(FIXTURES / "trivy.sarif"))
    assert r.exit_code == 0, r.output
    stored = _added(eng) / "trivy.sarif"
    assert stored.read_bytes() == (FIXTURES / "trivy.sarif").read_bytes()
    assert "trivy.sarif" in r.output
    assert str(FIXTURES) not in r.output  # never an absolute local path


def test_add_results_refuses_an_unknown_tool(tmp_path):
    eng = _engagement(tmp_path)
    r = _add(eng, "nosuch", str(FIXTURES / "trivy.sarif"))
    assert r.exit_code == 2
    assert "nosuch" in r.output and "Traceback" not in r.output
    assert not (eng / "tools" / "nosuch").exists()


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "fifo", "not-json",
                                  "wrong-version", "no-runs", "oversized"])
def test_add_results_refuses_a_bad_file_with_one_line(tmp_path, monkeypatch, kind):
    eng = _engagement(tmp_path)
    bad = tmp_path / "in" / "bad.sarif"
    bad.parent.mkdir()
    if kind == "directory":
        bad.mkdir()
    elif kind == "symlink":
        bad.symlink_to(FIXTURES / "trivy.sarif")
    elif kind == "fifo":
        os.mkfifo(bad)
    elif kind == "not-json":
        bad.write_text("{not json", encoding="utf-8")
    elif kind == "wrong-version":
        bad.write_text(json.dumps({"version": "2.0.0", "runs": []}), encoding="utf-8")
    elif kind == "no-runs":
        bad.write_text(json.dumps({"version": "2.1.0"}), encoding="utf-8")
    elif kind == "oversized":
        monkeypatch.setattr(ext, "MAX_FILE_BYTES", 100)
        shutil.copy(FIXTURES / "trivy.sarif", bad)
    r = _add(eng, TOOL, str(bad))
    assert r.exit_code == 2, r.output
    assert "Traceback" not in r.output
    assert len([ln for ln in r.output.splitlines() if ln.strip()]) == 1, r.output
    assert str(tmp_path) not in r.output
    assert not _added(eng).exists() or not any(_added(eng).iterdir())


def test_identical_content_is_imported_once(tmp_path):
    eng = _engagement(tmp_path)
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif")).exit_code == 0
    r = _add(eng, TOOL, str(FIXTURES / "trivy.sarif"))
    assert r.exit_code == 0 and "already imported" in r.output
    assert sorted(p.name for p in _added(eng).iterdir()) == ["trivy.sarif"]


def test_different_content_under_a_stored_name_needs_replace_or_as(tmp_path):
    eng = _engagement(tmp_path)
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif")).exit_code == 0
    other = tmp_path / "elsewhere" / "trivy.sarif"
    other.parent.mkdir()
    shutil.copy(FIXTURES / "bandit.sarif", other)
    r = _add(eng, TOOL, str(other))
    assert r.exit_code == 2 and "--replace" in r.output and "--as" in r.output
    assert (_added(eng) / "trivy.sarif").read_bytes() == (FIXTURES / "trivy.sarif").read_bytes()
    r = _add(eng, TOOL, str(other), "--as", "Bandit Nightly")
    assert r.exit_code == 0, r.output
    assert (_added(eng) / "bandit-nightly.sarif").read_bytes() == other.read_bytes()
    r = _add(eng, TOOL, str(other), "--replace")
    assert r.exit_code == 0, r.output
    assert (_added(eng) / "trivy.sarif").read_bytes() == other.read_bytes()


@pytest.mark.parametrize(("given", "stored"), [
    ("trivy.sarif", "trivy.sarif"),
    ("Trivy Report (1).SARIF.json", "trivy-report-1.sarif"),
    ("-rf.sarif", "rf.sarif"),
    ("__init__.sarif", "init.sarif"),
    ("../../etc/passwd", "passwd.sarif"),
    ("a" * 100 + ".sarif", "a" * 64 + ".sarif"),
    ("---.sarif", None),
    ("_.sarif", None),
    ("日本.sarif", None),
    ("", None),
])
def test_stored_names_are_reduced(given, stored):
    assert ext.stored_name(given) == stored


def test_a_name_empty_after_reduction_is_refused(tmp_path):
    eng = _engagement(tmp_path)
    src = tmp_path / "in" / "---.sarif"
    src.parent.mkdir()
    shutil.copy(FIXTURES / "trivy.sarif", src)
    r = _add(eng, TOOL, str(src))
    assert r.exit_code == 2 and "--as" in r.output
    r = _add(eng, TOOL, str(FIXTURES / "trivy.sarif"), "--as", "...")
    assert r.exit_code == 2


def test_list_and_remove(tmp_path):
    eng = _engagement(tmp_path)
    (eng / "scans").mkdir()
    shutil.copy(FIXTURES / "checkov.sarif", eng / "scans" / "checkov.sarif")
    _set_external(eng, {"sarif": [{"tool": TOOL, "file": "scans/checkov.sarif"}]})
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif")).exit_code == 0
    _scan(eng)
    r = _add(eng, TOOL, "--list")
    assert r.exit_code == 0, r.output
    assert "trivy.sarif" in r.output and "added" in r.output
    assert "scans/checkov.sarif" in r.output and "config" in r.output
    # an exact name from the listing only
    for wrong in ("trivy", "TRIVY.sarif", "../added/trivy.sarif", "*"):
        r = _add(eng, TOOL, "--remove", wrong)
        assert r.exit_code == 2 and "--list" in r.output, wrong
    mirror = next(_mirrors(eng).iterdir()).name
    r = _add(eng, TOOL, "--remove", mirror)  # config mirrors go by editing the config
    assert r.exit_code == 2
    r = _add(eng, TOOL, "--remove", "trivy.sarif")
    assert r.exit_code == 0, r.output
    assert not (_added(eng) / "trivy.sarif").exists()


def test_add_results_takes_one_action(tmp_path):
    eng = _engagement(tmp_path)
    assert _add(eng, TOOL).exit_code == 2
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif"), "--list").exit_code == 2
    assert _add(eng, TOOL, "--list", "--remove", "x.sarif").exit_code == 2
    assert _add(eng, TOOL, "--list", "--replace").exit_code == 2


def test_add_results_refuses_a_held_lock(tmp_path):
    eng = _engagement(tmp_path)
    from datetime import timedelta

    from unvarnish.lock import EngagementLock

    lock = EngagementLock(Engagement.load(eng).lock_file, command="run",
                          stale_after=timedelta(minutes=30))
    lock.acquire()
    try:
        r = _add(eng, TOOL, str(FIXTURES / "trivy.sarif"))
        assert r.exit_code == 2 and "Traceback" not in r.output
    finally:
        lock.release()


# --- criterion 2: findings with producer, version, rule, file:line and severity ----------------

def test_scan_turns_each_tools_results_into_findings(tmp_path):
    eng = _engagement(tmp_path)
    _all_fixtures(eng)
    scan = _scan(eng)
    found = _by_rule(scan)
    assert set(found) == {
        ("Trivy", "CVE-2023-32681"), ("Trivy", "DS002"),
        ("Checkov", "CKV_AWS_20"), ("Checkov", "CKV_AWS_18"), ("Checkov", "CKV2_AWS_6"),
        ("Checkov", "CKV_AWS_145"),
        ("CodeQL", "py/sql-injection"), ("CodeQL", "py/reflective-xss"),
        ("Bandit", "B105"), ("Bandit", "B608"),
    }
    for f in _imported(scan):
        assert f.source == "scanner" and f.scanner == "external"
        assert f.tags[0].startswith("group:") and "sarif" in f.tags
        assert f.effort == ("S" if "suppression" in f.tags else "M") and f.effort_note
    cve = found[("Trivy", "CVE-2023-32681")]
    assert cve.severity == "medium"  # security-severity 6.1
    assert [(e.path, e.line_start) for e in cve.evidence] == [("requirements.txt", 2)]
    assert "producer:Trivy" in cve.tags and "producer-version:0.50.1" in cve.tags
    assert "count:1" in cve.tags
    assert "`0.50.1`" in cve.summary and "`CVE-2023-32681`" in cve.summary
    assert cve.evidence[0].excerpt == "requests==2.25.0"  # from our own copy of the source
    assert found[("Trivy", "DS002")].severity == "high"  # security-severity 8.0
    # CodeQL: rules under the tool extension, found through the toolComponent index
    sql = found[("CodeQL", "py/sql-injection")]
    assert sql.severity == "high" and sql.cwe == ["CWE-89"]  # 8.8
    assert [(e.path, e.line_start) for e in sql.evidence] == [("app.py", 6)]
    xss = found[("CodeQL", "py/reflective-xss")]
    assert xss.severity == "medium" and xss.cwe == ["CWE-79", "CWE-116"]  # cwe-079
    assert "Reflected server-side cross-site scripting" in xss.summary
    # Bandit: level only; an absolute file URI maps to the census path it ends with
    assert found[("Bandit", "B105")].severity == "low"  # note
    b608 = found[("Bandit", "B608")]
    assert b608.severity == "medium" and b608.cwe == ["CWE-89"]
    assert [(e.path, e.line_start) for e in b608.evidence] == [("app.py", 6)]
    # Checkov: level error; no level and no default means warning; a rule default applies
    assert found[("Checkov", "CKV_AWS_20")].severity == "high"
    assert found[("Checkov", "CKV2_AWS_6")].severity == "medium"
    assert found[("Checkov", "CKV_AWS_145")].severity == "low"
    tf = found[("Checkov", "CKV_AWS_20")].evidence[0]
    assert (tf.path, tf.line_start, tf.line_end) == ("infra/main.tf", 1, 4)
    imports = {i.file: i for i in scan.imports}
    assert set(imports) == {"trivy.sarif", "checkov.sarif", "codeql.sarif", "bandit.sarif"}
    assert imports["trivy.sarif"].producer == "Trivy"
    assert imports["trivy.sarif"].version == "0.50.1"
    assert imports["trivy.sarif"].run_date == "2026-11-28T09:15:00+00:00"
    assert imports["codeql.sarif"].version == "2.17.6" and imports["codeql.sarif"].run_date is None
    assert imports["bandit.sarif"].run_date == "2026-11-30T14:05:22+00:00"
    assert imports["checkov.sarif"].skipped == 1  # a "pass" result


@pytest.mark.parametrize(("props", "level", "severity"), [
    ({"security-severity": "9.0"}, "note", "critical"),
    ({"security-severity": "10"}, None, "critical"),
    ({"security-severity": "99"}, None, "critical"),  # clamped to 10
    ({"security-severity": "7.0"}, None, "high"),
    ({"security-severity": "4"}, "error", "medium"),
    ({"security-severity": "0.1"}, "error", "low"),
    ({"security-severity": "0"}, "error", "high"),  # 0 falls back to the level
    ({"security-severity": "NaN"}, "warning", "medium"),
    ({"security-severity": "inf"}, "note", "low"),
    ({"security-severity": True}, "error", "high"),
    ({}, "none", "low"),
    ({}, "bogus", "medium"),
    ({}, None, "medium"),
])
def test_severity_from_security_severity_then_level(tmp_path, props, level, severity):
    eng = _engagement(tmp_path)
    res = _result("r1")
    if level is not None:
        res["level"] = level
    if props:
        res["properties"] = props
    _place(eng, "probe.sarif", _sarif([res]))
    (f,) = _imported(_scan(eng))
    assert f.severity == severity


def test_rule_level_and_security_severity_apply_when_the_result_has_none(tmp_path):
    eng = _engagement(tmp_path)
    rules = [{"id": "r1", "defaultConfiguration": {"level": "error"}},
             {"id": "r2", "properties": {"security-severity": "9.5"}}]
    _place(eng, "probe.sarif", _sarif([_result("r1"), _result("r2", line=9)], rules))
    found = _by_rule(_scan(eng))
    assert found[("Probe", "r1")].severity == "high"
    assert found[("Probe", "r2")].severity == "critical"


def test_out_of_range_rule_indexes_fall_back_to_the_rule_id(tmp_path):
    eng = _engagement(tmp_path)
    rules = [{"id": "r1", "name": "first", "defaultConfiguration": {"level": "error"}}]
    results = [
        _result("r1", ruleIndex=7),
        _result("r1", line=9, rule={"index": -1, "toolComponent": {"index": 5}}),
        _result("r1", line=3, ruleIndex="0"),
    ]
    _place(eng, "probe.sarif", _sarif(results, rules))
    (f,) = _imported(_scan(eng))
    assert f.severity == "high" and "count:3" in f.tags


# --- criterion 3: every imported string is untrusted ------------------------------------------

HOSTILE = "# Heading\n| a | b |\n|---|---|\n[click](https://evil.example/x) <b>x</b> *em*"


def test_markdown_in_imported_text_is_inert(tmp_path):
    eng = _engagement(tmp_path)
    rules = [{"id": "r1", "name": HOSTILE, "shortDescription": {"text": HOSTILE}}]
    results = [_result("r1", message=HOSTILE),
               _result("r1", line=9, message="‮evil‬ \x1b[31mred\x07 ok")]
    _place(eng, "probe.sarif", _sarif(results, rules, name=HOSTILE, version=HOSTILE))
    doc = _doc(eng)
    for line in doc.splitlines():
        assert not line.startswith(("# Heading", "| a | b")), line
    assert "|---|---|\n[click]" not in doc
    assert "[click](https://evil.example/x)" not in doc
    assert "<b>" not in doc and "*em*" not in doc
    assert "‮" not in doc and "\x1b" not in doc and "\x07" not in doc
    assert "U+202E" in doc
    (f,) = _imported(_artifact(eng))
    assert TITLE_RE.match(f.title)
    if HAVE_PANDOC:
        html = subprocess.run(["pandoc", "-f", "gfm-raw_html", "-t", "html"], input=doc,
                              capture_output=True, text=True, check=True).stdout
        assert "evil.example" in html and 'href="https://evil.example' not in html
        assert "<h1>Heading" not in html


def test_exports_carry_no_raw_control_or_bidi_characters(tmp_path):
    eng = _engagement(tmp_path)
    nasty = "a‮b⁦c\x1bd\x00e\x7ff​g"
    rules = [{"id": "r1", "name": nasty}]
    _place(eng, "probe.sarif", _sarif([_result("r1", message=nasty)], rules, name=nasty,
                                      version=nasty))
    _doc(eng)
    r = runner.invoke(app, ["export", "--format", "sarif", "--format", "csv", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    out = list((eng / "exports").rglob("*.sarif")) + list((eng / "exports").rglob("*.csv"))
    assert len(out) == 2
    for path in out:
        text = path.read_text(encoding="utf-8")
        assert "Imported scanner result" in text
        for ch in ("‮", "⁦", "\x1b", "\x00", "\x7f", "​"):
            assert ch not in text, (path.name, repr(ch))


def test_a_secret_in_an_imported_message_is_redacted(tmp_path):
    eng = _engagement(tmp_path)
    rules = [{"id": "r1", "name": f"key {LEAKED_KEY}"}]
    res = _result("r1", message=f"AWS key {LEAKED_KEY} committed")
    res["suppressions"] = [{"justification": f"rotated {LEAKED_KEY}"}]
    _place(eng, "probe.sarif", _sarif([res], rules, name="Probe"))
    doc = _doc(eng)
    dumped = json.dumps(_artifact(eng).model_dump(mode="json"))
    assert LEAKED_KEY not in dumped and LEAKED_KEY not in doc
    assert "redacted" in dumped


# Values no built-in secrets rule recognises, so only named-value and bearer masking hide
# them (UNVAR-236).
NAMED_VALUES = {
    "password=": ("pw", "Vq8tLm3Rx", "password={} found in the request handler"),
    "bandit": ("b105", "Xk4pZ7a", "Possible hardcoded password: '{}'"),
    "env": ("env", "Hy6nQw2Je", "DB_PASSWORD={} is set in the image"),
    "aws": ("aws", "Rt5uIo9Pa", "aws_secret_access_key = {} in the profile"),
    "bearer": ("bearer", "Zm9vYmFyYmF6cXV4", "sends Authorization: Bearer {} upstream"),
}
READABLE = "Use of a weak MD5 hash for the session id; prefer SHA-256"


def _named_value_engagement(tmp_path: Path) -> tuple[Path, list[str]]:
    eng = _engagement(tmp_path)
    results, rules, values = [], [], []
    for line, (rule, value, shape) in enumerate(NAMED_VALUES.values(), start=1):
        results.append(_result(rule, line=line, message=shape.format(value)))
        values.append(value)
    # the same shapes in a rule's description and name, which stand in for an empty message
    # (the importer reads shortDescription; fullDescription is never imported)
    rules.append({"id": "desc", "shortDescription": {
        "text": "Bearer QmVhcmVyVG9rZW4x leaked, api_key=Lw3dKe8Zq hardcoded"}})
    results.append(_result("desc", line=6, message=""))
    rules.append({"id": "named", "name": "token: Nb5vCx1Mz"})
    results.append(_result("named", line=7, message=""))
    rules.append({"id": "plain", "name": "weak-hash"})
    results.append(_result("plain", line=8, message=READABLE))
    values += ["QmVhcmVyVG9rZW4x", "Lw3dKe8Zq", "Nb5vCx1Mz"]
    sarif = tmp_path / "t.sarif"
    sarif.write_text(json.dumps(_sarif(results, rules)), encoding="utf-8")
    r = _add(eng, TOOL, str(sarif))
    assert r.exit_code == 0, r.output
    return eng, values


def test_named_values_and_bearer_tokens_in_imported_text_are_masked(tmp_path):
    eng, values = _named_value_engagement(tmp_path)
    doc = _doc(eng)
    raw = (eng / "tools" / TOOL / "inventory" / "scanner-findings.json").read_text(
        encoding="utf-8")
    inventory = json.dumps(json.loads(raw), ensure_ascii=False)  # \u escapes undone
    formats = ["--format", "sarif", "--format", "csv"]
    if HAVE_PANDOC:
        formats += ["--format", "html"]
    r = runner.invoke(app, ["export", *formats, "-e", str(eng)])
    assert r.exit_code == 0, r.output
    exports = {p.name: p.read_text(encoding="utf-8") for p in (eng / "exports").rglob("*")
               if p.suffix in (".sarif", ".csv", ".html")}
    suffixes = {Path(n).suffix for n in exports}
    assert {".sarif", ".csv"} <= suffixes and (".html" in suffixes or not HAVE_PANDOC)
    for where, text in {"findings.md": doc, "scanner-findings.json": raw,
                        "scanner-findings (decoded)": inventory, **exports}.items():
        for value in values:
            assert value not in text, (where, value)
    # the masks show, Markdown-escaped as every imported string is
    shown = "\n".join([f.summary for f in _imported(_artifact(eng))]
                       + [e.note or "" for f in _imported(_artifact(eng)) for e in f.evidence])
    assert r"Authorization\: Bearer …\[redacted\] upstream" in shown
    assert r"Possible hardcoded password\: …\[redacted\]" in shown
    assert r"token\: …\[redacted\]" in shown  # a rule name
    # ordinary text that names no secret stays readable
    assert READABLE in shown and READABLE in doc
    assert "found in the request handler" in shown


def test_clean_masks_named_values_on_a_line_no_rule_hit():
    assert ext.clean("password=Vq8tLm3Rx here", 400) == "password=…[redacted] here"
    assert ext.clean("Possible hardcoded password: 'Xk4pZ7a'", 400) == (
        "Possible hardcoded password: …[redacted]")
    assert ext.clean("Authorization: Bearer Zm9vYmFyYmF6cXV4", 400) == (
        "Authorization: Bearer …[redacted]")
    # the token goes, not only the word "Bearer" after a secret-named key
    assert ext.clean("token: Bearer Zm9vYmFyYmF6cXV4", 400) == "token: …[redacted] …[redacted]"
    # a word after "bearer" that reads as prose is kept, as in hygiene's TODO excerpts
    assert ext.clean("Uses bearer authentication.", 400) == "Uses bearer authentication."
    assert ext.clean(READABLE, 400) == READABLE


@pytest.mark.parametrize("hostile", ["https://evil.example/login", "www.evil.example",
                                     "a@evil.example", "[x](http://e)"])
def test_titles_hold_no_live_link(tmp_path, hostile):
    eng = _engagement(tmp_path)
    _place(eng, "probe.sarif", _sarif([_result(hostile)], name=hostile))
    doc = _doc(eng)
    titles = [f.title for f in _imported(_artifact(eng))]
    assert len(titles) == 1
    for title in titles:
        m = TITLE_RE.match(title)
        assert m, title  # both parts sit inside backticks
        assert re.fullmatch(r"[A-Za-z0-9._-]+", m.group(1))
        assert re.fullmatch(r"[A-Za-z0-9._:/@+-]+", m.group(2))
    if not HAVE_PANDOC:
        pytest.skip("pandoc needed for the rendered half")
    html = subprocess.run(["pandoc", "-f", "gfm-raw_html", "-t", "html"], input=doc,
                          capture_output=True, text=True, check=True).stdout
    assert "<a href" not in html
    r = runner.invoke(app, ["export", "--format", "html", "--doc", "findings", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    (page,) = list((eng / "exports").rglob("*findings*.html"))
    assert "evil" not in " ".join(re.findall(r'<a [^>]*href="([^"]*)"',
                                             page.read_text(encoding="utf-8")))


# --- criterion 4: files the census excludes, and paths outside the source ----------------------

def test_excluded_and_unknown_paths_are_dropped_and_counted(tmp_path):
    eng = _engagement(tmp_path)
    secret = tmp_path / "secret.py"
    secret.write_text("TOP_SECRET_SENTINEL = 1\n", encoding="utf-8")
    results = [
        _result("r1"),
        _result("r1", uri="node_modules/leftpad/index.js", line=1),
        _result("r1", uri="file:///builds/other/elsewhere.py", line=1),
        _result("r1", uri="../secret.py", line=1),
        _result("r1", uri=str(secret), line=1),
        _result("r1", uri="https://example.com/app.py", line=1),
        _result("r1", uri="a/./app.py", line=1),
        _result("r1", uri="a\\app.py", line=1),
        _result("r1", uri="%2e%2e/secret.py", line=1),
        _result("r1", uri="app.py%00", line=1),
        _result("r1", uri="", line=1),
        _result("r1", uri=7, line=1),
        {"ruleId": "r1", "message": {"text": "no location"}},
    ]
    _place(eng, "probe.sarif", _sarif(results))
    doc = _doc(eng)
    (f,) = _imported(_artifact(eng))
    assert [(e.path, e.line_start) for e in f.evidence] == [("app.py", 6)]
    assert "TOP_SECRET_SENTINEL" not in json.dumps(_artifact(eng).model_dump(mode="json"))
    (record,) = _artifact(eng).imports
    assert (record.kept, record.excluded, record.outside_source) == (1, 1, 11)
    not_analysed = doc.split("## Not analysed", 1)[1]
    assert "`probe.sarif`" in not_analysed
    assert "1 result in a file the census excludes" in not_analysed
    assert "11 results outside the source" in not_analysed
    assert str(tmp_path) not in doc


def test_lines_are_bounded(tmp_path):
    eng = _engagement(tmp_path)
    results = [_result("r1", line=0), _result("r1", line=-4), _result("r1", line=10 ** 8),
               _result("r1", line="6"), _result("r1", line=None),
               {**_result("r1", line=9), "locations": [{"physicalLocation": {
                   "artifactLocation": {"uri": "app.py"},
                   "region": {"startLine": 9, "endLine": 2}}}]}]
    _place(eng, "probe.sarif", _sarif(results))
    (f,) = _imported(_scan(eng))
    places = sorted((e.line_start or 0, e.line_end or 0) for e in f.evidence)
    assert places == [(0, 0), (9, 9)]


# --- criterion 5: grouped and capped; suppressions ---------------------------------------------

def test_results_group_by_rule_with_capped_evidence(tmp_path):
    eng = _engagement(tmp_path, {"max_evidence": 1})
    _place(eng, "probe.sarif", _sarif([_result("r1", line=n) for n in (6, 9, 3)]
                                      + [_result("r2", line=2)]))
    found = _by_rule(_scan(eng))
    r1 = found[("Probe", "r1")]
    assert len(r1.evidence) == 1 and "count:3" in r1.tags
    assert "first 1 of 3" in r1.summary
    assert group_of(r1) == group_of(r1.model_copy())
    assert group_of(r1) != group_of(found[("Probe", "r2")])


def test_suppressions_count_only_when_accepted_or_without_status(tmp_path):
    eng = _engagement(tmp_path)
    _add(eng, TOOL, str(FIXTURES / "checkov.sarif"))
    scan = _scan(eng)
    (sup,) = [f for f in _imported(scan) if f.title.startswith("Suppressions in")]
    assert sup.title == "Suppressions in `Checkov`'s imported results"
    assert sup.severity == "low" and "suppression" in sup.tags
    assert [(e.path, e.line_start) for e in sup.evidence] == [("infra/main.tf", 1)]
    assert "Logging goes to the central account" in (sup.evidence[0].note or "")
    found = _by_rule(scan)
    logged = found[("Checkov", "CKV_AWS_18")]
    assert "suppressed" in (logged.evidence[0].note or "")
    for rule in ("CKV2_AWS_6", "CKV_AWS_145"):  # underReview and rejected do not count
        assert "suppressed" not in (found[("Checkov", rule)].evidence[0].note or "")
    (record,) = scan.imports
    assert record.suppressed == 1


def test_a_hostile_justification_is_escaped(tmp_path):
    eng = _engagement(tmp_path)
    res = _result("r1")
    res["suppressions"] = [{"status": "accepted", "justification": HOSTILE}]
    _place(eng, "probe.sarif", _sarif([res]))
    doc = _doc(eng)
    assert "[click](https://evil.example/x)" not in doc
    for line in doc.splitlines():
        assert not line.startswith(("# Heading", "| a | b")), line


# --- criterion 6: triage, baseline delta, effort, brief and exports ----------------------------

def test_imported_findings_take_part_in_triage_delta_and_exports(tmp_path):
    eng = _engagement(tmp_path)
    _all_fixtures(eng)
    before = _by_rule(_scan(eng))[("CodeQL", "py/sql-injection")]
    again = _by_rule(_scan(eng, "--force"))[("CodeQL", "py/sql-injection")]
    assert again.id == before.id  # a stable id: triage and the delta key on it
    # a rescan whose results moved still matches by producer and rule
    moved = json.loads((FIXTURES / "codeql.sarif").read_text(encoding="utf-8"))
    loc = moved["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    loc["region"]["startLine"] = 9
    other = tmp_path / "codeql-moved.sarif"
    other.write_text(json.dumps(moved), encoding="utf-8")
    assert _add(eng, TOOL, str(other), "--as", "codeql", "--replace").exit_code == 0
    after = _by_rule(_scan(eng))[("CodeQL", "py/sql-injection")]
    assert after.id != before.id
    (entry,) = match_findings([before], [after], drift=0)
    assert entry.matched_by == "group" and entry.group == group_of(before)

    cfg_file = eng / "engagement.yaml"
    cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    cfg["triage"] = {"findings": {after.id: {"status": "false_positive", "by": "Matt",
                                             "reason": "parameterised upstream"}}}
    cfg_file.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    doc = _doc(eng)
    dismissed = doc.split("## Dismissed by the reviewer", 1)[1].split("## Not analysed")[0]
    assert after.id in dismissed and "parameterised upstream" in dismissed
    assert "| M |" in doc or "effort: M" in doc

    r = runner.invoke(app, ["export", "--format", "sarif", "--format", "csv", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    sarif = next((eng / "exports").rglob("*.sarif")).read_text(encoding="utf-8")
    csv = next((eng / "exports").rglob("*.csv")).read_text(encoding="utf-8")
    assert "Imported scanner result: `Trivy` rule `DS002`" in sarif
    assert "Imported scanner result: `Trivy` rule `DS002`" in csv

    r = runner.invoke(app, ["compare", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    brief = (eng / "comparison" / "brief.md").read_text(encoding="utf-8")
    assert "Imported scanner result" in brief


MARKER = "ZQXJMARKER"


def test_file_text_reaches_no_prompt_id_or_title(engagement, synthetic_repo):
    from tests.test_compare_phase import _compare_stub, _two_tools
    from unvarnish.phases.compare import run_comparison

    sarif = engagement.root / "scans" / "probe.sarif"
    sarif.parent.mkdir()
    rules = [{"id": "r1", "name": f"{MARKER} rule name",
              "shortDescription": {"text": f"{MARKER} short"},
              "properties": {"security-severity": "9.5"}}]
    doc = _sarif([_result("r1", line=2, message=f"{MARKER} message"),
                  _result("r1", uri="README.md", line=1, message=f"{MARKER} second")], rules,
                 name="Probe")
    sarif.write_text(json.dumps(doc), encoding="utf-8")
    engagement.config.scanners["external"]["sarif"] = [
        {"tool": "alpha", "file": "scans/probe.sarif"},
        {"tool": "beta", "file": "scans/probe.sarif"}]
    engagement.save_config()
    stub = _compare_stub()
    _two_tools(engagement, synthetic_repo, stub, model_for=("alpha",))
    run_comparison(engagement, backend=stub)
    assert stub.requests
    prose = [r for r in stub.requests if r.schema_name == "prose"]
    assert prose
    for req in stub.requests:
        assert MARKER not in req.model_dump_json(), req.schema_name
    for tool in ("alpha", "beta"):
        scan = ScannerFindings.model_validate(json.loads(
            engagement.tool_paths(tool).scanner_findings.read_text(encoding="utf-8"))["data"])
        (f,) = _imported(scan)
        assert f.severity == "critical" and MARKER in f.summary
        assert MARKER not in f.title and MARKER not in f.impact and MARKER not in f.id
        assert MARKER not in f.remediation


# --- criterion 7: a malformed or oversized file is a note, never a traceback -------------------

DEEP = b"[" * 100_000 + b"]" * 100_000


@pytest.mark.parametrize(("data", "says"), [
    (b"{not json", "not valid JSON"),
    (b'{"version": "2.1.0", "runs": [', "not valid JSON"),
    (DEEP, "nested too deeply"),
    (b'{"version": "2.1.0", "runs": [], "x": ' + b"9" * 5000 + b"}", "number"),
    (b'{"version": "2.1.0", "runs": [], "x": NaN}', "not valid JSON"),
    (b'{"version": "2.1.0", "runs": [], "x": -Infinity}', "not valid JSON"),
    (b'{"version": "2.0.0", "runs": []}', "SARIF 2.1.0"),
    (b'{"version": "2.1.0\\n# Heading | a | [x](http://e)", "runs": []}', "SARIF 2.1.0"),
    (b'{"version": "2.1.0"}', "runs"),
    (b'{"version": "2.1.0", "runs": {}}', "runs"),
    (b"[]", "SARIF log"),
    (b"\xff\xfe\x00\x00", "UTF-8"),
])
def test_a_malformed_file_is_a_note(tmp_path, data, says):
    eng = _engagement(tmp_path)
    _place(eng, "bad.sarif", data)
    _place(eng, "good.sarif", _sarif([_result("r1")]))
    scan = _scan(eng)
    assert not scan.skipped
    assert len(_imported(scan)) == 1  # the good file still counts
    note = next(n for n in scan.notes if "`bad.sarif`" in n)
    assert says in note, note
    assert "Traceback" not in note and "\n" not in note
    bad = next(i for i in scan.imports if i.file == "bad.sarif")
    assert bad.error and bad.kept == 0


def test_structurally_odd_runs_and_results_are_skipped_quietly(tmp_path):
    eng = _engagement(tmp_path)
    doc = {"version": "2.1.0", "runs": [
        None, 5, {"tool": None, "results": None},
        {"tool": {"driver": {"name": ["x"], "rules": {"a": 1}}}, "results": [
            None, 7, {"ruleId": ["r"], "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                      "region": {"startLine": 3}}}]},
            {"ruleId": "r1", "message": None, "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                      "region": {"startLine": 6}}}]},
            {"ruleId": "r1", "locations": "app.py"},
            {"ruleId": "r1", "locations": [None, {"physicalLocation": None}]},
            {"ruleId": "r1", "suppressions": "all", "kind": ["pass"], "level": 3,
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                 "region": {"startLine": 9}}}]},
        ]}]}
    _place(eng, "odd.sarif", doc)
    scan = _scan(eng)
    assert not scan.skipped
    found = _imported(scan)
    assert {f.title for f in found} == {"Imported scanner result: `unknown` rule `r1`",
                                        "Imported scanner result: `unknown` rule `unknown`"}


def test_an_oversized_stored_file_is_a_note(tmp_path, monkeypatch):
    eng = _engagement(tmp_path)
    _place(eng, "big.sarif", _sarif([_result("r1")]))
    monkeypatch.setattr(ext, "MAX_FILE_BYTES", 50)
    scan = _scan(eng)
    assert not _imported(scan)
    assert any("`big.sarif`" in n and "32 MiB" in n for n in scan.notes)


def test_caps_on_runs_results_and_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(ext, "MAX_RESULTS", 3)
    monkeypatch.setattr(ext, "MAX_RUNS", 1)
    eng = _engagement(tmp_path)
    run = _sarif([_result("r1", line=n) for n in range(1, 6)])["runs"][0]
    _place(eng, "many.sarif", {"version": "2.1.0", "runs": [run, run]})
    scan = _scan(eng)
    (f,) = _imported(scan)
    assert "count:3" in f.tags
    (record,) = scan.imports
    assert record.over_cap == 2
    assert any("`many.sarif`" in n and "first 1 of its 2 runs" in n for n in scan.notes)
    assert any("`many.sarif`" in n and "2 results over the cap" in n for n in scan.notes)


def test_only_the_first_fifty_files_are_read(tmp_path, monkeypatch):
    monkeypatch.setattr(ext, "MAX_FILES", 2)
    eng = _engagement(tmp_path)
    for name in ("a.sarif", "b.sarif", "c.sarif"):
        _place(eng, name, _sarif([_result(name)]))
    _place(eng, "notes.txt", b"not a results file")
    (_added(eng) / "link.sarif").symlink_to(FIXTURES / "trivy.sarif")
    scan = _scan(eng)
    assert {i.file for i in scan.imports} == {"a.sarif", "b.sarif"}
    assert any("1 more results file" in n for n in scan.notes)


def test_a_symlinked_results_folder_is_not_followed(tmp_path):
    eng = _engagement(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    shutil.copy(FIXTURES / "trivy.sarif", elsewhere / "trivy.sarif")
    results = eng / "tools" / TOOL / "results"
    results.mkdir()
    (results / "added").symlink_to(elsewhere)
    assert not _imported(_scan(eng))
    r = _add(eng, TOOL, str(FIXTURES / "bandit.sarif"))
    assert r.exit_code == 2 and "Traceback" not in r.output
    assert sorted(p.name for p in elsewhere.iterdir()) == ["trivy.sarif"]


# --- criterion 8: findings.md names each import, its tool and run date ------------------------

def test_findings_document_names_each_import(tmp_path):
    eng = _engagement(tmp_path)
    _all_fixtures(eng)
    doc = _doc(eng)
    section = doc.split("## Imported scanner results", 1)[1].split("\n## ", 1)[0]
    for line in ("`trivy.sarif`", "`Trivy` `0.50.1`", "2026-11-28 09:15 UTC",
                 "`codeql.sarif`", "`CodeQL` `2.17.6`", "run date not stated",
                 "`bandit.sarif`", "2026-11-30 14:05 UTC", "`checkov.sarif`"):
        assert line in section, line
    assert "Imported scanner result: `CodeQL` rule `py/sql-injection`" in doc


def test_without_imports_the_document_has_no_section(tmp_path):
    eng = _engagement(tmp_path)
    doc = _doc(eng)
    assert "Imported scanner results" not in doc
    assert not _artifact(eng).imports
    assert "imports" not in json.loads((eng / "tools" / TOOL / "inventory" /
                                        "scanner-findings.json").read_text())["data"]


# --- the config list: mirrored into the tool folder -------------------------------------------

def _config_case(tmp_path: Path) -> Path:
    eng = _engagement(tmp_path)
    (eng / "scans").mkdir()
    shutil.copy(FIXTURES / "trivy.sarif", eng / "scans" / "trivy.sarif")
    _set_external(eng, {"sarif": [{"tool": TOOL, "file": "scans/trivy.sarif"},
                                  {"tool": "other", "file": "scans/other.sarif"}]})
    return eng


def _mirror_name(rel: str, stem: str) -> str:
    return hashlib.sha256(rel.encode("utf-8")).hexdigest()[:12] + f"-{stem}.sarif"


def test_config_listed_files_are_mirrored_and_kept_in_step(tmp_path):
    eng = _config_case(tmp_path)
    scan = _scan(eng)
    mirror = _mirrors(eng) / _mirror_name("scans/trivy.sarif", "trivy")
    assert mirror.read_bytes() == (eng / "scans" / "trivy.sarif").read_bytes()
    assert ("Trivy", "DS002") in _by_rule(scan)
    record = next(i for i in scan.imports if i.origin == "config")
    assert record.configured == "scans/trivy.sarif"
    # fresh: the scan is skipped
    r = runner.invoke(app, ["run", "--phase", "scan", "-e", str(eng)])
    assert "fresh" in r.output
    # a changed source file is copied again and rescanned
    shutil.copy(FIXTURES / "bandit.sarif", eng / "scans" / "trivy.sarif")
    scan = _scan(eng)
    assert mirror.read_bytes() == (FIXTURES / "bandit.sarif").read_bytes()
    assert ("Bandit", "B105") in _by_rule(scan) and ("Trivy", "DS002") not in _by_rule(scan)
    # an entry removed from the config takes its mirror with it
    _set_external(eng, {"sarif": []})
    scan = _scan(eng)
    assert not mirror.exists() and not _imported(scan)


def test_a_missing_listed_file_removes_its_mirror_and_says_so(tmp_path):
    eng = _config_case(tmp_path)
    _scan(eng)
    (eng / "scans" / "trivy.sarif").unlink()
    scan = _scan(eng)
    assert not any(_mirrors(eng).iterdir())
    assert not _imported(scan)
    assert any("`scans/trivy.sarif`" in n and "not found" in n for n in scan.notes)


def test_the_mirror_step_compares_bytes(tmp_path):
    eng = _config_case(tmp_path)
    _scan(eng)
    mirror = _mirrors(eng) / _mirror_name("scans/trivy.sarif", "trivy")
    data = bytearray(mirror.read_bytes())
    data[data.index(b"Trivy")] = ord("X")  # same size
    stat = mirror.stat()
    mirror.write_bytes(bytes(data))
    os.utime(mirror, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    _scan(eng, "--force")
    assert mirror.read_bytes() == (eng / "scans" / "trivy.sarif").read_bytes()


def test_two_folders_with_the_same_file_name_do_not_collide(tmp_path):
    eng = _engagement(tmp_path)
    for folder, fixture in (("a", "trivy"), ("b", "bandit")):
        (eng / folder).mkdir()
        shutil.copy(FIXTURES / f"{fixture}.sarif", eng / folder / "results.sarif")
    _set_external(eng, {"sarif": [{"tool": TOOL, "file": "a/results.sarif"},
                                  {"tool": TOOL, "file": "b/results.sarif"}]})
    found = _by_rule(_scan(eng))
    assert ("Trivy", "DS002") in found and ("Bandit", "B105") in found
    assert len(list(_mirrors(eng).iterdir())) == 2


@pytest.mark.parametrize("kind", ["absolute", "dotdot", "dot", "backslash", "empty-segment",
                                  "control", "symlink-file", "symlink-parent", "directory",
                                  "fifo"])
def test_refused_config_paths_are_notes(tmp_path, kind):
    eng = _engagement(tmp_path)
    scans = eng / "scans"
    scans.mkdir()
    real = tmp_path / "outside" / "trivy.sarif"
    real.parent.mkdir()
    shutil.copy(FIXTURES / "trivy.sarif", real)
    rel = {"absolute": str(real), "dotdot": "../outside/trivy.sarif",
           "dot": "scans/./trivy.sarif", "backslash": "scans\\trivy.sarif",
           "empty-segment": "scans//trivy.sarif", "control": "scans/tri\x1bvy.sarif",
           "symlink-file": "scans/trivy.sarif", "symlink-parent": "linked/trivy.sarif",
           "directory": "scans", "fifo": "scans/trivy.sarif"}[kind]
    if kind == "symlink-file":
        (scans / "trivy.sarif").symlink_to(real)
    elif kind == "symlink-parent":
        (eng / "linked").symlink_to(real.parent)
    elif kind == "fifo":
        os.mkfifo(scans / "trivy.sarif")
    _set_external(eng, {"sarif": [{"tool": TOOL, "file": rel}]})
    scan = _scan(eng)
    assert not _imported(scan)
    assert not _mirrors(eng).exists() or not any(_mirrors(eng).iterdir())
    notes = [n for n in scan.notes if n.startswith("external:")]
    assert notes, scan.notes
    assert str(tmp_path) not in " ".join(scan.notes)
    doc = _doc(eng)
    assert str(tmp_path) not in doc


@pytest.mark.parametrize("value", [
    "x", [1], [{"tool": TOOL}], [{"file": "a.sarif"}], [{"tool": TOOL, "file": 3}],
    [{"tool": "Bad Name", "file": "a.sarif"}], [{"tool": TOOL, "file": "a.sarif", "x": 1}],
    [{"tool": TOOL, "file": ""}],
])
def test_the_config_list_is_validated(tmp_path, value):
    eng = _engagement(tmp_path, {"sarif": value})
    with pytest.raises(ConfigError) as exc:
        load_config(eng / "engagement.yaml")
    assert "scanners.external.sarif" in str(exc.value)


def test_config_check_accepts_a_valid_list(tmp_path):
    eng = _config_case(tmp_path)
    r = runner.invoke(app, ["config", "check", "-e", str(eng)])
    assert "scanners.external.sarif" not in r.output, r.output


# --- the inputs hash -------------------------------------------------------------------------

def _digest(eng: Path) -> str:
    e = Engagement.load(eng)
    return ext.external_inputs_digest(e.root, e.tool_paths(TOOL), TOOL,
                                      e.config.scanners.get("external", {}))


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "over-cap", "fifo",
                                  "unreadable"])
def test_the_inputs_digest_never_raises(tmp_path, monkeypatch, kind):
    eng = _config_case(tmp_path)
    target = eng / "scans" / "trivy.sarif"
    if kind == "missing":
        target.unlink()
    elif kind == "directory":
        target.unlink()
        target.mkdir()
    elif kind == "symlink":
        target.unlink()
        target.symlink_to(FIXTURES / "trivy.sarif")
    elif kind == "over-cap":
        monkeypatch.setattr(ext, "MAX_FILE_BYTES", 10)
    elif kind == "fifo":
        target.unlink()
        os.mkfifo(target)
    elif kind == "unreadable":
        def refuse(*a, **k):
            raise PermissionError("denied")
        monkeypatch.setattr(ext, "_os_open", refuse)
    first = _digest(eng)
    assert first == _digest(eng)
    _place(eng, "x.sarif", _sarif([_result("r1")]))
    assert _digest(eng) != first  # still covers the stored copies
    scan = _scan(eng)  # and the scan completes
    assert not scan.skipped


def test_the_digest_budget_falls_back_to_size_and_mtime(tmp_path, monkeypatch):
    eng = _engagement(tmp_path)
    path = _place(eng, "a.sarif", _sarif([_result("r1")]))
    monkeypatch.setattr(ext, "DIGEST_BUDGET", 10)
    first = _digest(eng)
    data = bytearray(path.read_bytes())
    data[data.index(b"r1")] = ord("q")
    stat = path.stat()
    path.write_bytes(bytes(data))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert _digest(eng) == first  # the documented caveat
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
    assert _digest(eng) != first


def test_a_new_added_file_rescans(tmp_path):
    eng = _engagement(tmp_path)
    _scan(eng)
    r = runner.invoke(app, ["run", "--phase", "scan", "-e", str(eng)])
    assert "fresh" in r.output
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif")).exit_code == 0
    assert ("Trivy", "DS002") in _by_rule(_scan(eng))


# --- notes are escaped ------------------------------------------------------------------------

def test_importer_notes_render_inert(tmp_path):
    eng = _engagement(tmp_path)
    hostile_rel = "scans/# H | a | [l](http://e).sarif"
    _set_external(eng, {"sarif": [{"tool": TOOL, "file": hostile_rel}]})
    _place(eng, "bad.sarif", b'{"version": "# H | a | [l](http://e)", "runs": []}')
    _place(eng, "drop.sarif", _sarif([_result("r1", uri="elsewhere.py")], name=HOSTILE))
    doc = _doc(eng)
    not_analysed = doc.split("## Not analysed", 1)[1]
    assert "`bad.sarif`" in not_analysed and "`drop.sarif`" in not_analysed
    assert "`scans/# H | a | [l](http://e).sarif`" in not_analysed  # one code span
    for line in not_analysed.splitlines():
        assert not line.startswith(("# ", "| a", "|---")), line
    assert "[l](http://e)" not in doc.replace("`scans/# H | a | [l](http://e).sarif`", "")
    if HAVE_PANDOC:
        html = subprocess.run(["pandoc", "-f", "gfm-raw_html", "-t", "html"], input=doc,
                              capture_output=True, text=True, check=True).stdout
        assert 'href="http://e"' not in html and "<h1>H" not in html
        section = html.split(">Not analysed</h2>", 1)[1].split("<h2", 1)[0]
        assert "<table" not in section


# --- the registry is unchanged --------------------------------------------------------------

def test_the_importer_is_not_a_registered_scanner():
    assert "external" not in {s.name for s in builtin_scanners()}
    assert "external" not in EFFORT_RULES


def test_scanners_list_names_the_importer():
    r = runner.invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    assert "external (SARIF import)" in r.output
    assert "add-results" in r.output


def test_a_plugin_named_external_is_ignored(tmp_path):
    from unvarnish.phases.base import PhaseRunner, build_context
    from unvarnish.phases.git import GitPhase
    from unvarnish.phases.inventory import InventoryPhase
    from unvarnish.phases.scan import ScanPhase
    from unvarnish.schemas.finding import Category

    class Impostor:
        name = "external"
        category = Category.security

        def run(self, ctx):
            raise AssertionError("never run")

    eng = _engagement(tmp_path)
    e = Engagement.load(eng)
    ctx = build_context(e, TOOL)
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(scanners=[Impostor()])]).run(ctx)
    scan = _artifact(eng)
    assert "external" not in scan.scanners_run and not scan.skipped
    assert ("scanner plugin 'external' ignored: the name is reserved for SARIF import"
            in scan.notes)


# --- helpers, one edge each ------------------------------------------------------------------

def test_name_and_path_helpers_take_any_value():
    assert ext.limited(None, ext.RULE_DROP) == "unknown"
    assert ext.limited("  ", ext.RULE_DROP) == "unknown"
    assert ext.stored_name(7) is None
    assert ext.config_path_problem("") == "the path is empty"
    assert ext.config_path_problem(None) == "the path is empty"
    assert ext.config_path_problem("C:/scans/x.sarif") == "an absolute path"
    assert ext.config_path_problem("scans/x.sarif") is None
    assert ext.run_date_text(None) == "run date not stated"
    assert ext.run_date_text("not a date") == "run date not stated"


@pytest.mark.parametrize(("uri", "path"), [
    ("file://localhost/home/ci/acme/app.py", "app.py"),
    ("file:///C:/build/acme/infra/main.tf", "infra/main.tf"),
    ("file://evil.example/app.py", None),
    ("C:/build/app.py", None),
    ("app.py?x=1", None),
    ("%ff.py", None),
    ("x/infra/main.tf", "infra/main.tf"),
])
def test_uris_resolve_to_census_paths_only(uri, path):
    from unvarnish.schemas.inventory import Census

    files = [
        {"path": "app.py", "bytes": 1, "lines": 1, "language": "python",
         "classification": "source", "excluded": False, "exclusion_reason": None},
        {"path": "infra/main.tf", "bytes": 1, "lines": 1, "language": None,
         "classification": "config", "excluded": False, "exclusion_reason": None}]
    census = Census.model_validate({"tool": "t", "files": files, "totals": {}})
    assert ext._Census(census).resolve(uri) == path


@pytest.mark.parametrize(("run", "date"), [
    ({"invocations": [{"endTimeUtc": "2026-11-30T14:05:22.123456789+02:00"}]},
     "2026-11-30T12:05:22+00:00"),
    ({"invocations": [{"startTimeUtc": "2026-13-40T99:00:00Z"}]}, None),
    ({"invocations": [{"startTimeUtc": "yesterday"}]}, None),
    ({"invocations": "x"}, None),
    # Valid ISO text whose UTC conversion overflows the datetime range.
    ({"invocations": [{"startTimeUtc": "0001-01-01T00:00:00+14:00"}]}, None),
    ({"invocations": [{"startTimeUtc": "9999-12-31T23:59:59-14:00"}]}, None),
])
def test_run_dates_are_strict(run, date):
    assert ext.run_date(run) == date


def test_rules_by_component_name_relationship_cwe_and_numeric_scores(tmp_path):
    eng = _engagement(tmp_path, {"effort": {"rule": "L"}})
    doc = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Pack", "rules": [{"id": "other"}]},
                 "extensions": [{"name": "pack/queries", "rules": [{
                     "id": "q1", "properties": {"security-severity": 7.5,
                                                "tags": ["maintainability"]},
                     "relationships": [{"target": {"id": "89",
                                                   "toolComponent": {"name": "CWE"}}},
                                       {"target": {"id": "22",
                                                   "toolComponent": {"name": "OWASP"}}}]}]}]},
        "artifacts": [{"location": {"uri": "app.py"}}],
        "results": [
            {"rule": {"index": 0, "toolComponent": {"name": "pack/queries"}},
             "message": {"text": "by name"},
             "locations": [{"physicalLocation": {"artifactLocation": {"index": 0},
                                                 "region": {"startLine": 6}}}]},
            {"ruleId": "q1", "ruleIndex": 0, "message": {"text": "index points elsewhere"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                 "region": {"startLine": 9}}}]},
            {"ruleId": "q2", "rule": {"index": 0, "toolComponent": {}},
             "properties": {"security-severity": "high"}, "level": "note",
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                                                 "region": {"startLine": 3}}}]},
        ]}]}
    _place(eng, "pack.sarif", doc)
    found = _by_rule(_scan(eng))
    q1 = found[("Pack", "q1")]
    assert q1.severity == "high" and q1.cwe == ["CWE-89"]
    assert q1.category == "maintainability" and "count:2" in q1.tags
    assert q1.effort == "L" and "scanners.external.effort.rule" in (q1.effort_note or "")
    assert found[("Pack", "q2")].severity == "low"


def test_add_results_refuses_a_fifty_first_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ext, "MAX_FILES", 1)
    eng = _engagement(tmp_path)
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif")).exit_code == 0
    r = _add(eng, TOOL, str(FIXTURES / "bandit.sarif"))
    assert r.exit_code == 2 and "--remove" in r.output


def test_load_sarif_refuses_oversized_bytes(monkeypatch):
    monkeypatch.setattr(ext, "MAX_FILE_BYTES", 4)
    with pytest.raises(ext.SarifError, match="32 MiB"):
        ext.load_sarif(b'{"version": "2.1.0", "runs": []}')


def test_a_mirror_replaced_by_a_link_is_rewritten(tmp_path):
    eng = _config_case(tmp_path)
    _scan(eng)
    mirror = _mirrors(eng) / _mirror_name("scans/trivy.sarif", "trivy")
    mirror.unlink()
    mirror.symlink_to(FIXTURES / "bandit.sarif")
    (_mirrors(eng) / "stray.sarif").write_text("{}", encoding="utf-8")
    scan = _scan(eng, "--force")
    assert not mirror.is_symlink()
    assert mirror.read_bytes() == (eng / "scans" / "trivy.sarif").read_bytes()
    assert not (_mirrors(eng) / "stray.sarif").exists()
    assert ("Trivy", "DS002") in _by_rule(scan)


def test_a_config_folder_that_is_a_link_is_not_written(tmp_path):
    eng = _config_case(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (eng / "tools" / TOOL / "results").mkdir()
    _mirrors(eng).symlink_to(elsewhere)
    scan = _scan(eng)
    assert not any(elsewhere.iterdir())
    assert any("results/config folder is not a plain folder" in n for n in scan.notes)


# --- review fixes ------------------------------------------------------------------------------

@pytest.mark.parametrize("pad", [ext.PRE_CAP - 16, ext.PRE_CAP - 12, ext.PRE_CAP - 8])
def test_a_secret_cut_by_the_read_limit_shows_no_part(pad):
    # Whitespace collapses after the read limit, so a secret the limit cuts could reach the
    # capped text whole enough to read but too short for the redactor to match.
    padded = " " * pad + "key " + LEAKED_KEY
    assert LEAKED_KEY[:8] not in ext.clean(padded, ext.MESSAGE_CHARS)
    assert LEAKED_KEY[:8] not in ext.limited(" " * (pad + 4) + LEAKED_KEY, ext.RULE_DROP)


def test_a_folder_under_a_stored_name_is_refused_with_one_line(tmp_path):
    eng = _engagement(tmp_path)
    (_added(eng) / "trivy.sarif").mkdir(parents=True)
    r = _add(eng, TOOL, str(FIXTURES / "trivy.sarif"), "--replace")
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    assert "trivy.sarif" in r.output


def test_an_unknown_external_effort_rule_fails_the_config(tmp_path):
    eng = _engagement(tmp_path, {"effort": {"rules": "L"}})
    with pytest.raises(ConfigError) as exc:
        load_config(eng / "engagement.yaml")
    assert "scanners.external.effort" in str(exc.value)


def test_a_drop_note_for_one_result_reads_in_the_singular(tmp_path):
    eng = _engagement(tmp_path)
    _place(eng, "probe.sarif", _sarif([_result("r1"),
                                       _result("r1", uri="elsewhere.py", line=1)]))
    note = next(n for n in _scan(eng).notes if "`probe.sarif`" in n)
    assert "1 result outside the source was not imported" in note, note


def test_config_paths_open_without_dir_fd_support(tmp_path, monkeypatch):
    # The fallback for systems without dir_fd or O_NOFOLLOW still refuses a link on the way.
    monkeypatch.setattr(ext, "_NOFOLLOW", 0)
    (tmp_path / "scans").mkdir()
    (tmp_path / "scans" / "a.sarif").write_bytes(b"{}")
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "b.sarif").write_bytes(b"{}")
    (tmp_path / "linked").symlink_to(tmp_path / "real")
    assert ext.read_config_file(tmp_path, "scans/a.sarif") == b"{}"
    with pytest.raises(ext.Refused) as exc:
        ext.read_config_file(tmp_path, "linked/b.sarif")
    assert exc.value.placeholder == "symlink"
    with pytest.raises(ext.Refused) as exc:
        ext.read_config_file(tmp_path, "scans/none.sarif")
    assert exc.value.placeholder == "missing"


def test_one_bad_results_file_never_drops_another_files_findings(tmp_path, monkeypatch):
    """An unexpected error while reading one results file is that file's note; the other
    files' findings are still imported (AC7)."""
    eng = _engagement(tmp_path)
    _place(eng, "a-good.sarif", _sarif([_result("GOOD-1")], name="Good"))
    _place(eng, "b-bad.sarif", _sarif([_result("BAD-1")], name="Bad"))
    real = ext._read_run

    def boom(run, rec, census, budget, *rest):
        if rec.file == "b-bad.sarif":
            raise RuntimeError("unexpected")
        return real(run, rec, census, budget, *rest)

    monkeypatch.setattr(ext, "_read_run", boom)
    scan = _scan(eng)
    titles = [f.title for f in _imported(scan)]
    assert any("GOOD-1" in t for t in titles)
    assert not any("BAD-1" in t for t in titles)
    assert any("b-bad.sarif" in n and "was not imported" in n for n in scan.notes)


def test_an_overflowing_run_date_is_not_stated_and_the_file_still_imports(tmp_path):
    eng = _engagement(tmp_path)
    doc = _sarif([_result("R-1")], name="Probe",
                 invocations=[{"startTimeUtc": "0001-01-01T00:00:00+14:00",
                               "executionSuccessful": True}])
    _place(eng, "edge.sarif", doc)
    scan = _scan(eng)
    assert any("R-1" in f.title for f in _imported(scan))
    rec = next(r for r in scan.imports if r.file == "edge.sarif")
    assert rec.run_date is None and rec.error is None


def test_remove_reports_an_unlink_failure_in_one_line(tmp_path, monkeypatch):
    eng = _engagement(tmp_path)
    assert _add(eng, TOOL, str(FIXTURES / "trivy.sarif")).exit_code == 0

    def deny(self, *a, **k):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "unlink", deny)
    r = _add(eng, TOOL, "--remove", "trivy.sarif")
    assert r.exit_code == 2
    assert "Traceback" not in r.output and "cannot remove" in r.output


# --- UNVAR-238: a result that cites a line past the end of our copy ---------------------------

def test_a_line_past_the_end_of_our_copy_is_counted_and_noted(tmp_path):
    eng = _engagement(tmp_path)
    last = len(APP_PY.splitlines())
    results = [_result("r1", line=6), _result("r1", line=99),
               _result("r1", line=last)]
    _place(eng, "probe.sarif", _sarif(results))
    doc = _doc(eng)
    scan = _artifact(eng)
    (record,) = scan.imports
    assert (record.kept, record.past_end) == (3, 1)
    said = "1 result cites a line past the end of our copy; the scan may be from another revision"
    section = doc.split("## Imported scanner results", 1)[1].split("\n## ", 1)[0]
    assert said in section
    assert any(said in n for n in scan.notes), scan.notes
    (f,) = _imported(scan)
    by_line = {e.line_start: e for e in f.evidence}
    assert by_line[99].excerpt is None
    assert "past the end of our copy" in by_line[99].note
    assert "past the end" not in by_line[6].note
    assert "past the end" not in by_line[last].note


def test_the_past_the_end_count_is_per_file_and_plural(tmp_path):
    eng = _engagement(tmp_path)
    _place(eng, "a.sarif", _sarif([_result("r1", line=50), _result("r2", line=60),
                                   _result("r2", line=6)]))
    _place(eng, "b.sarif", _sarif([_result("r1", line=6)]))
    doc = _doc(eng)
    section = doc.split("## Imported scanner results", 1)[1].split("\n## ", 1)[0]
    assert section.count("past the end of our copy") == 1
    assert "2 results cite a line past the end of our copy; the scan may be from another " \
           "revision" in section


def test_no_past_the_end_text_when_every_line_is_in_range(tmp_path):
    eng = _engagement(tmp_path)
    _place(eng, "probe.sarif", _sarif([_result("r1", line=6)]))
    assert "past the end" not in _doc(eng)
    assert not any("past the end" in n for n in _artifact(eng).notes)



def _notebook_text() -> str:
    nb = {"cells": [{"cell_type": "code", "metadata": {}, "execution_count": None,
                     "outputs": [], "source": ["x = 1\n", "y = 2"]}],
          "metadata": {"kernelspec": {"language": "python", "name": "python3"}},
          "nbformat": 4, "nbformat_minor": 5}
    return json.dumps(nb, indent=1) + "\n"


def _workflow_text() -> str:
    from tests.n8n_fixtures import flow_document

    return json.dumps(flow_document(), indent=2) + "\n"


@pytest.mark.parametrize("name, text", [("analysis.ipynb", _notebook_text),
                                        ("flow.json", _workflow_text)])
def test_past_the_end_is_judged_on_the_file_on_disk(tmp_path, name, text):
    # A notebook's or an n8n export's census lines are its view's, but a SARIF scanner (a
    # secret scanner, say) cites lines of the JSON on disk (`cites_raw_file`): a line inside
    # that file is not past the end of our copy.
    raw = text()
    raw_lines = len(raw.splitlines())
    src = tmp_path / "src"
    for rel, body in {**SOURCE, name: raw}.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(body, encoding="utf-8")
    eng = tmp_path / "acme"
    assert runner.invoke(app, ["init", str(eng), "--client", "Acme"]).exit_code == 0
    assert runner.invoke(app, ["add", TOOL, "--files", str(src), "-e", str(eng)]).exit_code == 0
    inside = raw_lines - 1
    _place(eng, "probe.sarif", _sarif([_result("r1", uri=name, line=inside),
                                       _result("r1", uri=name, line=raw_lines + 5)]))
    scan = _scan(eng)
    stored = json.loads((eng / "tools" / TOOL / "inventory" / "census.json")
                        .read_text(encoding="utf-8"))["data"]
    census = {f.path: f.lines for f in Census.model_validate(stored).files}
    assert census[name] < inside  # the view is shorter than the file on disk
    (record,) = scan.imports
    assert record.past_end == 1
    (f,) = _imported(scan)
    by_line = {e.line_start: e for e in f.evidence}
    assert "past the end" not in by_line[inside].note
    assert "past the end of our copy" in by_line[raw_lines + 5].note
