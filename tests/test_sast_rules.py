"""The bundled Opengrep rule pack and how the `sast` scanner runs it (UNVAR-254).

Most tests use a stand-in `opengrep`; the ones that take `real_opengrep` run the installed
binary. They skip without it, except where UNVARNISH_REQUIRE_OPENGREP is set, as in CI."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from tests.conftest import LEAKED_DB_URL, LEAKED_KEY
from tests.test_sast import SQL_RULE, _calls, _engagement, _result, _rules, _sast, _scan
from tests.test_sast import fake_opengrep as _fake
from unvarnish.cli import app
from unvarnish.phases.scan import (
    hide_data_file_excerpts,
    hide_notebook_json_excerpts,
    place_workbook_evidence,
    place_workflow_evidence,
)
from unvarnish.scanners import opengrep
from unvarnish.scanners.opengrep import (
    BUNDLED_CONFIG,
    BUNDLED_RULES,
    INTERFILE_FLAG,
    has_interfile,
    opengrep_command,
    opengrep_version,
    rules_digest,
    run_bundled,
    run_opengrep,
    trace_source,
)
from unvarnish.scanners.secrets import redact_text
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.util.cwe import CWE_IDS, CWE_SAST_IDS

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "sast"
LANGUAGES = {"python": {"python"}, "javascript": {"javascript", "typescript"}, "go": {"go"},
             "java": {"java"}, "csharp": {"csharp"}, "php": {"php"}}
FLAWS = {"sql-injection": "CWE-89", "command-injection": "CWE-78", "code-injection": "CWE-94",
         "unsafe-deserialization": "CWE-502", "path-traversal": "CWE-22", "ssrf": "CWE-918",
         "tls-verification-off": "CWE-295", "weak-password-hash": "CWE-916"}
# No such API in the language's standard library (docs/decisions.md).
NOT_COVERED = {("go", "code-injection"), ("go", "unsafe-deserialization")}
PY_SQL = "unvarnish.python.sql-injection"


@pytest.fixture(autouse=True)
def opengrep_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(opengrep.DISABLE_ENV, raising=False)
    opengrep._version_of.cache_clear()


@pytest.fixture(scope="session")
def samples(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The fixtures under their real names. They are kept as .txt so that no scanner of this
    repository (GitHub's code scanning) takes their flaws for ours."""
    root = tmp_path_factory.mktemp("sast")
    for kept in (p for p in FIXTURES.rglob("*") if p.is_file()):
        assert kept.suffix == ".txt", f"{kept} must be kept as .txt"
        copy = root / kept.relative_to(FIXTURES).with_suffix("")
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(kept, copy)
    return root


@pytest.fixture
def real_opengrep() -> str:
    path = shutil.which("opengrep")
    if path is None:
        if os.environ.get("UNVARNISH_REQUIRE_OPENGREP"):
            pytest.fail("UNVARNISH_REQUIRE_OPENGREP is set and opengrep is not on PATH")
        pytest.skip("opengrep not installed")
    return path


# --- the rule files -------------------------------------------------------------------------

def _pack() -> list[tuple[str, dict]]:
    return [(p.stem, rule) for p in sorted(BUNDLED_RULES.glob("*.yaml"))
            for rule in yaml.safe_load(p.read_text(encoding="utf-8"))["rules"]]


def test_every_rule_id_is_ours_and_every_cwe_is_from_the_closed_list():
    ids = [rule["id"] for _, rule in _pack()]
    assert len(ids) == len(set(ids)) == len(opengrep.bundled_rules())
    for language, rule in _pack():
        prefix, lang, flaw = rule["id"].split(".")
        assert (prefix, lang) == ("unvarnish", language), rule["id"]
        cwe = rule["metadata"]["cwe"]
        assert cwe in CWE_IDS or cwe in CWE_SAST_IDS, rule["id"]
        assert cwe == FLAWS[flaw], rule["id"]


def test_the_sast_only_cwe_ids_stay_out_of_the_prompts_enum():
    assert not set(CWE_SAST_IDS) & set(CWE_IDS)
    assert set(CWE_SAST_IDS) <= {rule["metadata"]["cwe"] for _, rule in _pack()}


def test_every_language_covers_every_flaw():
    have = {tuple(rule["id"].split(".")[1:]) for _, rule in _pack()}
    assert have == {(lang, flaw) for lang in LANGUAGES for flaw in FLAWS} - NOT_COVERED


def test_every_rule_reads_well_and_stays_in_its_language():
    for language, rule in _pack():
        assert set(rule["languages"]) == LANGUAGES[language], rule["id"]
        meta, message = rule["metadata"], " ".join(rule["message"].split())
        assert meta["category"] == "security" and meta["title"], rule["id"]
        # Whole in the finding: its cap is 400 characters, and redaction must not touch it.
        assert 60 < len(message) <= 400 and redact_text(message) == message, rule["id"]
        injection = FLAWS[rule["id"].rsplit(".", 1)[1]] not in CWE_SAST_IDS
        assert rule["severity"] == ("ERROR" if injection else "WARNING"), rule["id"]


def test_the_rules_ask_for_cross_file_tracking_in_the_form_every_version_accepts():
    for _, rule in _pack():
        if rule.get("mode") == "taint":
            assert rule["options"]["interfile"] is True, rule["id"]
        # Opengrep before 2.0 refuses the whole run for this one.
        assert "taint_interfile" not in rule.get("options", {}), rule["id"]


def _regexes(node: object) -> list[str]:
    if isinstance(node, dict):
        own = [v for k, v in node.items() if k in ("regex", "pattern-regex")]
        return own + [r for v in node.values() for r in _regexes(v)]
    return [r for v in node for r in _regexes(v)] if isinstance(node, list) else []


def test_no_rule_has_a_regex_that_can_run_away():
    """No repeated group holding a repeat: `(a+)+` takes exponential time on a hostile line."""
    regexes = [r for _, rule in _pack() for r in _regexes(rule)]
    assert regexes
    for regex in regexes:
        re.compile(regex)
        assert not re.search(r"[*+}]\??\)[*+{]", regex), regex


# --- the fixtures, against the real binary --------------------------------------------------

MARK = re.compile(r"\b(FLAW|SAFE) ([\w-]+)")


def _marks(folder: Path) -> dict[str, set[tuple[str, int, str]]]:
    marks: dict[str, set[tuple[str, int, str]]] = {"FLAW": set(), "SAFE": set()}
    for p in sorted(folder.iterdir()):
        for number, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            for kind, flaw in MARK.findall(line):
                marks[kind].add((p.name, number, flaw))
    return marks


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_rule_has_a_positive_and_a_negative_fixture(language: str, samples: Path):
    marks = _marks(samples / language)
    rules = {rule["id"].rsplit(".", 1)[1] for lang, rule in _pack() if lang == language}
    assert {flaw for *_, flaw in marks["FLAW"]} == rules
    assert {flaw for *_, flaw in marks["SAFE"]} == rules
    assert not [m for m in marks["FLAW"] if m[0].lower().startswith("safe")]


def test_the_typescript_samples_are_there_beside_the_javascript_ones(samples: Path):
    """The .js files alone satisfy every rule, so nothing else would miss the .ts ones."""
    assert {p.name for p in (samples / "javascript").iterdir()} == {
        "flaws.js", "flaws.ts", "safe.js", "safe.ts"}


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_rules_find_each_marked_flaw_and_nothing_else(language: str, real_opengrep: str,
                                                          samples: Path):
    out = run_bundled(samples / language)
    assert out.note is None and out.errors == []
    found = {(r["path"], r["start"]["line"], r["check_id"]) for r in out.results}
    wanted = {(name, line, f"unvarnish.{language}.{flaw}")
              for name, line, flaw in _marks(samples / language)["FLAW"]}
    assert found == wanted


def test_ci_runs_the_pinned_version(real_opengrep: str):
    if not os.environ.get("UNVARNISH_REQUIRE_OPENGREP"):
        pytest.skip("any installed version may run the tests outside CI")
    pins = (ROOT / "docker" / "opengrep.txt").read_text(encoding="utf-8")
    assert f"\nversion {opengrep_version()}\n" in pins


def _use_real(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, binary: str) -> None:
    """The real binary first on PATH, whatever a test's PATH holds."""
    bindir = tmp_path / "real-bin"
    bindir.mkdir()
    (bindir / "opengrep").symlink_to(binary)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")


def _tool(tmp_path: Path, source: Path, sast: dict | None = None, name: str = "vuln",
          eng: Path | None = None) -> Path:
    if eng is None:
        eng = tmp_path / "acme"
        assert runner.invoke(app, ["init", str(eng), "--client", "Acme"]).exit_code == 0
    r = runner.invoke(app, ["add", name, "--files", str(source), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    if sast is not None:
        cfg_file = eng / "engagement.yaml"
        cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
        cfg.setdefault("scanners", {})["sast"] = sast
        cfg_file.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return eng


def test_input_from_one_file_reaching_sql_in_another_is_one_finding(tmp_path, monkeypatch,
                                                                    real_opengrep: str,
                                                                    samples: Path):
    _use_real(monkeypatch, tmp_path, real_opengrep)
    if not has_interfile(opengrep_version()):
        pytest.skip("needs Opengrep 2.0 or later")
    scan = _scan(_tool(tmp_path, samples / "cross_file"))
    (f,) = _sast(scan)
    assert [(e.path, e.line_start) for e in f.evidence] == [("db.py", 7), ("routes.py", 11)]
    assert "conn.execute" in (f.evidence[0].excerpt or "")
    assert "request.args.get" in (f.evidence[1].excerpt or "")
    assert "db.py:7" in (f.evidence[1].note or "")
    assert f"rule {PY_SQL} matched 1 place in 1 file" in f.summary and f.cwe == ["CWE-89"]
    assert f.severity == "high" and "count:1" in f.tags
    assert not any(n.startswith("sast:") for n in scan.notes)


def test_run_without_a_model_reports_a_flaw_and_review_first_ranks_it(tmp_path, monkeypatch,
                                                                      real_opengrep: str,
                                                                      samples: Path):
    _use_real(monkeypatch, tmp_path, real_opengrep)
    quiet = tmp_path / "quiet"
    quiet.mkdir()
    (quiet / "main.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    flawed = tmp_path / "zflawed"  # last by name: only its finding can put it first
    flawed.mkdir()
    shutil.copy(samples / "python" / "flaws.py", flawed / "app.py")
    eng = _tool(tmp_path, quiet, name="quiet")
    _tool(tmp_path, flawed, name="zflawed", eng=eng)
    r = runner.invoke(app, ["run", "--no-model", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    findings = (eng / "tools" / "zflawed" / "docs" / "findings.md").read_text(encoding="utf-8")
    assert "SQL built from request input in Python (opengrep)" in findings
    r = runner.invoke(app, ["compare", "--no-model", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    doc = (eng / "comparison" / "comparison.md").read_text(encoding="utf-8")
    table = doc.split("### Review first", 1)[1].split("###", 1)[0]
    (first,) = [line for line in table.splitlines() if line.startswith("| 1 |")]
    cells = [c.strip() for c in first.strip("|").split("|")]
    assert cells[1] == "`zflawed`" and int(cells[3]) >= 5  # high findings


def test_a_key_beside_the_input_never_reaches_the_finding(tmp_path, monkeypatch,
                                                          real_opengrep: str):
    _use_real(monkeypatch, tmp_path, real_opengrep)
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(
        "from flask import request\n\n\n"
        "def find(db):\n"
        f"    key = '{LEAKED_KEY}'; name = request.args.get('{LEAKED_KEY}')\n"
        f"    return db.execute(\"SELECT '{LEAKED_KEY}' WHERE name = '\" + name + \"'\")\n",
        encoding="utf-8")
    scan = _scan(_tool(tmp_path, src))
    (f,) = [f for f in _sast(scan) if f"group:{PY_SQL}" in f.tags]
    # Opengrep before 2.0 prints no trace in its JSON, so only the sink is cited.
    assert [e.line_start for e in f.evidence] == (
        [6, 5] if has_interfile(opengrep_version()) else [6])
    assert LEAKED_KEY not in f.model_dump_json()


# --- which rules run (criterion 3) ----------------------------------------------------------

def _bundled_result(path: str, line: int, text: str = "q", source: tuple[str, int] | None = None,
                    rule: str = PY_SQL) -> dict:
    """A result as Opengrep prints one from the bundled pack: the rule id after the relative
    --config path, and a trace with absolute paths and the raw source."""
    r = _result(f"{BUNDLED_CONFIG}.{rule}", path, line, text, "ERROR")
    r["extra"]["metadata"] = {"title": "SQL built from request input in Python",
                              "category": "security", "cwe": "CWE-89"}
    if source is not None:
        r["extra"]["dataflow_trace"] = _trace(*source)
    return r


def _node(kind: str, path: str, line: int, **more) -> dict:
    return {"kind": kind, "content": f"raw {LEAKED_DB_URL}",
            "location": {"path": path, "start": {"line": line, "col": 1},
                         "end": {"line": line, "col": 9}}, **more}


def _trace(path: str, line: int) -> list[dict]:
    where = f"__ROOT__/{path}"
    return [_node("sink_in_call", where, line + 1, children=[
        _node("through", where, line, children=[_node("source", where, line)]),
        _node("sink", "__ROOT__/db.py", 3)])]


def _output(*results: dict) -> dict:
    return {"version": "2.2.0", "results": list(results), "errors": [], "paths": {}}


def _path_with(monkeypatch: pytest.MonkeyPatch, bindir: Path) -> None:
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")


def _configs(tmp_path: Path) -> list[str]:
    return [c["argv"][c["argv"].index("--config") + 1] for c in _calls(tmp_path)]


def _by_group(scan) -> dict[str, Finding]:
    return {f.tags[1]: f for f in _sast(scan) if "opengrep" in f.tags}


def test_without_rules_the_bundled_pack_runs(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(_bundled_result("app.py", 6))))
    scan = _scan(eng)
    assert _configs(tmp_path) == [BUNDLED_CONFIG]
    assert _calls(tmp_path)[0]["cwd_files"] == [BUNDLED_CONFIG]  # a copy, in its own folder
    (f,) = _by_group(scan).values()
    assert f.title == "SQL built from request input in Python (opengrep)"
    assert f"group:{PY_SQL}" in f.tags and f.cwe == ["CWE-89"]
    assert "reviewer's triage" in f.remediation
    assert not any(n.startswith("sast:") for n in scan.notes)


def test_with_rules_set_both_run_and_stay_apart(tmp_path, monkeypatch):
    # The consultant's rule carries one of our ids: neither its results nor ours may merge.
    rules = _rules(tmp_path)
    eng = _engagement(tmp_path, {"rules": str(rules), "bundled": True})
    _path_with(monkeypatch, _fake(tmp_path, _output(_result(PY_SQL, "db.py", 3, "x", "INFO")),
                                  bundled=_output(_bundled_result("app.py", 6))))
    found = _by_group(_scan(eng))
    assert _configs(tmp_path) == [BUNDLED_CONFIG, str(rules)]
    assert set(found) == {f"group:{PY_SQL}", f"group:client.{PY_SQL}"}
    assert [e.path for e in found[f"group:{PY_SQL}"].evidence] == ["app.py"]
    theirs = found[f"group:client.{PY_SQL}"]
    assert [e.path for e in theirs.evidence] == ["db.py"] and theirs.severity == "low"


def test_bundled_false_turns_the_pack_off(tmp_path, monkeypatch):
    rules = _rules(tmp_path)
    eng = _engagement(tmp_path, {"rules": str(rules), "bundled": False})
    _path_with(monkeypatch, _fake(tmp_path))
    _scan(eng)
    assert _configs(tmp_path) == [str(rules)]


@pytest.mark.parametrize(("sast", "said"), [
    (None, "rules in force: the bundled pack (N rules)"),
    ({"rules": "rules"}, "rules in force: the bundled pack (N rules) and "),
    ({"rules": "rules", "bundled": False}, "rules in force: /"),
    ({"bundled": False}, "rules in force: none"),
    ({"rules": "p/python"}, "(N rules); scanners.sast.rules is not used (scanners.sast.rules "
                            "is not a local rules directory"),
])
def test_scanners_list_says_which_rules_are_in_force(tmp_path, monkeypatch, sast, said):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n", encoding="utf-8")
    eng = _tool(tmp_path, src, sast)
    (eng / "rules").mkdir()
    (eng / "rules" / "r.yml").write_text("rules: []\n", encoding="utf-8")
    _path_with(monkeypatch, _fake(tmp_path))
    r = runner.invoke(app, ["scanners", "list", "-e", str(eng)], env={"COLUMNS": "400"})
    (line,) = [ln for ln in r.output.splitlines() if ln.startswith("sast: rules in force")]
    assert r.exit_code == 0
    assert said.replace("(N rules)", f"({len(opengrep.bundled_rules())} rules)") in line
    assert ("(1 rule file)" in line) is (sast is not None and sast.get("rules") == "rules")
    monkeypatch.setenv("PATH", "/nowhere")
    r = runner.invoke(app, ["scanners", "list", "-e", str(eng)], env={"COLUMNS": "400"})
    assert "; nothing runs: opengrep not installed" in r.output


@pytest.mark.parametrize("rules", ["p/python", "nowhere", ["a", "b"], 7, {"x": 1}])
def test_a_bad_rules_value_stops_neither_the_pack_nor_the_run(tmp_path, monkeypatch, rules):
    eng = _engagement(tmp_path, {"rules": rules, "bundled": True})
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(_bundled_result("app.py", 6))))
    scan = _scan(eng)
    assert set(_by_group(scan)) == {f"group:{PY_SQL}"}
    (note,) = [n for n in scan.notes if n.startswith("sast:")]
    assert note.startswith("sast: not checked with scanners.sast.rules (")


def test_a_rule_file_opengrep_refuses_does_not_stop_the_pack(tmp_path, monkeypatch,
                                                             real_opengrep: str, samples: Path):
    _use_real(monkeypatch, tmp_path, real_opengrep)
    rules = _rules(tmp_path)
    (rules / "broken.yml").write_text("rules:\n  - id: broken\n", encoding="utf-8")
    scan = _scan(_tool(tmp_path, samples / "cross_file",
                       {"rules": str(rules)}))
    assert f"group:{PY_SQL}" in _by_group(scan) or not has_interfile(opengrep_version())
    assert any(n.startswith("sast: not checked with scanners.sast.rules (opengrep failed")
               for n in scan.notes)


def test_without_opengrep_the_run_finishes_and_says_so(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    r = runner.invoke(app, ["run", "--no-model", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    doc = (eng / "tools" / "vuln" / "docs" / "findings.md").read_text(encoding="utf-8")
    assert "sast: not checked (opengrep not installed)" in doc.split("## Not analysed", 1)[1]


def test_the_disable_switch_wins_over_an_installed_opengrep(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    _path_with(monkeypatch, _fake(tmp_path))
    monkeypatch.setenv(opengrep.DISABLE_ENV, "1")
    scan = _scan(eng)
    assert "sast: not checked (disabled by UNVARNISH_DISABLE_OPENGREP)" in scan.notes
    assert _calls(tmp_path) == []


# --- no network (criterion 9) ---------------------------------------------------------------

def test_no_command_line_names_a_registry_auto_or_a_url(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path)), "bundled": True})
    _path_with(monkeypatch, _fake(tmp_path))
    _scan(eng)
    calls = _calls(tmp_path)
    assert len(calls) == 2
    for call in calls:
        args = call["argv"]
        assert args.count("--config") == 1 and INTERFILE_FLAG in args
        for arg in args:
            own = arg.replace(str(tmp_path), "")
            assert own.lower() != "auto" and "://" not in own and "git+" not in own
            assert not own.startswith(("p/", "r/", "s/")), arg
            assert own.startswith("-") or arg in (
                "scan", BUNDLED_CONFIG, str(tmp_path / "rules"), args[-1]), arg
        assert args[-1].startswith(str(tmp_path))
        assert call["env"] == ["SEMGREP_LOG_FILE"]


# --- rule ids do not depend on the install (facts of UNVAR-254) -----------------------------

def test_ids_are_the_same_wherever_the_package_is_installed(tmp_path, monkeypatch,
                                                            real_opengrep: str, samples: Path):
    # An install path that itself holds "unvarnish." and dots, read-only as in the image.
    elsewhere = tmp_path / "unvarnish.python.x" / "site-packages" / "sast_rules"
    shutil.copytree(BUNDLED_RULES, elsewhere)
    here = run_bundled(samples / "python")
    monkeypatch.setattr(opengrep, "BUNDLED_RULES", elsewhere)
    there = run_bundled(samples / "python")
    ids = [r["check_id"] for r in here.results]
    assert ids and ids == [r["check_id"] for r in there.results]
    assert all(i.startswith("unvarnish.python.") for i in ids)


# --- Opengrep's version and cross-file tracking (criterion 5) -------------------------------

@pytest.mark.parametrize(("version", "able"), [
    ("2.0", True), ("2.0.0", True), ("2.2.0", True), ("10.1", True), ("1.27.1", False),
    ("1.99.99", False), (None, False)])
def test_cross_file_tracking_needs_opengrep_2(version, able):
    assert has_interfile(version) is able


@pytest.mark.parametrize(("version", "why"), [
    ("1.27.1", "Opengrep 1.27.1 is older than 2.0"),
    ("no number", "Opengrep's version could not be read")])
def test_an_older_opengrep_runs_within_files_and_the_run_says_so(tmp_path, monkeypatch, version,
                                                                 why):
    eng = _engagement(tmp_path, None)
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(_bundled_result("app.py", 6)),
                                  version=version))
    r = runner.invoke(app, ["run", "--no-model", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    (call,) = _calls(tmp_path)
    assert INTERFILE_FLAG not in call["argv"]
    doc = (eng / "tools" / "vuln" / "docs" / "findings.md").read_text(encoding="utf-8")
    assert "SQL built from request input in Python (opengrep)" in doc
    assert (f"sast: the interfile (cross-file) rules did not run ({why}); the rules ran within "
            "each file only") in doc.split("## Not analysed", 1)[1]


def _which(tmp_path: Path, version: str = "2.2.0"):
    binary = str(_fake(tmp_path, version=version) / "opengrep")
    return lambda name: binary


def _done(code: int, *results: dict) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], code, json.dumps(_output(*results)).encode(), b"")


@pytest.mark.parametrize("failure", ["timeout", "crash"])
def test_a_failed_cross_file_run_is_done_again_within_files(tmp_path, failure):
    commands = []

    def run(command, **kw):
        commands.append(command)
        if INTERFILE_FLAG in command:
            if failure == "timeout":
                raise subprocess.TimeoutExpired(command, kw["timeout"])
            return subprocess.CompletedProcess(command, -9, b"", b"out of memory")
        return _done(0, _bundled_result("a.py", 1))

    out = run_bundled(tmp_path, which=_which(tmp_path), run=run)
    assert [INTERFILE_FLAG in c for c in commands] == [True, False]
    assert out.note is None and [r["check_id"] for r in out.results] == [PY_SQL]
    assert out.interfile_note and ("15 minutes" if failure == "timeout" else "out of memory"
                                   ) in out.interfile_note


def test_a_failed_cross_file_run_of_the_consultants_rules_is_said(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"rules": str(_rules(tmp_path))})  # the bundled pack is off
    _path_with(monkeypatch, _fake(tmp_path))
    real = subprocess.run

    def run(command, **kw):
        if INTERFILE_FLAG in command:
            message = f"password={LEAKED_DB_URL}"
            return subprocess.CompletedProcess(command, 2, b"", message.encode())
        return real(command, **kw)

    monkeypatch.setattr(run_opengrep, "__kwdefaults__", {**run_opengrep.__kwdefaults__,
                                                         "run": run})
    scan = _scan(eng)
    assert _by_group(scan)
    (note,) = [n for n in scan.notes if n.startswith("sast:")]
    assert note.startswith("sast: the cross-file run with scanners.sast.rules failed (")
    assert note.endswith("those rules ran within each file only") and "hunter2" not in note


def test_opengrep_keeps_its_log_and_temporary_files_in_the_run_s_folder(tmp_path):
    seen = {}

    def run(command, **kw):
        seen.update(kw)
        return _done(0)

    run_bundled(tmp_path, which=_which(tmp_path), run=run)
    assert seen["env"]["TMPDIR"] == seen["cwd"]
    assert Path(seen["env"]["SEMGREP_LOG_FILE"]).parent == Path(seen["cwd"])


def test_the_real_opengrep_writes_no_log_of_the_source_in_the_home_folder(
        tmp_path, monkeypatch, real_opengrep: str, samples: Path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    assert run_bundled(samples / "python").results
    # `opengrep --version` (1.x) opens an empty one there; it holds nothing.
    assert not [p for p in home.rglob("*.log") if p.stat().st_size]


def test_messages_name_files_relative_to_the_source(tmp_path):
    root = tmp_path.resolve()
    output = {"results": [], "errors": [{"message": f"timed out on {root}/a/b.py"}]}
    done = subprocess.CompletedProcess([], 0, json.dumps(output).encode(), b"")
    assert run_bundled(tmp_path, which=_which(tmp_path), run=lambda *a, **k: done).errors == [
        "timed out on a/b.py"]
    bad = subprocess.CompletedProcess([], 2, json.dumps(output).encode(), b"")
    out = run_bundled(tmp_path, which=_which(tmp_path), run=lambda *a, **k: bad)
    assert out.note == "opengrep failed: timed out on a/b.py"


def test_dependency_folders_are_not_scanned(tmp_path, real_opengrep: str, samples: Path):
    for folder in ("src", "node_modules/x", "src/vendor/y"):
        (tmp_path / folder).mkdir(parents=True)
        shutil.copy(samples / "python" / "flaws.py", tmp_path / folder / "app.py")
    assert {r["path"] for r in run_bundled(tmp_path).results} == {"src/app.py"}
    # A source that itself lies under such a folder is still scanned.
    assert {r["path"] for r in run_bundled(tmp_path / "src" / "vendor" / "y").results} == {
        "app.py"}


def test_an_opengrep_that_never_finishes_is_a_note(tmp_path, monkeypatch):
    def run(command, **kw):
        raise subprocess.TimeoutExpired(command, kw["timeout"])

    out = run_bundled(tmp_path, which=_which(tmp_path), run=run)
    assert out.results == [] and out.interfile_note is None
    assert out.note == "opengrep failed: not finished after 30 minutes"


def test_the_depth_limit_warning_is_not_an_error_of_the_run(tmp_path):
    output = {"results": [], "errors": [
        {"level": "warn", "message": "rule x: the interfile search stopped at depth 3 with "
                                     "calls beyond it"},
        {"level": "warn", "message": f"{BUNDLED_CONFIG}.{PY_SQL} timed out on big.py"}]}
    done = subprocess.CompletedProcess([], 0, json.dumps(output).encode(), b"")
    out = run_bundled(tmp_path, which=_which(tmp_path), run=lambda *a, **k: done)
    assert out.errors == [f"{PY_SQL} timed out on big.py"]


# --- freshness -------------------------------------------------------------------------------

def test_the_digest_covers_both_rule_sets_the_switch_and_the_version(tmp_path, monkeypatch):
    rules = _rules(tmp_path)
    _path_with(monkeypatch, _fake(tmp_path))
    seen = {rules_digest("", None, bundled=True), rules_digest(str(rules), None),
            rules_digest(str(rules), None, bundled=True)}
    pack = tmp_path / "pack"
    shutil.copytree(BUNDLED_RULES, pack)
    with monkeypatch.context() as mp:
        mp.setattr(opengrep, "BUNDLED_RULES", pack)
        assert rules_digest(str(rules), None, bundled=True) in seen  # contents, not the path
        with (pack / "go.yaml").open("a", encoding="utf-8") as fh:
            fh.write("# changed\n")
        seen.add(rules_digest(str(rules), None, bundled=True))
    _fake(tmp_path, version="2.3.0")
    opengrep._version_of.cache_clear()
    seen.add(rules_digest(str(rules), None, bundled=True))
    monkeypatch.setenv("PATH", "/nowhere")
    seen.add(rules_digest(str(rules), None, bundled=True))
    assert len(seen) == 6 and "" not in seen
    assert rules_digest("", None) == ""


@pytest.mark.parametrize("value", [None, "", "p/x", "nowhere", "a\x00b", 7, ["x"], {"a": 1}])
def test_the_digest_never_raises(tmp_path, value):
    assert rules_digest(value, tmp_path) == ""
    assert rules_digest(value, tmp_path, bundled=True)


def test_the_version_is_asked_once_per_binary(tmp_path, monkeypatch):
    calls = []

    def run(command, **kw):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, b"2.2.0\n", b"")

    monkeypatch.setattr(opengrep.subprocess, "run", run)
    one, two = tmp_path / "one", tmp_path / "two"
    for p in (one, two):
        p.write_text("", encoding="utf-8")
    link = tmp_path / "opengrep"
    link.symlink_to(one)
    assert [opengrep_version(lambda n: str(link)) for _ in range(3)] == ["2.2.0"] * 3
    assert len(calls) == 1
    link.unlink()
    link.symlink_to(two)  # an upgrade behind the same PATH entry
    opengrep_version(lambda n: str(link))
    assert len(calls) == 2


def test_an_opengrep_that_cannot_start_has_no_version(tmp_path):
    broken = tmp_path / "opengrep"
    broken.write_text("not a program", encoding="utf-8")
    assert opengrep_version(lambda n: str(broken)) is None
    assert opengrep_version(lambda n: None) is None


def test_installing_opengrep_rescans(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    base = "/usr/bin:/bin"
    monkeypatch.setenv("PATH", base)
    assert not _by_group(_scan(eng))
    bindir = _fake(tmp_path, bundled=_output(_bundled_result("app.py", 6)))
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{base}")
    assert set(_by_group(_scan(eng))) == {f"group:{PY_SQL}"}


# --- where the input was read: the second evidence -------------------------------------------

def test_the_source_of_the_input_is_cited_after_the_sink(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(
        _bundled_result("db.py", 3, source=("app.py", 5)),
        _bundled_result("app.py", 6, source=("app.py", 5)))))
    (f,) = _by_group(_scan(eng)).values()
    # app.py's own sink has the same source, which is cited once.
    assert [(e.path, e.line_start) for e in f.evidence] == [
        ("app.py", 6), ("app.py", 5), ("db.py", 3)]
    assert f.evidence[1].excerpt == "name = request.args.get('name')"
    assert "matched 2 places in 2 files" in f.summary and "count:2" in f.tags
    assert "hunter2" not in f.model_dump_json()  # the trace's own text is raw source


def test_the_line_the_input_is_read_on_is_redacted(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, None)
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(
        _bundled_result("app.py", 6, source=("db.py", 3)))))
    (f,) = _by_group(_scan(eng)).values()
    assert f.evidence[1].path == "db.py"
    assert "postgres://***@db.internal" in (f.evidence[1].excerpt or "")


@pytest.mark.parametrize("source", [
    ("node_modules/x/index.js", 1),  # vendored in the census
    ("not/in/the/census.py", 1), ("../outside.py", 1), ("app.py", 6)])  # the sink itself
def test_a_source_the_scan_does_not_cover_is_not_cited(tmp_path, monkeypatch, source):
    eng = _engagement(tmp_path, None)
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(
        _bundled_result("app.py", 6, source=source))))
    (f,) = _by_group(_scan(eng)).values()
    assert [(e.path, e.line_start) for e in f.evidence] == [("app.py", 6)]


def test_max_evidence_caps_the_places_not_their_sources(tmp_path, monkeypatch):
    eng = _engagement(tmp_path, {"bundled": True, "max_evidence": 1})
    _path_with(monkeypatch, _fake(tmp_path, bundled=_output(
        _bundled_result("app.py", 6, source=("app.py", 5)),
        _bundled_result("db.py", 3, source=("app.py", 1)))))
    (f,) = _by_group(_scan(eng)).values()
    assert [e.line_start for e in f.evidence] == [6, 5]
    assert "matched 2 places" in f.summary and "first 1 of 2" in f.summary


@pytest.mark.parametrize("trace", [
    None, 5, "x", {}, [], [None], [{"kind": "source"}], [{"kind": "source", "location": 3}],
    [{"kind": "source", "location": {"path": "a.py", "start": {"line": "1"}}}],
    [{"kind": "source", "location": {"path": "a.py", "start": {"line": 0}}}],
    [{"kind": "source", "location": {"path": None, "start": {"line": 1}}}],
    [{"kind": "sink_in_call", "children": 7}]])
def test_a_malformed_trace_gives_no_source(tmp_path, trace):
    assert trace_source({"extra": {"dataflow_trace": trace}}, tmp_path) is None
    assert trace_source({"extra": None}, tmp_path) is None


def test_a_deep_trace_is_read_without_recursion(tmp_path):
    node = _node("source", str(tmp_path / "a.py"), 4)
    for _ in range(5000):
        node = _node("through", "x", 1, children=[node])
    assert trace_source({"extra": {"dataflow_trace": [node]}}, tmp_path) == ("a.py", 4)


def _finding_with_source(path: str, excerpt: str) -> Finding:
    return Finding(
        tool="t", category=Category.security, severity=Severity.high, title="x (opengrep)",
        summary="s", impact="i", remediation="r", source=Source.scanner, scanner="sast",
        tags=["opengrep"], evidence=[
            Evidence(path="app.py", line_start=1, line_end=1, excerpt="sink"),
            Evidence(path=path, line_start=2, line_end=2, excerpt=excerpt)])


def test_the_scan_phase_hides_the_second_evidence_as_it_hides_the_first(tmp_path):
    row = "alice,alice@client.example"
    (tmp_path / "book.ipynb").write_text(json.dumps(
        {"cells": [], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}), encoding="utf-8")
    (tmp_path / "flow.json").write_text(json.dumps(
        {"nodes": [{"name": "n", "type": "n8n-nodes-base.code", "typeVersion": 1,
                    "position": [0, 0], "parameters": {}}], "connections": {}}),
        encoding="utf-8")
    (tmp_path / "macro.xlsm").write_bytes(b"not a workbook")
    findings = [_finding_with_source(p, row)
                for p in ("rows.csv", "book.ipynb", "flow.json", "macro.xlsm")]
    hide_notebook_json_excerpts(findings, tmp_path)
    hide_data_file_excerpts(findings)
    place_workbook_evidence(findings, tmp_path)
    place_workflow_evidence(findings, tmp_path)
    for f in findings:
        assert f.evidence[0].excerpt == "sink"
        assert f.evidence[1].excerpt is None, f.evidence[1].path
    assert findings[-1].evidence[1].line_start is None


# --- the consultant's own rules --------------------------------------------------------------

def test_the_consultants_rules_track_across_files_too(tmp_path):
    commands = []

    def run(command, **kw):
        commands.append(command)
        return _done(0, _result(SQL_RULE, "a.py", 1, "x", "ERROR"))

    out = run_opengrep(tmp_path, _rules(tmp_path), which=_which(tmp_path), run=run)
    assert len(commands) == 1 and INTERFILE_FLAG in commands[0]
    assert [r["check_id"] for r in out.results] == [SQL_RULE]
    assert INTERFILE_FLAG not in opengrep_command(tmp_path, "rules")


def test_a_flaw_in_a_file_over_a_megabyte_is_found(tmp_path, real_opengrep):
    """UNVAR-287: Opengrep's default limit left such a file unread and the report silent. Here
    the file is mostly comments, which Opengrep reads fast on any machine."""
    flaw = "$q = $_GET['c'];\nsystem($q);\n"
    filler = "// a line of a generated header that says nothing at all\n" * 20_000
    (tmp_path / "big.php").write_text(f"<?php\n{filler}{flaw}", encoding="utf-8")
    (tmp_path / "huge.php").write_text(f"<?php\n{filler * 5}{flaw}", encoding="utf-8")
    (tmp_path / "small.php").write_text(f"<?php\n{flaw}", encoding="utf-8")
    (tmp_path / "app.min.js").write_text("a=1;\n", encoding="utf-8")
    out = run_bundled(tmp_path)
    assert out.note is None and out.interfile_note is None
    assert {(r["path"], r["start"]["line"]) for r in out.results
            if r["check_id"] == "unvarnish.php.command-injection"} == {
                ("big.php", 20_003), ("small.php", 3)}
    assert out.skipped == {"huge.php": "exceeded_size_limit", "app.min.js": "always_skipped"}
