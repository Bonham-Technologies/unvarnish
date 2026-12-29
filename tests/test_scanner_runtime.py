"""What it takes to run a tool (UNVAR-253): the environment variables, commands, schedules and
error tracking the `runtime` scanner reads from its code, and where they are shown."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from tests.test_scanner_agent_setup import _write
from tests.test_scanner_ai_usage import _engagement_run, _scan_phases, _write_tool_model
from unvarnish.artifacts import read_artifact
from unvarnish.cli import app
from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.model.estimate import tool_prose_block_count
from unvarnish.phases.base import PhaseRunner, PhaseStatus, is_fresh
from unvarnish.phases.compare import run_comparison
from unvarnish.phases.inventory import census_files
from unvarnish.phases.render import RenderPhase
from unvarnish.render.comparison import build_comparison_context
from unvarnish.render.markdown import make_env, prose_block_names
from unvarnish.scanners import builtin_scanners, runtime, runtime_env
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.command_mask import mask_command
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.scanners.runtime import MAX_ITEMS, NAME, RULES, RuntimeScanner
from unvarnish.scanners.runtime_env import env_reads, is_template, template_names, words
from unvarnish.schemas.comparison import Comparison
from unvarnish.schemas.finding import Category, Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import (
    Census,
    CensusTotals,
    Dependencies,
    DependencyRecord,
    Metrics,
)
from unvarnish.schemas.scan import ScannerFindings

DEFAULT = "zQ7defaultValue"


# --- reads, per language -------------------------------------------------------------------------

READS = {
    "python": (
        "import os\n"
        "from os import environ, getenv\n"
        'A = os.environ["A_KEY"]\n'                                 # 3
        f'B = os.getenv("B_KEY", "{DEFAULT}")\n'                    # 4
        "C = os.environ.get('C_KEY', None)\n"                       # 5
        f"D = os.environ.get('D_KEY') or '{DEFAULT}'\n"             # 6
        "E = environ['E_KEY'] + getenv('F_KEY')\n"                  # 7
        "if not os.getenv('G_KEY') or not os.getenv('H_KEY'):\n"    # 8
        "    raise SystemExit\n"
        "I = 'I_KEY' in os.environ\n"                               # 10
        "J = os.getenv(\n    'J_KEY',\n    default='x',\n)\n"        # 11
        "os.environ['WRITTEN'] = 'x'\n"
        "del os.environ['DELETED']\n"
        "os.environ.setdefault('K_KEY', 'x')\n"                     # 17
        "# os.environ['COMMENTED']\n"
        "for k in os.environ: print(os.environ[k], os.getenv('P_' + k), os.getenv(f'P_{k}'))\n"
        "L = os.environ['not a name'], request.environ['REMOTE_ADDR']\n",
        {"A_KEY": (3, False), "B_KEY": (4, True), "C_KEY": (5, False), "D_KEY": (6, True),
         "E_KEY": (7, False), "F_KEY": (7, False), "G_KEY": (8, False), "H_KEY": (8, False),
         "I_KEY": (10, False), "J_KEY": (11, True), "K_KEY": (17, True)}, 3),
    "typescript": (
        "const a = process.env.A_KEY\n"
        f'const b = process.env.B_KEY || "{DEFAULT}"\n'
        f"const c = process.env['C_KEY'] ?? '{DEFAULT}'\n"
        "const d = import.meta.env.VITE_D + import.meta.env.MODE\n"
        'const { E_KEY, F_KEY: f = "x", ...rest } = process.env\n'
        "if (!process.env.G_KEY || !process.env.H_KEY) throw new Error()\n"
        "process.env.WRITTEN = 'x'; delete process.env.DELETED\n"
        "// process.env.COMMENTED\n"
        "/* process.env.COMMENTED */\n"
        "const i = process.env[name] ?? process.env?.I_KEY!\n"
        "const j = Deno.env.get('J_KEY') ?? undefined\n"
        "const k = `${process.env.K_KEY}`; if (process.env.L_KEY === 'x') {}\n",
        {"A_KEY": (1, False), "B_KEY": (2, True), "C_KEY": (3, True), "VITE_D": (4, False),
         "E_KEY": (5, False), "F_KEY": (5, True), "G_KEY": (6, False), "H_KEY": (6, False),
         "I_KEY": (10, False), "J_KEY": (11, False), "K_KEY": (12, False),
         "L_KEY": (12, False)}, 1),
    "go": ('a := os.Getenv("A_KEY")\nb, ok := os.LookupEnv("B_KEY")\nc := os.Getenv(key)\n',
           {"A_KEY": (1, False), "B_KEY": (2, False)}, 1),
    "ruby": (f"a = ENV['A_KEY']\nb = ENV.fetch('B_KEY', '{DEFAULT}')\nc = ENV.fetch('C_KEY')\n"
             f"d = ENV['D_KEY'] || '{DEFAULT}'\ne = ENV.fetch('E_KEY') {{ '{DEFAULT}' }}\n"
             "ENV['WRITTEN'] = 'x'\nf = ENV.fetch 'F_KEY'\n",
             {"A_KEY": (1, False), "B_KEY": (2, True), "C_KEY": (3, False), "D_KEY": (4, True),
              "E_KEY": (5, True), "F_KEY": (7, False)}, 0),
    "php": (f"<?php\n$a = getenv('A_KEY', true);\n$b = $_ENV['B_KEY'] ?? '{DEFAULT}';\n"
            f"$c = env('C_KEY', '{DEFAULT}');\n$d = getenv('D_KEY') ?: '{DEFAULT}';\n"
            "$all = getenv(); $x = $this->env('NOT_READ');\n",
            {"A_KEY": (2, False), "B_KEY": (3, True), "C_KEY": (4, True), "D_KEY": (5, True)}, 0),
    "c_sharp": ('var a = Environment.GetEnvironmentVariable("A_KEY");\n'
                f'var b = Environment.GetEnvironmentVariable("B_KEY") ?? "{DEFAULT}";\n'
                'var c = Environment.GetEnvironmentVariable("C_KEY", '
                "EnvironmentVariableTarget.User);\n",
                {"A_KEY": (1, False), "B_KEY": (2, True), "C_KEY": (3, False)}, 0),
    "rust": ('let a = env::var("A_KEY")?;\n'
             f'let b = std::env::var("B_KEY").unwrap_or_else(|_| "{DEFAULT}".into());\n'
             'let c = env!("CARGO_PKG_VERSION");\nlet d = option_env!("D_KEY");\n'
             'let e = env::var("E_KEY").unwrap_or_else(|_| panic!("no"));\n'
             f'let f = env::var_os("F_KEY").ok().unwrap_or("{DEFAULT}");\n'
             'env::set_var("WRITTEN", "x");\n',
             {"A_KEY": (1, False), "B_KEY": (2, True), "CARGO_PKG_VERSION": (3, False),
              "D_KEY": (4, False), "E_KEY": (5, False), "F_KEY": (6, True)}, 0),
}


@pytest.mark.parametrize("language", READS)
def test_reads_per_language(language):
    text, expected, computed = READS[language]
    reads = env_reads(text, language)
    assert {r.name: (r.line, r.has_default) for r in reads if r.name} == expected
    assert len([r for r in reads if r.name is None]) == computed
    assert DEFAULT not in repr(reads)


def test_bare_environ_is_read_only_where_it_comes_from_os():
    assert not env_reads("def f(environ):\n    return environ['PATH_INFO']\n", "python")
    for line in ("from os import *", "from os import (\n    environ,\n    path,\n)"):
        assert env_reads(f"{line}\nA = environ['A']\n", "python")[0].name == "A"


def test_a_language_without_patterns_and_a_minified_line_give_nothing():
    assert env_reads('System.getenv("A")', "java") == []
    assert env_reads("x;" * 3000 + "process.env.A", "javascript") == []


def test_a_key_pasted_as_a_name_is_never_a_name():
    key = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    odd = "q8Zr2Lk9Xw4Tb7Nc5Vj1"
    reads = env_reads(f'import os\nos.getenv("{key}")\nos.getenv("{odd}")\n'
                      'os.getenv("MY_APP_S3_BUCKET_NAME_V2")\n', "python")
    assert [r.name for r in reads] == [None, None, "MY_APP_S3_BUCKET_NAME_V2"]


@pytest.mark.parametrize("language, text", [
    ("python", "os.environ[" * 100_000), ("python", "os.getenv(\n" * 100_000),
    ("python", "from os import " * 50_000), ("python", "os.getenv('A'" + " " * 500_000),
    ("typescript", "const {" * 100_000), ("typescript", "const {a,\n" * 100_000),
    ("typescript", "process.env.A ||\n" * 100_000), ("typescript", "process . env\n" * 80_000),
    ("rust", 'env::var("A").ok()' + ".ok()" * 700 + "\n" + 'env::var("A")\n' * 50_000),
    ("ruby", "ENV['" * 200_000), ("php", "getenv('A') ?:\n" * 60_000),
])
def test_hostile_source_is_read_in_bounded_time(language, text):
    started = time.perf_counter()
    env_reads(text, language)
    assert time.perf_counter() - started < 10


def test_a_name_read_many_times_is_checked_once(monkeypatch):
    """The check is the whole secret scan: once per read, a hostile file costs seconds."""
    checked = []
    monkeypatch.setattr(runtime_env, "redact_text", lambda n: checked.append(n) or n)
    reads = env_reads("a = process.env.A;\nb = process.env.B;\n" * 50, "typescript")
    assert [r.name for r in reads] == ["A", "B"] * 50
    assert sorted(checked) == ["A", "B"]


def test_env_templates():
    for name in (".env.example", ".env.sample", ".env.local.example", ".env.dist",
                 "example.env", "env.example"):
        assert is_template(name), name
    for name in (".env", ".env.production", "example.txt"):
        assert not is_template(name), name
    assert template_names("A=1\n# B = 2\nexport C=\n#D=\n  E=x=y\nnot a line\n") == set("ABCDE")
    assert words("Set `DB_URL` (not DB_URL_OLD).") >= {"DB_URL", "DB_URL_OLD"}


# --- the pass ------------------------------------------------------------------------------------

PW = "hunterValue"
TOKEN = "k3" + "ZmPq9sLx2Vn7Rt4Wy8Bd"

ENV_FILES = {
    "app/db.py": f'import os\n\nURL = os.environ["DB_URL"]\nKEY = os.getenv("API_KEY", "{PW}")\n',
    "app/jobs.py": 'import os\n\nAGAIN = os.environ["DB_URL"]\nHOME = os.environ["HOME"]\n',
    "web/pay.ts": "export const key = process.env.STRIPE_KEY\n",
    "tests/test_db.py": 'import os\nX = os.environ["ONLY_IN_TESTS"]\n',
}


def _ctx(root: Path, files: dict[str, str], *, deps=(), **options) -> ScanContext:
    _write(root, files)
    census = Census(tool="t", files=census_files(root), totals=CensusTotals())
    records = [DependencyRecord(ecosystem="pypi", name=n, constraint=None,
                                manifest="requirements.txt") for n in deps]
    return ScanContext(tool="t", source_root=root, census=census,
                       metrics=Metrics(tool="t", files=[]),
                       git=GitStats(tool="t", available=False),
                       dependencies=Dependencies(tool="t", dependencies=records),
                       options={**DEFAULT_SCANNER_OPTIONS["runtime"], **options})


def _scan(root: Path, files: dict[str, str], **kw):
    ctx = _ctx(root, files, **kw)
    scanner = RuntimeScanner()
    findings = scanner.run(ctx)
    return {f.title: f for f in findings}, ctx.inventory, scanner


def _places(var) -> list[str]:
    return [p.location() for p in var.places]


def test_each_name_once_with_every_place_and_no_default(tmp_path):
    findings, inv, _ = _scan(tmp_path, ENV_FILES)
    env = {v.name: v for v in inv.env}
    assert list(env) == ["API_KEY", "DB_URL", "HOME", "STRIPE_KEY"]
    assert _places(env["DB_URL"]) == ["app/db.py:3", "app/jobs.py:3"]
    assert _places(env["STRIPE_KEY"]) == ["web/pay.ts:1"]
    assert {n: v.has_default for n, v in env.items()} == {
        "API_KEY": True, "DB_URL": False, "HOME": False, "STRIPE_KEY": False}
    assert not any(v.documented for v in env.values()) and env["HOME"].system
    assert PW not in inv.model_dump_json()
    assert PW not in "".join(f.model_dump_json() for f in findings.values())


def test_one_low_finding_lists_the_undocumented_names_and_places(tmp_path):
    findings, _, _ = _scan(tmp_path, ENV_FILES)
    f = findings[RULES["undocumented_env"].title]
    assert (f.severity, f.category, f.effort) == (Severity.low, Category.process, "S")
    assert f.summary.startswith("The code reads 3 environment variables that no env template")
    assert [(e.path, e.line_start, e.note, e.excerpt) for e in f.evidence] == [
        ("app/db.py", 4, "reads `API_KEY`", None), ("app/db.py", 3, "reads `DB_URL`", None),
        ("web/pay.ts", 1, "reads `STRIPE_KEY`", None),
        ("app/jobs.py", 3, "reads `DB_URL`", None)]
    capped, _, _ = _scan(tmp_path, {}, max_evidence=2)
    f = capped[RULES["undocumented_env"].title]
    assert len(f.evidence) == 2 and f.summary.endswith("The first 2 of 4 places are listed.")


@pytest.mark.parametrize("path, body", [
    (".env.example", "DB_URL=\n# API_KEY=\nexport STRIPE_KEY=x\n"),
    (".env.sample", "DB_URL=\nAPI_KEY=\nSTRIPE_KEY=\n"),
    ("README.md", "Set `DB_URL`, `API_KEY` and `STRIPE_KEY`.\n"),
    ("docker-compose.yml", "services:\n  a:\n    environment:\n      DB_URL: x\n"
                           "      API_KEY: ${API_KEY}\n  b:\n    environment:\n"
                           "      - STRIPE_KEY\n      - OTHER=1\n"),
])
def test_a_documented_name_is_no_finding(tmp_path, path, body):
    findings, inv, _ = _scan(tmp_path, {**ENV_FILES, path: body})
    assert RULES["undocumented_env"].title not in findings
    assert {v.name: v.documented_in for v in inv.env} == {
        "API_KEY": [path], "DB_URL": [path], "HOME": [], "STRIPE_KEY": [path]}


def test_system_names_are_listed_and_never_undocumented(tmp_path):
    body = "import os\n" + "".join(f'os.environ["{n}"]\n' for n in
                                   ("HOME", "PATH", "USER", "TMPDIR", "LC_ALL", "XDG_CONFIG_HOME"))
    findings, inv, _ = _scan(tmp_path, {"a.py": body})
    assert RULES["undocumented_env"].title not in findings and inv.undocumented() == []
    assert len(inv.env) == 6


def test_tests_are_read_only_when_asked(tmp_path):
    assert "ONLY_IN_TESTS" not in {v.name for v in _scan(tmp_path, ENV_FILES)[1].env}
    _, inv, _ = _scan(tmp_path, ENV_FILES, include_tests=True)
    assert "ONLY_IN_TESTS" in {v.name for v in inv.env}


def test_computed_names_are_counted_in_a_note(tmp_path):
    _, inv, scanner = _scan(tmp_path, {"a.py": "import os\nos.environ[k]\nos.getenv(n + 'x')\n"})
    assert inv.computed_env_reads == 2 and inv.env == []
    assert scanner.notes == ["runtime: 2 environment variable reads use a name built at run time "
                             "and are not listed"]


def test_a_notebook_is_not_read_for_names(tmp_path):
    nb = {"cells": [{"cell_type": "code", "source": ["import os\n", 'os.environ["NB"]'],
                     "metadata": {}, "outputs": [], "execution_count": None}],
          "metadata": {"language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
    assert _scan(tmp_path, {"a.ipynb": json.dumps(nb)})[1].env == []


# --- commands ------------------------------------------------------------------------------------

COMMAND_FILES = {
    "package.json": json.dumps({"name": "a", "scripts": {
        "start": "node server.js --password=hunter2", "auth:login": "node login.js",
        "bad": 3}}, indent=2),
    "Makefile": (
        "IMAGE := web\n.PHONY: run\n\nrun: build ## start\n\t@echo hi\n\t-$(DOCKER) run \\\n"
        "\t  $(IMAGE)\n\t# a comment\n\nbuild:\n\tgo build ./...\n\nall: run build\n"
        "%.o: %.c\n\tcc -c $<\n"
        "long:\n" + "\t./step one\n" * 7),
    "Procfile": "web: gunicorn app:app\n# no\nworker: X=1 celery -A app worker\n",
    "Dockerfile": ('FROM python:3.13\nHEALTHCHECK CMD curl -f http://localhost/\n'
                   'ENTRYPOINT ["python", "-m", "app"]\nCMD gunicorn app:app \\\n  --workers 2\n'),
    "docker/Dockerfile": "FROM x\nHEALTHCHECK NONE\nCMD ['mysql', '-phunter2']\nCMD [1]\n",
    "compose.yaml": ("services:\n  web:\n    command: ./serve --port 80\n  db:\n"
                     "    entrypoint: [\"/bin/sh\", \"-c\", \"exec ./db\"]\n    command:\n"),
    "pyproject.toml": ('[project]\nname = "a"\n[project.scripts]\ntool = "app.auth:main"\n'
                       '[tool.poetry.scripts]\nother = {reference = "app.x:y", type = "file"}\n'
                       'odd = "a b c"\nskipped = 3\n'),
}


def test_commands_from_every_kind_of_file(tmp_path):
    _, inv, _ = _scan(tmp_path, COMMAND_FILES)
    got = [(c.path, c.line, c.kind, c.name, c.command) for c in inv.commands]
    assert got == [
        ("Dockerfile", 3, "Dockerfile ENTRYPOINT", "", "python -m app"),
        ("Dockerfile", 4, "Dockerfile CMD", "", "gunicorn app:app --workers 2"),
        ("Makefile", 4, "make target", "run", "echo …; $(DOCKER) run $(IMAGE)"),
        ("Makefile", 10, "make target", "build", "go build ./..."),
        ("Makefile", 16, "make target", "long", "; ".join(["./step one"] * 5) + "; …"),
        ("Procfile", 1, "Procfile process", "web", "gunicorn app:app"),
        ("Procfile", 3, "Procfile process", "worker", "X=… celery -A app worker"),
        ("compose.yaml", 3, "Compose command", "web", "./serve --port 80"),
        ("compose.yaml", 5, "Compose entrypoint", "db", '/bin/sh -c "exec ./db"'),
        ("docker/Dockerfile", 3, "Dockerfile CMD", "", "…"),
        ("docker/Dockerfile", 4, "Dockerfile CMD", "", "…"),
        ("package.json", 4, "package.json script", "start", "node server.js --password=…"),
        ("package.json", 5, "package.json script", "auth:login", "node login.js"),
        ("pyproject.toml", 4, "pyproject script", "tool", "app.auth:main"),
        ("pyproject.toml", 6, "pyproject script", "other", "app.x:y"),
        ("pyproject.toml", 7, "pyproject script", "odd", "a b c"),
    ]
    assert [p.location() for p in inv.healthchecks] == ["Dockerfile:2"]


def test_files_that_do_not_parse_are_named_in_a_note(tmp_path):
    _, inv, scanner = _scan(tmp_path, {
        "package.json": "{", "pyproject.toml": "= 1", "a/package.json": "[]",
        "b/package.json": '{"scripts": []}', "compose.yml": "a: [", "k8s/x.yaml":
        "apiVersion: v1\nkind: CronJob\nspec: {{ x }}: [\n", "s.py": "import celery\ncrontab(\n"})
    assert inv.commands == [] and inv.schedules == []
    assert scanner.notes == [
        "runtime: not read for commands and schedules (not valid JSON, TOML or YAML): "
        "`package.json`, `pyproject.toml`, `s.py` and 2 more"]


def test_a_long_list_is_cut_with_a_note(tmp_path):
    scripts = {f"s{n}": "node a.js" for n in range(MAX_ITEMS + 3)}
    scripts |= {"blank": " ", "comment": "# nothing runs"}  # not commands, so not counted
    _, inv, scanner = _scan(tmp_path, {"package.json": json.dumps({"scripts": scripts})})
    assert len(inv.commands) == MAX_ITEMS
    assert scanner.notes == ["runtime: only the first 500 of 503 commands are listed"]


@pytest.mark.parametrize("files", [
    {"package.json": json.dumps({"scripts": {f"s{n}": f"node a{n}.js" for n in range(60_000)}})},
    {"Makefile": "".join(f"t{n}:\n\t./run {n} a b\n" for n in range(60_000))},
    {"ops/crontab": "".join(f"{n % 60} * * * * ./run {n}\n" for n in range(60_000))},
], ids=lambda files: next(iter(files)))
def test_only_the_commands_that_are_kept_are_masked(tmp_path, files, monkeypatch):
    calls = []
    monkeypatch.setattr(runtime, "mask_command",
                        lambda command: calls.append(command) or mask_command(command))
    _, inv, _ = _scan(tmp_path, files)
    assert len(inv.commands) + len(inv.schedules) == MAX_ITEMS == len(calls)


def test_a_recipe_line_left_open_ends_what_is_shown(tmp_path):
    _, inv, _ = _scan(tmp_path, {"Makefile": (
        f".ONESHELL:\na:\n\t./x\n\tpython -c \"\n\tconnect({PW})\n\t\"\n"
        f"b:\n\tcat <<EOF > f\n\t{PW}\n\tEOF\n")})
    assert [c.command for c in inv.commands] == ["./x; python …; …", "cat << …; …"]


def test_half_a_character_in_a_script_does_not_stop_the_scan(tmp_path):
    _, inv, _ = _scan(tmp_path, {"package.json": '{"scripts": {"\\ud800": "node \\ud800"}}'})
    assert "node ?" in inv.model_dump_json()


def test_a_null_compose_command_is_no_command(tmp_path):
    _, inv, _ = _scan(tmp_path, {"compose.yml": "services:\n  a:\n    command: null\n"})
    assert not inv.commands


# --- schedules -----------------------------------------------------------------------------------

SCHEDULE_FILES = {
    ".github/workflows/nightly.yml": ("name: Nightly\non:\n  schedule:\n    - cron: '0 3 * * *'\n"
                                      "    - cron: not cron\njobs:\n  a:\n    steps: []\n"),
    "k8s/job.yaml": ("apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: cleanup\nspec:\n"
                     "  schedule: \"*/15 * * * *\"\n"),
    "deploy/crontab": ("# m h\nMAILTO=me\n30 2 * * 1-5 /srv/backup.sh --token abc%stdin\n"
                       "@daily root /srv/x.sh\n"),
    "jobs.js": ("const cron = require('node-cron')\n// cron.schedule('9 9 9 9 9', x)\n"
                "cron.schedule('5 4 * * sun', sendMail)\ncron.schedule(expr, x)\n"
                "cron.schedule('not a cron at all', x)\n"),
}


def _schedules(inv):
    return [(f"{s.path}:{s.line}", s.kind, s.name, s.expression) for s in inv.schedules]


def test_schedules_from_the_four_kinds_of_file(tmp_path):
    _, inv, _ = _scan(tmp_path, SCHEDULE_FILES)
    assert _schedules(inv) == [
        (".github/workflows/nightly.yml:4", "GitHub Actions", "Nightly", "0 3 * * *"),
        (".github/workflows/nightly.yml:5", "GitHub Actions", "Nightly",
         "(not a literal cron expression)"),
        ("deploy/crontab:3", "crontab", "/srv/backup.sh --token … …", "30 2 * * 1-5"),
        ("deploy/crontab:4", "crontab", "root /srv/x.sh", "@daily"),
        ("jobs.js:3", "node-cron", "sendMail", "5 4 * * sun"),
        ("k8s/job.yaml:6", "Kubernetes CronJob", "cleanup", "*/15 * * * *"),
    ]


def test_schedules_in_python(tmp_path):
    _, inv, _ = _scan(tmp_path, {
        "beat.py": ("from celery.schedules import crontab\n"
                    "app.conf.beat_schedule = {\n"
                    "    'a': {'task': 'jobs.report', 'schedule': crontab(minute=0,\n"
                    "        hour='3, 4')},\n"
                    "    'b': {'task': 'jobs.x', 'schedule': crontab(hour=HOUR)},\n"
                    "}\n"
                    "sender.add_periodic_task(crontab(), work.s('x'))\n"),
        "sched.py": ("from apscheduler.triggers.cron import CronTrigger\n"
                     "s.add_job(jobs.tick, 'cron', hour=3, minute='*/5', args=['x'])\n"
                     "s.add_job(tock, CronTrigger.from_crontab('0 6 * * *'))\n"
                     "s.add_job(tock, trigger=CronTrigger(day_of_week='mon', hour=H))\n"
                     "s.add_job(tock, 'interval', minutes=5)\n"
                     "@s.scheduled_job('cron', day='last')\n"
                     "def monthly(): pass\n"),
        "other.py": "crontab(minute=1)  # cron\n",
    })
    assert _schedules(inv) == [
        ("beat.py:3", "Celery beat", "jobs.report", "0 3,4 * * *"),
        ("beat.py:5", "Celery beat", "jobs.x", "* … * * *"),
        ("beat.py:7", "Celery beat", "work", "* * * * *"),
        ("sched.py:2", "APScheduler", "jobs.tick", "hour=3, minute=*/5"),
        ("sched.py:3", "APScheduler", "tock", "0 6 * * *"),
        ("sched.py:4", "APScheduler", "tock", "day_of_week=mon, hour=…"),
        ("sched.py:6", "APScheduler", "monthly", "day=…"),
    ]


# --- health --------------------------------------------------------------------------------------

def test_no_error_tracking_is_one_low_finding_until_an_sdk_is_declared(tmp_path):
    files = {"app.py": "print('hi')\n"}
    findings, inv, _ = _scan(tmp_path, files)
    f = findings[RULES["no_error_tracking"].title]
    assert (f.severity, f.category, f.effort) == (Severity.low, Category.reliability, "S")
    assert [(e.path, e.note, e.excerpt) for e in f.evidence] == [(".", "repository root", None)]
    findings, inv, _ = _scan(tmp_path, files, deps=["flask", "sentry-sdk"])
    assert RULES["no_error_tracking"].title not in findings
    assert [(s.name, s.path) for s in inv.error_tracking] == [("Sentry", "requirements.txt")]


@pytest.mark.parametrize("files", [
    {"a.py": "import logging\nlogging.basicConfig(level=10)\n"}, {"a.py": "import sentry_sdk\n"},
    {"a.go": 'package a\nimport "github.com/sirupsen/logrus"\n'},
    {"a.go": "package a\nvar l = slog.New(h)\n"}, {"a.rb": "L = Logger.new($stdout)\n"},
    {"a.cs": "var b = WebApplication.CreateBuilder(args);\n"},
    {"a.js": "const f = require('fastify')({ logger: true })\n"},
    {"a.js": "x()\n", "logging.yaml": "a: 1\n"}, {"a.rb": "x\n", "Gemfile": "gem 'rollbar'\n"},
    {"a.cs": "x();\n", "a.csproj": '<PackageReference Include="Serilog" />\n'},
])
def test_what_counts_as_error_tracking_or_logging(tmp_path, files):
    assert RULES["no_error_tracking"].title not in _scan(tmp_path, files)[0]


@pytest.mark.parametrize("files, reported", [
    ({"a.py": "import logging\nlog = logging.getLogger()\n# import sentry_sdk\n"}, True),
    ({"a.rb": "x\n", "Gemfile": "# gem 'rollbar'\n"}, True),
    ({"README.md": "x\n", "a.css": "a{}\n"}, False),  # no code that could report
    ({"tests/test_a.py": "x = 1\n"}, False),
    ({"pkg/__init__.py": "", "a.d.ts": "declare const x: number\n"}, False),
])
def test_what_does_not(tmp_path, files, reported):
    assert (RULES["no_error_tracking"].title in _scan(tmp_path, files)[0]) is reported


# --- options, rules and failure ------------------------------------------------------------------

def test_ignore_rules_switches_each_rule_off(tmp_path):
    files = ENV_FILES
    everything, _, _ = _scan(tmp_path, files)
    for rule in RULES.values():
        kept, inv, _ = _scan(tmp_path, files, ignore_rules=[rule.id])
        assert set(kept) == set(everything) - {rule.title}
        assert inv.env  # the inventory is written whatever is ignored
    assert {r.title for r in RULES.values()} == set(everything)
    with pytest.raises(ValueError, match="ignore_rules: unknown rule 'nope'"):
        _scan(tmp_path, files, ignore_rules=["nope"])
    with pytest.raises(ValueError, match="scanners.runtime.max_evidence must be at least 1"):
        _scan(tmp_path, files, max_evidence=0)


def test_the_rule_table_matches_the_findings(tmp_path):
    findings, _, _ = _scan(tmp_path, ENV_FILES)
    by_title = {r.title: r for r in RULES.values()}
    assert all(by_title[t].severity == f.severity for t, f in findings.items())
    assert all(f.scanner == NAME == "runtime" for f in findings.values())
    assert set(RULES) == set(EFFORT_RULES["runtime"])


def test_scanners_list_shows_the_rules(tmp_path):
    out = CliRunner().invoke(app, ["scanners", "list"], env={"COLUMNS": "250"}).output
    assert "runtime rules" in out and "hygiene rules" not in out
    for rule, family in (("undocumented_env", "environment"), ("no_error_tracking", "health")):
        row = next(line for line in out.splitlines() if rule in line)
        assert "low" in row and "S" in row and family in row
    options = next(line for line in out.splitlines() if line.startswith("│ runtime "))
    assert "ignore_rules=[], max_evidence=25, include_tests=False" in options


def test_an_unreadable_file_is_skipped(tmp_path):
    ctx = _ctx(tmp_path, {**ENV_FILES, **COMMAND_FILES})
    for name in ("app/db.py", "Dockerfile", "compose.yaml"):
        (tmp_path / name).unlink()
    RuntimeScanner().run(ctx)
    assert "API_KEY" not in {v.name for v in ctx.inventory.env}


@pytest.mark.parametrize("name, body", [
    ("Makefile", "a:" * 200_000), ("Makefile", "a:\n\tx \\\n" * 60_000),
    ("Makefile", "a" + " b" * 300_000), ("Procfile", "a" * 500_000),
    ("crontab", "* " * 300_000), ("crontab", "*,*" * 200_000 + "\n" + "* * * * * x\n" * 5_000),
    ("package.json",
     '{"scripts": {' + ",".join(f'"\\u00e9{n}": "a b"' for n in range(4000)) + "}}"),
    ("package.json", '"' * 500_000), ("package.json", "[" * 200_000),
    ("a.js", "require('node-cron');\n" + "x.schedule('* * * * *', y)\n" * 60_000),
    ("a.js", "require('cron');" + "new CronJob(" * 300),
    ("b.py", "import celery\ncrontab(" + "(" * 5000),
    ("b.py", "import celery\n" + "crontab(\n" * 90),
    ("b.py", "import apscheduler, cron\n" + "s.add_job(f, 'cron', hour=1)\n" * 4000),
    ("pyproject.toml", "[project.scripts]\n" + "".join(f'a{n} = "b:c"\n' for n in range(5000))),
    ("compose.yml", "services: {a: {command: " + "[" * 5000),
    ("compose.yml", "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"{c}: &{c} [{','.join(['*' + p] * 9)}]\n" for p, c in zip("abcdefgh", "bcdefghi",
                                                                  strict=True))
     + "services: {web: {command: *i}}\n"),
    ("Dockerfile", "CMD " + "[" * 100_000), ("Dockerfile", "CMD x \\\n" * 100_000),
    ("Gemfile", "sentry " * 100_000),
])
def test_hostile_files_are_read_in_bounded_time(tmp_path, name, body):
    ctx = _ctx(tmp_path, {name: body})
    started = time.perf_counter()
    RuntimeScanner().run(ctx)
    assert time.perf_counter() - started < 15


# --- through the CLI: the documents, the comparison and the exports ------------------------------

CLI = CliRunner()


def _init(tmp_path: Path, **tools: dict[str, str]) -> Path:
    eng = tmp_path / "eng"
    assert CLI.invoke(app, ["init", str(eng)]).exit_code == 0
    for name, files in tools.items():
        src = _write(tmp_path / "src" / name, files)
        added = CLI.invoke(app, ["add", name, "--files", str(src), "-e", str(eng)])
        assert added.exit_code == 0, added.output
    return eng


def _run(eng: Path, *args: str) -> str:
    out = CLI.invoke(app, [*args, "-e", str(eng)], env={"COLUMNS": "200"})
    assert out.exit_code == 0, out.output
    return out.output


def _architecture(eng: Path, tool: str) -> Path:
    return eng / "tools" / tool / "docs" / "architecture.md"


def test_running_it_after_a_run_without_a_model(tmp_path):
    eng = _init(tmp_path, app={**ENV_FILES, **COMMAND_FILES, **SCHEDULE_FILES},
                empty={"README.md": "nothing here\n"})
    _run(eng, "run", "--no-model")
    doc = _architecture(eng, "app").read_text(encoding="utf-8")
    assert "not a complete architecture document: the model-written parts are missing" in doc
    section = doc.split("\n## Running it\n", 1)[1]
    commands, rest = section.split("**Environment variables**", 1)
    env, schedules = rest.split("**Schedules**", 1)
    assert ("| package.json script | `start` | `node server.js --password=…` | `package.json:4` |"
            in commands)
    assert ("| `DB_URL` | `app/db.py:3`, `app/jobs.py:3` | no | **no** |" in env)
    assert ("| `API_KEY` | `app/db.py:4` | yes | **no** |" in env)
    assert "| `HOME` | `app/jobs.py:4` | no | set by the system |" in env
    for row in ("| GitHub Actions | `Nightly` | `0 3 * * *` | `.github/workflows/nightly.yml:4` |",
                "| Kubernetes CronJob | `cleanup` | `*/15 * * * *` | `k8s/job.yaml:6` |",
                "| crontab | `root /srv/x.sh` | `@daily` | `deploy/crontab:4` |",
                "| node-cron | `sendMail` | `5 4 * * sun` | `jobs.js:3` |"):
        assert row in schedules
    assert "**Error tracking and tracing:** none found." in schedules
    assert "**Dockerfile health check:** `Dockerfile:2`." in schedules
    everything = "".join(p.read_text(encoding="utf-8") for p in _generated(eng, "app"))
    assert "hunter2" not in everything and PW not in everything
    # nothing to list: no section, and so no document
    assert not _architecture(eng, "empty").exists()
    assert json.loads((eng / "tools/empty/inventory/runtime.json").read_text())["data"]["env"] == []
    status = _run(eng, "status")
    assert "2 docs" in status and "1 doc " in status and "stale" not in status


def _generated(eng: Path, tool: str) -> list[Path]:
    """Every text file Unvarnish wrote for the tool, the ingested copy of its source aside."""
    root = eng / "tools" / tool
    return [p for p in root.rglob("*") if p.is_file() and "source" not in
            p.relative_to(root).parts]


def test_the_section_sits_in_the_full_document_too(engagement):
    ctx = _engagement_run(engagement, "full", {**ENV_FILES, **COMMAND_FILES}, _scan_phases())
    _write_tool_model(ctx)
    assert PhaseRunner([RenderPhase()]).run(ctx)[0].status == PhaseStatus.ok
    doc = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert doc.index("## 6. Deployment") < doc.index("### Running it") < doc.index("## 7. How")
    assert "**Schedules**" not in doc  # a table with no rows is left out
    empty = _engagement_run(engagement, "none", {"README.md": "x\n"}, _scan_phases())
    _write_tool_model(empty)
    PhaseRunner([RenderPhase()]).run(empty)
    assert "Running it" not in empty.paths.architecture_doc.read_text(encoding="utf-8")


@pytest.mark.parametrize("broken", [False, True])
def test_without_the_scanner_there_is_no_inventory_section_or_count(engagement, broken):
    """Not registered, or failing: the inventory an earlier run left goes, as for the other
    inventories, and what showed it says "not checked"."""
    ctx = _engagement_run(engagement, "app", ENV_FILES, [*_scan_phases(), RenderPhase()])
    _engagement_run(engagement, "other", ENV_FILES, _scan_phases())
    assert ctx.paths.runtime.exists() and ctx.paths.architecture_doc.exists()

    class Broken(RuntimeScanner):
        def run(self, ctx):
            raise RuntimeError("no")

    scanners = [s for s in builtin_scanners() if s.name != NAME] + ([Broken()] if broken else [])
    PhaseRunner([*_scan_phases(scanners=scanners), RenderPhase()]).run(ctx, force=True)
    assert not ctx.paths.runtime.exists() and not ctx.paths.architecture_doc.exists()
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    assert not [f for f in scan.findings if f.scanner == NAME]
    assert ("runtime" in [s.name for s in scan.skipped]) is broken
    run_comparison(engagement)
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert _row(doc, "Undocumented env vars") == ["not checked", "3"]
    assert _row(doc, "Schedules") == ["not checked", "0"]


OVERRIDE = ("# {{ tool.name }}\n{{ tm.purpose }}\n"
            "{% for m in tm.module_map %}{{ m.path }}{% endfor %}\n")


def test_an_architecture_override_is_left_alone_without_a_model(tmp_path):
    """An override written before "Running it" takes a tool model for granted: such a run
    succeeded and left architecture.md out, and still does."""
    eng = _init(tmp_path, app=ENV_FILES)
    override = eng / "templates" / "architecture.md.j2"
    override.parent.mkdir(exist_ok=True)
    override.write_text(OVERRIDE, encoding="utf-8")
    first = _run(eng, "run", "--no-model")
    assert "architecture.md not written: its template is an override" in " ".join(first.split())
    doc = _architecture(eng, "app")
    assert not doc.exists() and (doc.parent / "findings.md").exists()
    failures = eng / "tools/app/analysis/failures.json"
    assert not failures.exists() or "architecture" not in failures.read_text(encoding="utf-8")
    second = _run(eng, "run", "--no-model")
    assert "wrote" not in second and "render" in second and second.count("fresh") >= 4, second
    # Without the override the section is written; with a copy of the bundled template too.
    override.unlink()
    _run(eng, "run", "--no-model")
    written = doc.read_text(encoding="utf-8")
    assert "## Running it" in written
    env = make_env()
    override.write_text(env.loader.get_source(env, "architecture.md.j2")[0], encoding="utf-8")
    assert "wrote" not in _run(eng, "run", "--no-model")
    # The override back: the document it did not write goes.
    override.write_text(OVERRIDE, encoding="utf-8")
    _run(eng, "run", "--no-model")
    assert not doc.exists()


# Files that fill one of the other scanner tables and leave "Running it" empty (UNVAR-267).
AGENT_ONLY = {".claude/settings.json": '{"permissions": {"allow": ["Bash(rm:*)"]}}\n',
              "notes.md": "x\n"}
SCANNER_TABLES = {
    "**Hardcoded in source (scanner)**": (
        {"app.py": 'URL = "https://billing.internal.corp/api"\n'}, "billing.internal.corp"),
    "**AI services used (scanner)**": (
        {"app.py": 'import ollama\n\nollama.chat(model="llama3.1:8b", messages=[])\n'},
        "llama3.1:8b"),
    "**AI agent setup files (scanner)**": (AGENT_ONLY, "`.claude/settings.json`"),
}


@pytest.mark.parametrize("title", SCANNER_TABLES)
def test_a_scanner_table_alone_is_written_without_a_model(engagement, title):
    files, listed = SCANNER_TABLES[title]
    ctx = _engagement_run(engagement, "app", files, [*_scan_phases(), RenderPhase()])
    doc = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert "the model-written parts are missing" in doc
    assert [ln for ln in doc.splitlines() if ln.startswith("#")] == [
        "# app: Architecture", "## Found in the code by the scanners"]
    assert [t for t in SCANNER_TABLES if t in doc] == [title]  # nothing "not checked" or empty
    assert listed in doc.split(title, 1)[1]
    assert "\n\n\n" not in doc.split("## Found", 1)[1]
    assert is_fresh(RenderPhase(), ctx)
    # Listed as an output, so a deleted document is written again.
    assert ctx.paths.architecture_doc in RenderPhase().outputs(ctx)


def test_scanner_tables_without_a_model_are_one_blank_line_apart(engagement):
    """Hardcoded values, then agent setup files, with no AI service between them."""
    files = {**SCANNER_TABLES["**Hardcoded in source (scanner)**"][0], **AGENT_ONLY}
    ctx = _engagement_run(engagement, "app", files, [*_scan_phases(), RenderPhase()])
    found = ctx.paths.architecture_doc.read_text(encoding="utf-8").split("## Found", 1)[1]
    assert [t for t in SCANNER_TABLES if t in found] == [
        "**Hardcoded in source (scanner)**", "**AI agent setup files (scanner)**"]
    assert "\n\n\n" not in found


def test_the_scanner_tables_follow_running_it_without_a_model(engagement):
    files = {**ENV_FILES, **AGENT_ONLY}
    ctx = _engagement_run(engagement, "app", files, [*_scan_phases(), RenderPhase()])
    doc = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert doc.index("## Running it") < doc.index("## Found in the code by the scanners")
    assert "**Environment variables**" in doc and "**AI agent setup files (scanner)**" in doc


def test_an_override_is_left_alone_when_only_a_scanner_table_has_content(tmp_path):
    eng = _init(tmp_path, app=AGENT_ONLY)
    override = eng / "templates" / "architecture.md.j2"
    override.parent.mkdir(exist_ok=True)
    override.write_text(OVERRIDE, encoding="utf-8")
    first = _run(eng, "run", "--no-model")
    assert "architecture.md not written: its template is an override" in " ".join(first.split())
    assert not _architecture(eng, "app").exists()
    assert "wrote" not in _run(eng, "run", "--no-model")
    override.unlink()
    _run(eng, "run", "--no-model")
    assert "**AI agent setup files (scanner)**" in _architecture(eng, "app").read_text(
        encoding="utf-8")


def test_an_architecture_override_still_renders_with_a_tool_model(engagement):
    override = engagement.root / "templates" / "architecture.md.j2"
    override.parent.mkdir(exist_ok=True)
    override.write_text(OVERRIDE, encoding="utf-8")
    ctx = _engagement_run(engagement, "app", ENV_FILES, _scan_phases())
    _write_tool_model(ctx)
    result = PhaseRunner([RenderPhase()]).run(ctx)[0]
    assert not result.failures and "not written" not in result.message
    assert ctx.paths.architecture_doc.read_text(encoding="utf-8").startswith("# app\n")
    assert ctx.paths.architecture_doc in RenderPhase().outputs(ctx)


def test_a_stale_section_goes_with_its_inventory(engagement):
    ctx = _engagement_run(engagement, "gone", ENV_FILES, [*_scan_phases(), RenderPhase()])
    assert ctx.paths.architecture_doc in RenderPhase().outputs(ctx)
    ctx.paths.runtime.write_text("{", encoding="utf-8")
    assert ctx.paths.architecture_doc not in RenderPhase().outputs(ctx)
    PhaseRunner([RenderPhase()]).run(ctx)
    assert not ctx.paths.architecture_doc.exists()


def test_the_sdk_in_requirements_removes_the_finding(engagement):
    title = RULES["no_error_tracking"].title
    for name, requirements, reported in (("without", "flask==3.0\n", True),
                                         ("with", "flask==3.0\nsentry-sdk==2.1\n", False)):
        ctx = _engagement_run(engagement, name, {
            "app.py": "x = 1\n", "requirements.txt": requirements}, _scan_phases())
        scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
        assert (title in {f.title for f in scan.findings}) is reported


LEAKS = {
    "Procfile": (f"a: mysql -uroot -p{PW}\nb: mysql -u root -p {PW}\nc: X={PW} ./serve\n"
                 f"d: ./serve --pwd={PW}\ne: ./serve --pwd {PW}\nf: redis-cli -a{PW}\n"
                 f"g: sh -c 'curl -u admin:{PW} https://x.example.org'\n"),
    "package.json": json.dumps({"scripts": {
        "a": f"curl -u admin:{PW} https://x.example.org", "b": f"redis-cli -a {PW}",
        "c": f"curl -H 'Authorization: Bearer {TOKEN}' https://x.example.org",
        "d": f"mysql --password={PW}", "e": f"mysql --password {PW}",
        "f": f"cross-env X={PW} node a.js", f"g --token={PW}": "node b.js"}}),
    "Makefile": (f"a:\n\t@sshpass -p {PW} ssh host\n\tdocker login -u me -p {PW} \\\n\t  host\n"
                 f"\t-X={PW} ./serve\nb:\n\tcurl -H \"X-Key: {PW}\" https://x.example.org\n"),
    "Dockerfile": (f'FROM x\nCMD ["mysql", "-uroot", "-p{PW}"]\nCMD ["./serve", "--pwd", "{PW}"]\n'
                   f'ENTRYPOINT ["sh", "-c", "X={PW} redis-cli -a {PW}"]\n'
                   f"CMD ./serve --auth={PW}\nCMD ['./serve', '{PW}']\n"),
    "compose.yaml": (f"services:\n  a:\n    command: mysql -p{PW}\n  b:\n"
                     f"    command: [\"docker\", \"login\", \"-p\", \"{PW}\"]\n  c:\n"
                     f"    entrypoint: ./serve --opt ${{OPT:-{PW}}}\n  d:\n"
                     f"    command:\n      - ./serve\n      - --pwd={PW}\n"
                     f"      - ${{X:-{PW}}}\n"),
    "crontab": f"0 1 * * * ./b.sh --token {PW}\n0 2 * * * ./b.sh%{PW}\n",
    ".github/workflows/a.yml": (f"name: job --password={PW}\non:\n  schedule:\n"
                                f"    - cron: '{PW}'\njobs: {{}}\n"),
    "k8s.yaml": ("apiVersion: batch/v1\nkind: CronJob\nmetadata:\n"
                 f"  name: password:{PW}\nspec:\n  schedule: '{PW}'\n"),
    "beat.py": ("import os\nfrom celery.schedules import crontab\n"
                f"os.getenv('A', '{PW}')\nos.environ.get('B') or '{PW}'\n"
                f"S = {{'x': {{'task': 'password:{PW}', 'schedule': crontab(minute='{PW}')}}}}\n"),
}


def test_no_credential_reaches_any_file_under_the_tool_or_its_exports(tmp_path):
    eng = _init(tmp_path, leaky=LEAKS)
    _run(eng, "run", "--no-model")
    formats = ["sarif", "csv", "cyclonedx"]
    if shutil.which("pandoc") and shutil.which("dot"):
        formats.append("html")
    _run(eng, "export", *(a for f in formats for a in ("--format", f)))
    exported = [p for p in (eng / "exports").rglob("*") if p.is_file()]
    files = _generated(eng, "leaky") + exported
    assert len(exported) >= 3 and {"runtime.json", "architecture.md"} <= {p.name for p in files}
    inventory = json.loads((eng / "tools/leaky/inventory/runtime.json").read_text())["data"]
    assert len(inventory["commands"]) == 25 and len(inventory["schedules"]) == 5
    for path in files:
        body = path.read_bytes()
        for value in (PW, TOKEN):
            assert value.encode() not in body, path


# --- the comparison, the prose payload and the estimate ------------------------------------------

def _row(doc: str, label: str) -> list[str]:
    line = next(line for line in doc.splitlines() if line.startswith(f"| {label} |"))
    return [c.strip() for c in line.strip(" |").split("|")][1:]


def test_the_comparison_counts_both_and_says_not_checked(engagement):
    _engagement_run(engagement, "app", {**ENV_FILES, **SCHEDULE_FILES}, _scan_phases())
    _engagement_run(engagement, "old", ENV_FILES, _scan_phases(scanners=[]))
    _engagement_run(engagement, "plain", {"README.md": "x\n"}, _scan_phases())
    run_comparison(engagement)
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert _row(doc, "Undocumented env vars") == ["3", "not checked", "0"]
    assert _row(doc, "Schedules") == ["6", "not checked", "0"]


def test_the_comparison_prose_payload_is_unchanged(engagement):
    _engagement_run(engagement, "app", {**ENV_FILES, **SCHEDULE_FILES}, _scan_phases())
    _engagement_run(engagement, "plain", {"README.md": "x\n"}, _scan_phases())
    run_comparison(engagement)
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    assert cmp.risk_table[0].undocumented_env == 3 and cmp.risk_table[0].schedules == 6

    def payload(c):
        return json.dumps(build_comparison_context(engagement, c)["prose_facts"], default=str)

    before = cmp.model_copy(update={"risk_table": [
        r.model_copy(update={"undocumented_env": None, "schedules": None})
        for r in cmp.risk_table]})
    assert payload(cmp) == payload(before)
    assert "undocumented_env" not in payload(cmp) and "schedules" not in payload(cmp)


def test_running_it_adds_no_prose_block():
    env = make_env()
    assert prose_block_names(env, "architecture.md.j2") == [
        "purpose_and_users", "deployment", "build_history"]
    assert tool_prose_block_count(env) == 5


def test_the_dry_run_estimate_is_the_same_with_the_scanner_off(tmp_path, monkeypatch):
    def estimate(folder: Path) -> str:
        eng = _init(folder, app={**ENV_FILES, **COMMAND_FILES, **SCHEDULE_FILES})
        config = yaml.safe_load((eng / "engagement.yaml").read_text(encoding="utf-8"))
        config["backends"] = {"llm": {"type": "anthropic", "api_key_env": "NOT_SET"}}
        config["models"] = {"default": {"backend": "llm", "model": "model-a"}}
        (eng / "engagement.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
        _run(eng, "run", "--no-model")
        assert (eng / "tools/app/inventory/runtime.json").exists() is on
        out = _run(eng, "run", "--dry-run", "--force")
        assert "prose blocks" in out
        return out.replace(str(folder), "")

    on = True
    with_scanner = estimate(tmp_path / "on")
    on = False
    monkeypatch.setattr("unvarnish.scanners.runtime.RuntimeScanner.run", lambda self, ctx: [])
    assert estimate(tmp_path / "off") == with_scanner
