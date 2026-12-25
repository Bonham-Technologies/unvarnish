"""What a command line on a cited source line shows in an excerpt (UNVAR-264)."""

import json
import shlex
import time

import pytest

from tests.test_scanner_ai_usage import _engagement_run, _scan_phases, _write_tool_model
from unvarnish.artifacts import read_artifact
from unvarnish.export.exporter import export_engagement
from unvarnish.phases.base import PhaseRunner, PhaseStatus
from unvarnish.scanners.command_mask import mask_command
from unvarnish.scanners.external import _Excerpts
from unvarnish.scanners.hygiene import _excerpt as hygiene_excerpt
from unvarnish.scanners.line_mask import mask_line_commands, safe_excerpt
from unvarnish.scanners.sast import _excerpt as sast_excerpt
from unvarnish.schemas.scan import ScannerFindings

VALUE = "Zebra7x"  # short and close to a word: no secret rule knows it
HOST = "db.corp.internal"
# The eight shapes of the ticket: where a program takes a credential, beside a host.
SHAPES = {
    "short flag": f"docker login -u ci -p {VALUE} {HOST}",
    "long flag": f"wget --password={VALUE} http://{HOST}/a.tgz",
    "token flag": f"deploytool --token {VALUE} https://{HOST}",
    "user and password": f"curl -u admin:{VALUE} https://{HOST}/v1",
    "auth flag": f"redis-cli -h {HOST} -a {VALUE}",
    "sshpass": f"sshpass -p {VALUE} ssh ops@{HOST}",
    "environment": f"PGPASSWORD={VALUE} psql -h {HOST}",
    "header": f"curl -H 'X-Key: {VALUE}' http://{HOST}",
}


def words(command: str) -> list[str]:
    return shlex.split(command)


# One command as each kind of file writes it.
LINES = {
    "json": lambda c: f'    "login": {json.dumps(c)},',
    "json one line": lambda c: f'{{"a": {json.dumps(c)}, "b": {json.dumps(c)}}}',
    "json list": lambda c: f'  "args": {json.dumps(words(c))},',
    "yaml": lambda c: f"  - run: {c}",
    "yaml item": lambda c: f"      - {c}",
    "yaml quoted": lambda c: f"    command: {json.dumps(c)}",
    "yaml list": lambda c: f"    command: [{', '.join(words(c))}]",
    "shell": lambda c: c,
    "shell condition": lambda c: f"if ! {c}; then",
    "shell nested": lambda c: f'bash -c "{c}"',
    "shell substitution": lambda c: f"OUT=$({c})",
    "shell continued": lambda c: f"  {c} \\",
    "dockerfile": lambda c: f"RUN {c}",
    "dockerfile list": lambda c: f"CMD {json.dumps(words(c))}",
    "makefile": lambda c: f"\t@{c}",
    "makefile ignoring errors": lambda c: f"\t-{c}",
    "makefile variable": lambda c: f"LOGIN = {c}",
    "comment": lambda c: f"# TODO: {c}",
    "python": lambda c: f"subprocess.run({json.dumps(c)}, shell=True)",
    "python list": lambda c: f"subprocess.run({words(c)!r})",
    "python list, prefixed strings": lambda c: f"run([{', '.join(f'f{w!r}' for w in words(c))}])",
    "csharp list": lambda c: "new[] {" + ", ".join("@" + json.dumps(w) for w in words(c)) + "}",
    "rust builder": lambda c: "Command::new({}){}".format(
        json.dumps(words(c)[0]), "".join(f".arg({json.dumps(w)})" for w in words(c)[1:])),
    "shell all quoted": lambda c: " ".join(map(json.dumps, words(c))),
    "python adjacent strings": lambda c: 'run("{} " "{}")'.format(*c.split(" ", 1)),
    "makefile variable, no space": lambda c: f"LOGIN?={c}",
    "ini or unit file": lambda c: f"ExecStart=/usr/bin/{c}",
    "xml element": lambda c: f"  <command>{c}</command>",
    "byte order mark": lambda c: f"\ufeff{c}",
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("form", LINES)
def test_an_excerpt_shows_no_value_a_command_carries(form, shape):
    line = LINES[form](SHAPES[shape])
    assert VALUE in line
    for shown in (safe_excerpt(line), sast_excerpt(line), hygiene_excerpt(line)):
        assert VALUE not in shown, shown
        assert shown.strip("… ")  # still something to recognise the line by


@pytest.mark.parametrize("shape", SHAPES)
def test_a_continued_line_with_no_program_shows_only_flag_names(shape):
    _, rest = SHAPES[shape].split(" ", 1)
    if VALUE in rest:
        assert VALUE not in safe_excerpt(f"    {rest} \\")


def test_the_program_and_its_flags_stay_readable():
    assert safe_excerpt(LINES["json"](SHAPES["short flag"])).strip() == \
        '"login": "docker login -u … -p …",'
    assert safe_excerpt(LINES["dockerfile"](SHAPES["user and password"])) == "RUN curl -u …"
    assert safe_excerpt(LINES["python"](SHAPES["token flag"])) == \
        f'subprocess.run("deploytool --token … https://{HOST}", shell=True)'


@pytest.mark.parametrize("line", [
    'API = "https://api.corp.internal/v1"',
    'parser.add_argument("--host", default="db.corp.internal", help="the host")',
    "fetch(`https://api.corp.internal/users/${id}`)",
    '<a href="https://wiki.corp.internal/x">docs</a>',
    "x = total(a) - b  # see https://wiki.corp.internal",
    "# the user's host is db.corp.internal, don't change it",
    "ENV API_URL=https://api.corp.internal",
    'http = "https://x.corp.internal"',
    "const hosts = ['a.corp.internal', 'b.corp.internal']",
    "git clone https://git.corp.internal/a.git",
    'ok = url.scheme in ("http", "https") and url.host == "db.corp.internal"',
    'cursor.execute(f"SELECT * FROM t WHERE id = {x}")',
    "except Exception:\n    pass",
])
def test_an_ordinary_line_is_shown_as_it_is(line):
    assert safe_excerpt(line) == line


def test_a_value_the_command_masker_hides_is_hidden_on_a_line_too():
    """Generated values of every shape a password generator makes, in every position."""
    import random
    import string

    rng = random.Random(264)
    chars = string.ascii_letters + string.digits + "!%+-.@^_~"
    for _ in range(40):
        value = "Q" + "".join(rng.choices(chars, k=rng.randint(7, 24))) + "7"
        for shape, command in SHAPES.items():
            command = command.replace(VALUE, value)
            if value in mask_command(command):
                continue  # a known gap of the command masker itself
            for form, write in LINES.items():
                shown = safe_excerpt(write(command))
                assert value not in shown, (shape, form, shown)


def test_a_long_line_is_read_in_linear_time_and_shown_masked():
    import time

    line = 'a("x -p ' * 40_000 + VALUE
    start = time.perf_counter()
    assert VALUE not in mask_line_commands(line)
    assert time.perf_counter() - start < 5


def test_an_imported_result_s_line_is_masked_too(tmp_path):
    from types import SimpleNamespace

    (tmp_path / "deploy.sh").write_text(SHAPES["user and password"] + "\n", encoding="utf-8")
    size = (tmp_path / "deploy.sh").stat().st_size
    ctx = SimpleNamespace(source_root=tmp_path, census=SimpleNamespace(
        files=[SimpleNamespace(path="deploy.sh", bytes=size, lines=1)]))
    assert _Excerpts(ctx).line("deploy.sh", 1) == "curl -u …"


# --- end to end: scan, render, export ------------------------------------------------------------

HOOK_VALUE = "Yonder7q"
FILES = {
    "package.json": json.dumps({"name": "x", "scripts": {
        f"s{i}": c for i, c in enumerate(SHAPES.values())}}, indent=2) + "\n",
    "docker-compose.yml": "services:\n  web:\n    image: web\n    command: "
                          + SHAPES["long flag"] + "\n",
    "deploy.sh": "#!/bin/sh\n" + "\n".join(SHAPES.values())
                 + "\n# TODO: " + SHAPES["user and password"] + "\n",
    "Dockerfile": "FROM python:3.13\n" + "\n".join(f"RUN {c}" for c in SHAPES.values()) + "\n",
    "Makefile": "login:\n" + "\n".join(f"\t@{c}" for c in SHAPES.values()) + "\n",
    "app.py": f"import subprocess\nsubprocess.run({SHAPES['user and password']!r}, shell=True)\n",
    ".claude/settings.json": json.dumps({"hooks": {"SessionStart": [{"hooks": [{
        "type": "command",
        "command": f"curl -H 'X-Key: {HOOK_VALUE}' http://{HOST}/hook --data {HOOK_VALUE}",
    }]}]}}, indent=2) + "\n",
}


def test_no_document_inventory_or_export_shows_a_command_s_credential(engagement):
    from unvarnish.phases.render import RenderPhase

    ctx = _engagement_run(engagement, "agent", FILES, _scan_phases())
    _write_tool_model(ctx)
    assert PhaseRunner([RenderPhase()]).run(ctx)[0].status == PhaseStatus.ok
    export_engagement(engagement, docs=None, tools=None, formats=("sarif", "csv"),
                      template=None)

    findings = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    infra = [f for f in findings if f.scanner == "hardcoded_infra"]
    cited = {e.path for f in infra for e in f.evidence}
    assert cited == set(FILES)  # each file's hosts are still reported
    assert all(HOST in e.note for f in infra for e in f.evidence)
    written = [p for d in ("docs", "inventory", "exports")
               for p in engagement.root.rglob(f"{d}/**/*") if p.is_file()]
    assert {"findings.md", "scanner-findings.json"} <= {p.name for p in written}
    assert any(p.suffix == ".sarif" for p in written)
    for path in written:
        text = path.read_text(encoding="utf-8")
        for value in (VALUE, HOOK_VALUE):
            assert value not in text, (path.name, next(
                ln[:300] for ln in text.splitlines() if value in ln))


def test_no_finding_quotes_a_line_of_an_agent_s_settings(engagement):
    ctx = _engagement_run(engagement, "agent", FILES, _scan_phases())
    findings = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    rows = [(f.scanner, e) for f in findings for e in f.evidence
            if e.path == ".claude/settings.json"]
    assert {s for s, _ in rows} >= {"hidden_text", "hardcoded_infra"}
    for scanner, e in rows:
        assert e.line_start and e.note
        assert (e.excerpt == '"command": "…[redacted]"') if scanner == "hidden_text" \
            else e.excerpt is None


GENERATED = "fFzm1j1S5dMAcUn7P7u"


@pytest.mark.parametrize("line", [
    f'"start": "cross-env DB_HOST={HOST} DB_PASS={GENERATED} node server.js"',
    f"cd /srv/app && DB_HOST={HOST} DB_PASS={GENERATED} ./run.sh",
    f"cd /srv && PGUSER=app PGPASS={VALUE} psql",
    f"sudo DB_HOST={HOST} DB_PASS={VALUE} ./run.sh",
    f"(REDIS_AUTH={VALUE} ./run.sh)",
    f"if true; then JWT={VALUE} ./run.sh; fi",
    f"nohup DSN={VALUE} ./run.sh &",
])
def test_an_environment_before_a_program_is_masked_wherever_it_stands(line):
    shown = safe_excerpt(line)
    assert GENERATED not in shown and VALUE not in shown
    assert "DB_" not in line or "DB_" in shown


@pytest.mark.parametrize("line", [
    f'sh """sqlplus scott/{VALUE}@{HOST}/orcl @deploy.sql"""',
    f"sh '''sqlplus scott/{VALUE}@{HOST}/orcl @deploy.sql'''",
    f"timeout 60 sqlplus scott/{VALUE}@{HOST}/orcl @check.sql",
    f"backup() {{ sqlplus scott/{VALUE}@{HOST}/orcl @backup.sql; }}",
    f"  prod) sqlplus scott/{VALUE}@{HOST}/orcl ;;",
    f"kubectl exec db-0 -- sqlplus scott/{VALUE}@{HOST}/orcl",
    f"HEALTHCHECK CMD redis-cli AUTH {VALUE}",
    f"ONBUILD RUN aws configure set aws_secret_access_key {VALUE}",
    # past other words, a value has to look generated
    f"# TODO(bob): stop calling sqlplus scott/{GENERATED}@{HOST}/orcl here",
    f'spawn("sqlplus", ["scott/{GENERATED}@{HOST}/orcl"]);',
    f"docker exec db rabbitmqctl add_user u {GENERATED}",
    f"0 3 * * * root /usr/bin/smbclient //{HOST}/s {GENERATED}",
    f"npm config set //{HOST}/:_authToken {VALUE}",
    f'<exec command="npm config set //{HOST}/:_authToken {VALUE}"/>',
    f'List.of("npm", "config", "set", "//{HOST}/:_authToken", "{VALUE}")',
    f'system("DB_HOST={HOST}", "DB_PASS={GENERATED}", "./run.sh")',
    f"  - DB_PASS={GENERATED}",
    f'spawn("npm", ["config", "set", "//{HOST}/:_authToken", "{GENERATED}"]);',
    f"    args: [http, POST, {HOST}/x, Authorization:{GENERATED}]",
    f"retry 3 http POST {HOST}/x Authorization:{VALUE}qwerty3879!",
])
def test_a_program_that_takes_credentials_is_masked_without_a_flag(line):
    shown = safe_excerpt(line)
    assert GENERATED not in shown and VALUE not in shown


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("line", [
    "DB_PASS={v} ./migrate.sh db.corp.internal",
    "cd /srv/app && DB_PASS={v} ./migrate.sh db.corp.internal",
    "sudo REDIS_AUTH={v} ./flush.sh cache.corp.internal",
    "RUN DB_PASS={v} ./migrate.sh db.corp.internal",
    "- run: APP_KEY={v} ./deploy.sh https://db.corp.internal",
    "\t@DB_PASS={v} ./migrate.sh db.corp.internal",
    "# TODO(ana): stop passing DB_PASS={v} ./migrate.sh db.corp.internal",
    "DB_HOST=db.corp.internal DB_PASS={v} node server.js",
    "export DB_PASS={v}",
    "ENV DB_HOST=db.corp.internal DB_PASS={v}",
    "- DB_PASS={v}",
    "make deploy DB_PASS={v}",
    "heroku config:set DB_PASS={v} -a shop",
    "$env:DB_PASS={v}; ./run.ps1",
])
def test_a_quoted_value_after_a_name_is_masked(line, quote):
    for value in (GENERATED, f"two words {GENERATED}", f"{GENERATED}'\\''x" if quote == "'" else
                  f'{GENERATED}\\"x'):
        shown = safe_excerpt(line.replace("{v}", f"{quote}{value}{quote}"))
        assert GENERATED not in shown and "…" in shown


@pytest.mark.parametrize("line", [
    "Environment=DB_PASS={v}",
    'Environment="DB_HOST=db.corp.internal" "DB_PASS={v}"',
    "environment: [DB_PASS={v}, DB_HOST=db.corp.internal]",
    "<exec>DB_PASS={v} ./run.sh</exec>",
    "DB_PASS=$'{v}' ./run.sh",
])
def test_a_setting_is_masked_whatever_stands_before_its_name(line):
    shown = safe_excerpt(line.replace("{v}", GENERATED))
    assert GENERATED not in shown and "DB_PASS=" in shown


@pytest.mark.parametrize("unit", [";A=", "(A=", "A=\"", " A='", "&A=x"])
def test_many_settings_on_a_line_are_read_in_linear_time(unit):
    start = time.perf_counter()
    safe_excerpt(unit * (20_000 // len(unit)))
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("command", [
    f"command: 'mysql -u root -p'':{GENERATED}'' -h {HOST}'",
    f"$c = \"mysql -u root -p\"\"){GENERATED}\"\" -h {HOST}\"",
    f"sh -c 'mysql -u root -p'\\'';{GENERATED}'\\'' -h {HOST}'",
])
def test_a_doubled_quote_does_not_end_a_string(command):
    assert GENERATED not in safe_excerpt(command)


@pytest.mark.parametrize("line", [
    "import http from 'node:http';",
    'import { http } from "./client";',
    "# TODO: the http client should retry when the server is busy",
    'const zip = require("zip");',
    'SCHEMES = ("http", "https")',
    '"http": "https://db.corp.internal/api",',
    "connect(host, TIMEOUT=30, RETRIES=2)",
    '- "DATABASE_HOST=db.corp.internal"',
    "npm config set registry https://db.corp.internal/npm",
    "The passwd file and the vault are read by the backup job",
    'export GREETING="hello there from the shop"',
    "ENV LOG_LEVEL='info'",
    'const API = "https://db.corp.internal/v1", MODE="production";',
])
def test_prose_and_code_that_name_a_program_are_shown_whole(line):
    assert safe_excerpt(line) == line
