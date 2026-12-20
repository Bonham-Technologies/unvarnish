import json
from pathlib import Path

import pytest

from tests.conftest import LEAKED_DB_URL, LEAKED_KEY
from unvarnish.artifacts import read_artifact
from unvarnish.engagement import Engagement
from unvarnish.phases.base import PhaseStatus, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners import secrets as secrets_mod
from unvarnish.scanners.secrets import (
    SecretsScanner,
    fingerprint,
    is_placeholder,
    redact,
    scan_history_lines,
    scan_text,
)
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.scan import ScannerFindings

# A second real-shaped AWS key ID, built from fragments like every credential-shaped fixture.
FAKE_AWS = "AKIA" + "ZZZZZZZZZZZZZZZ9"


def _scan(eng: Engagement, name: str) -> ScannerFindings:
    ctx = build_context(eng, name)
    assert InventoryPhase().run(ctx).status == PhaseStatus.ok
    assert GitPhase().run(ctx).status == PhaseStatus.ok
    assert ScanPhase(scanners=[SecretsScanner()]).run(ctx).status == PhaseStatus.ok
    return read_artifact(ctx.paths.scanner_findings, ScannerFindings).data


def test_history_only_secrets_are_high_and_redacted(ingested):
    out = _scan(*ingested)
    assert len(out.findings) == 2
    titles = sorted(f.title for f in out.findings)
    assert titles == [
        "AWS access key ID in git history",
        "Database connection string with embedded password in git history",
    ]
    for f in out.findings:
        assert f.severity == Severity.high
        ev = f.evidence[0]
        assert ev.path == "app.py"
        assert ev.fingerprint and len(ev.fingerprint) == 12
        assert LEAKED_KEY not in (ev.excerpt or "")
        assert "hunter2" not in (ev.excerpt or "")
        assert ev.note and "commit" in ev.note
        assert f.scanner == "secrets"


def test_current_secrets_are_critical(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "settings.py").write_text(
        'API_KEY = "sk-ant-' + 'api03-abcdefghijklmnopqrstuvwxyz0123456789"\n'
        'PASSWORD = "changeme"\n'
        'db = "mysql://root:S3cret!@10.0.0.5/app"\n'
    )
    (pile / "id_rsa").write_text(
        "-----BEGIN RSA " + "PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    (pile / "safe.py").write_text(
        'token = os.environ["TOKEN"]\nplaceholder = "<your-api-key>"\n'
    )
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    by_title = {f.title: f for f in out.findings}
    assert "Anthropic API key" in by_title
    assert "Database connection string with embedded password" in by_title
    assert "Private key material" in by_title
    assert all(f.severity == Severity.critical for f in out.findings)
    assert not any("changeme" in (f.evidence[0].excerpt or "") for f in out.findings)
    assert not any(f.evidence[0].path == "safe.py" for f in out.findings)
    key_finding = by_title["Anthropic API key"]
    assert key_finding.evidence[0].line_start == 1
    excerpt = key_finding.evidence[0].excerpt or ""
    assert "sk-a" in excerpt and "abcdefghijklmnop" not in excerpt


def test_scan_text_rules_and_redaction():
    text = f'x = "{LEAKED_KEY}"\ny = "{LEAKED_DB_URL}"\nz = "ghp_" + "a" * 36\n'
    matches = scan_text("f.py", text)
    rules = {m.rule for m in matches}
    assert {"aws_access_key", "connection_string"} <= rules
    m = next(m for m in matches if m.rule == "aws_access_key")
    assert m.line == 1 and m.raw == LEAKED_KEY
    red = redact(m.line_text, m.raw)
    assert LEAKED_KEY not in red and "AKIA" in red and "redacted" in red
    assert fingerprint(LEAKED_KEY) == fingerprint(LEAKED_KEY)
    assert len(fingerprint(LEAKED_KEY)) == 12


def test_placeholders_ignored():
    assert is_placeholder("changeme")
    assert is_placeholder("<your-api-key>")
    assert is_placeholder("${SECRET}")
    assert is_placeholder("xxxxxxxxxxxx")
    assert not is_placeholder("S3cret!Value99")
    assert scan_text("f.py", 'password = "changeme"\n') == []


def test_scan_history_lines_tracks_commit_and_path():
    lines = iter([
        "\x1e" + "c" * 40,
        "diff --git a/app.py b/app.py",
        "--- a/app.py",
        "+++ b/app.py",
        "@@ -0,0 +1 @@",
        f'+KEY = "{LEAKED_KEY}"',
        "\x1e" + "d" * 40,
        "diff --git a/other.py b/other.py",
        "+++ b/other.py",
        "-removed line with nothing",
        "+clean = 1",
    ])
    matches = scan_history_lines(lines)
    assert len(matches) == 1
    assert matches[0].commit == "c" * 40
    assert matches[0].path == "app.py"
    assert matches[0].raw == LEAKED_KEY


def test_history_scan_uses_streaming(ingested, monkeypatch):
    eng, name = ingested
    calls: list[list[str]] = []
    real = secrets_mod.git_lines

    def spy(args, cwd):
        calls.append(list(args))
        return real(args, cwd)

    monkeypatch.setattr(secrets_mod, "git_lines", spy)
    _scan(eng, name)
    assert calls and calls[0][:2] == ["log", "-p"]


# --- fixes from the whole-branch review -------------------------------------
from tests.conftest import _commit, _git  # noqa: E402
from unvarnish.scanners.secrets import redact_line  # noqa: E402


def _scan_pile(engagement: Engagement, tmp_path: Path, files: dict[str, str]) -> ScannerFindings:
    pile = tmp_path / "pile"
    pile.mkdir()
    for name, text in files.items():
        (pile / name).parent.mkdir(parents=True, exist_ok=True)
        (pile / name).write_text(text)
    ingest_tool(engagement, "pile", str(pile), "files")
    return _scan(engagement, "pile")


def test_two_secrets_on_one_line_are_both_redacted(engagement: Engagement, tmp_path: Path):
    key = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123456789"
    pw = "Tr0ub4dor&3xyz"
    out = _scan_pile(engagement, tmp_path, {
        "config.json": f'{{"apiKey": "{key}", "password": "{pw}"}}\n',
    })
    assert out.findings, "expected at least one finding"
    raw_json = (engagement.tool_paths("pile").scanner_findings).read_text()
    assert key not in raw_json and pw not in raw_json
    for f in out.findings:
        assert "Tr0u" not in (f.evidence[0].excerpt or "")


def test_value_group_matches_are_fully_redacted():
    text = 'password = "Tr0ub4dor&3xyz"\n'
    matches = scan_text("f.py", text)
    assert len(matches) == 1
    excerpt = redact_line(matches[0].line_text, matches)
    assert "Tr0u" not in excerpt and "redacted 14 chars" in excerpt
    aws = scan_text("f.py", f'k = "{LEAKED_KEY}"\n')
    assert "AKIA" in redact_line(aws[0].line_text, aws)  # prefix-rule keeps its public prefix


def test_json_and_yaml_quoted_keys_are_matched():
    assert scan_text("c.json", '"password": "hunter2hunter2"\n')
    assert scan_text("c.json", '"client_secret": "Tr0ub4dor&3xyz"\n')
    assert scan_text("c.yaml", "api_key: 'Tr0ub4dor&3xyz'\n")


def test_low_signal_values_are_not_flagged():
    assert scan_text("a.js", 'token: "undefined"\n') == []
    assert scan_text("a.js", 'const sk_class = "sk-circle-bounce-animation-x"\n') == []
    assert scan_text("a.py", 'password = "mysecretpassword"\n')  # lowercase but real-looking
    assert scan_text("a.py", 'api_key = "Tr0ub4dor&3xyz"\n')


def _history_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "hist"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    _commit(root, "leak", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    for name in files:
        (root / name).write_text("clean = 1\n")
    _commit(root, "scrub", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    return root


def test_history_findings_with_same_rule_and_file_have_distinct_ids(
    engagement: Engagement, tmp_path: Path
):
    repo = _history_repo(tmp_path, {
        "app.py": f'a = "{LEAKED_KEY}"\nb = "{FAKE_AWS}"\n',
    })
    ingest_tool(engagement, "hist", str(repo), "repo")
    out = _scan(engagement, "hist")
    ids = [f.id for f in out.findings if f.title == "AWS access key ID in git history"]
    assert len(ids) == 2 and len(set(ids)) == 2


def test_history_scan_survives_noprefix_gitconfig_and_nonascii_paths(
    engagement: Engagement, tmp_path: Path, monkeypatch
):
    gitconfig = tmp_path / "gitconfig"
    gitconfig.write_text("[diff]\n\tnoprefix = true\n\tmnemonicPrefix = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))
    repo = _history_repo(tmp_path, {"données/clé.py": f'k = "{LEAKED_KEY}"\n'})
    ingest_tool(engagement, "hist", str(repo), "repo")
    out = _scan(engagement, "hist")
    hist = [f for f in out.findings if f.title.endswith("in git history")]
    assert len(hist) == 1
    assert hist[0].evidence[0].path == "données/clé.py"


# --- fixes from the first real-repo run (ESCAPESUITE) -----------------------
def test_vendored_files_skipped_even_when_gitignored(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    (pile / "node_modules" / "lib").mkdir(parents=True)
    (pile / ".gitignore").write_text("node_modules/\n.env\n")
    (pile / "node_modules" / "lib" / "index.js").write_text(f'const k = "{FAKE_AWS}";\n')
    (pile / ".env").write_text("DB_PASSWORD=Tr0ub4dor&3xyz\n" f'AWS_KEY="{LEAKED_KEY}"\n')
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    paths = sorted({f.evidence[0].path for f in out.findings})
    assert paths == [".env"], paths  # gitignored but not vendored: still scanned


def test_test_fixture_and_env_reference_values_not_flagged():
    assert scan_text("c.toml", 'openai_api_key = "env(OPENAI_API_KEY)"\n') == []
    tsx = "autoComplete={isSignUp ? 'new-password' : 'current-password'}\n"
    assert scan_text("a.tsx", tsx) == []
    assert scan_text("t.ts", "access_token: 'test-token-abc123',\n") == []
    assert scan_text("t.ts", "token: 'mock-jwt-token-12345',\n") == []
    assert scan_text("t.ts", "apikey: 'fake-anon-key-9',\n") == []
    # A real-looking value stays a finding.
    assert scan_text("t.ts", "apikey: 'eyJ" + "hbGciOiJIUzI1NiJ9.e30.Zm9v',\n")


DOC_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----"
REAL_PEM_BODY = "MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"


def test_documented_example_keys_are_not_findings():
    text = (f'LEAKED_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
            f'aws_secret_access_key = "{DOC_SECRET}"\n'
            f'token = "ghp_EXAMPLE{"a" * 29}"\n'
            f'KEY = "{PEM}\\nMIIE...\\n-----END RSA PRIVATE KEY-----"\n'
            f'{PEM}\n...\n-----END RSA PRIVATE KEY-----\n'
            f'{PEM}\nMIIEpAIBAAK\n-----END RSA PRIVATE KEY-----\n')
    assert scan_text("f.py", text) == []
    history = scan_history_lines(iter(["\x1e" + "c" * 40, "+++ b/app.py"]
                                      + ["+" + line for line in text.splitlines()]))
    assert history == []


def test_real_shaped_aws_key_still_found():
    text = (f'k = "{LEAKED_KEY}"\n{PEM}\n{REAL_PEM_BODY}\n'
            f'one = "{PEM}\\n{REAL_PEM_BODY}\\n"\n'
            f'{PEM}\nProc-Type: 4,ENCRYPTED\n'
            f"const k = '{PEM}\\n' +\n  '{REAL_PEM_BODY}\\n' +\n"
            f'k := "{PEM}\\n" +\n\t"{REAL_PEM_BODY}"\n'
            f'lines = ["{PEM}",\n  "{REAL_PEM_BODY}",\n]\n')
    rules = sorted(m.rule for m in scan_text("f.py", text))
    assert rules == ["aws_access_key"] + ["private_key"] * 6
    history = scan_history_lines(iter(["\x1e" + "c" * 40, "+++ b/app.py"]
                                      + ["+" + line for line in text.splitlines()]))
    assert sorted(m.rule for m in history) == rules


# --- UNVAR-18: tool caches are not leaks; gitignored hits say so --------------
GITIGNORED_NOTE = "gitignored: present in the ingested copy, not in the repository"
IGNORE_RULE_NOTE = "matches a .gitignore rule: may be absent from the repository"


def test_caches_skipped_and_gitignored_hits_say_so(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    cache = pile / ".pytest_cache" / "v" / "cache"
    cache.mkdir(parents=True)
    # pytest writes its own .gitignore ("*") into the cache, so gitignore wins over BUILD_DIRS
    (pile / ".pytest_cache" / ".gitignore").write_text("# Created by pytest automatically.\n*\n")
    token = "ghp_" + "Zq7Xw2Vr9Ts4Up6Ny8Mk3Lj5Hg1Fd0Sa7Pb2"
    (cache / "nodeids").write_text(
        f'[\n  "tests/test_x.py::test_token[{token}]"\n]\n')
    (pile / ".gitignore").write_text(".env\n")
    (pile / ".env").write_text(f'AWS_KEY="{LEAKED_KEY}"\n')
    (pile / "app.py").write_text("x = 1\n")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    paths = sorted({e.path for f in out.findings for e in f.evidence})
    assert paths == [".env"], paths
    (finding,) = out.findings
    assert finding.severity == Severity.critical
    # a copy without git: whether the file is tracked is unknown, so the note says only that
    note = finding.evidence[0].note or ""
    assert IGNORE_RULE_NOTE in note and GITIGNORED_NOTE not in note


def _ignored_env_repo(tmp_path: Path, *, commit_env: bool) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text("x = 1\n")
    (root / ".env").write_text(f'AWS_KEY="{LEAKED_KEY}"\n')
    if commit_env:  # committed first, ignored afterwards: still tracked, still in the repo
        _commit(root, "add env", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    (root / ".gitignore").write_text(".env\n")
    _commit(root, "ignore env", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    return root


def test_untracked_gitignored_secret_says_not_in_repository(engagement: Engagement,
                                                            tmp_path: Path):
    ingest_tool(engagement, "repo", str(_ignored_env_repo(tmp_path, commit_env=False)), "repo")
    out = _scan(engagement, "repo")
    (finding,) = [f for f in out.findings if f.evidence[0].path == ".env"]
    assert finding.severity == Severity.critical
    assert GITIGNORED_NOTE in (finding.evidence[0].note or "")


def test_tracked_file_matching_ignore_rule_is_not_called_gitignored(engagement: Engagement,
                                                                    tmp_path: Path):
    ingest_tool(engagement, "repo", str(_ignored_env_repo(tmp_path, commit_env=True)), "repo")
    out = _scan(engagement, "repo")
    (finding,) = [f for f in out.findings if f.evidence[0].path == ".env"]
    assert finding.severity == Severity.critical
    note = finding.evidence[0].note or ""
    assert "gitignored" not in note and "may be absent" not in note


def test_tool_caches_skipped_whatever_the_exclusion_reason():
    from unvarnish.analysis.languages import Classification
    from unvarnish.schemas.inventory import FileRecord

    def rec(path: str, reason: str | None) -> FileRecord:
        return FileRecord(path=path, bytes=10, lines=1, language=None,
                          classification=Classification.config, excluded=reason is not None,
                          exclusion_reason=reason)

    skip = secrets_mod.tree_skip_reason
    assert skip(rec(".pytest_cache/v/cache/nodeids", "gitignore"))
    assert skip(rec("pkg/__pycache__/x.txt", "gitignore"))
    assert skip(rec(".mypy_cache/3.12/app.data.json", "build_output:.mypy_cache"))
    assert skip(rec("tests/.pytest_cache/v/cache/lastfailed", "gitignore"))
    assert skip(rec(".env", "gitignore")) is None
    assert skip(rec("config/local.yaml", "gitignore")) is None
    # build output is shipped code: a key baked into a bundle is a live leak, so it is read
    assert skip(rec("dist/main.js", "build_output:dist")) is None
    assert skip(rec("dist-prod/main.js", "build_output:dist-prod")) is None
    assert skip(rec("web/.next/server/app.js", "gitignore")) is None
    assert skip(rec(".vercel/.env.production.local", "gitignore")) is None
    assert skip(rec("tests/build/fixture.env", "gitignore")) is None


def test_committed_build_output_secret_is_critical(engagement: Engagement, tmp_path: Path):
    root = tmp_path / "hist"
    (root / "dist").mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")
    (root / "dist" / "bundle.js").write_text(f'const k = "{LEAKED_KEY}";\n')
    (root / "app.py").write_text("x = 1\n")
    _commit(root, "ship", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    ingest_tool(engagement, "hist", str(root), "repo")
    out = _scan(engagement, "hist")
    hits = [f for f in out.findings if f.evidence[0].path == "dist/bundle.js"]
    assert hits and all(f.severity == Severity.critical for f in hits)
    assert "gitignored" not in (hits[0].evidence[0].note or "")


def test_build_output_secret_found_without_git_history(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    (pile / "dist").mkdir(parents=True)
    (pile / "dist" / "bundle.js").write_text(f'const k = "{LEAKED_KEY}";\n')
    (pile / "app.py").write_text("x = 1\n")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    hits = [f for f in out.findings if f.evidence[0].path == "dist/bundle.js"]
    assert hits and all(f.severity == Severity.critical for f in hits)


# --- UNVAR-142: passwords in URLs and unquoted config values -------------------
# Every credential-shaped fixture is built from fragments, like the ones above.
URL_PW_CODE = "Vq7pL2" + "xR9mZk4"
URL_PW_PIP = "Pp9wQ4" + "zT6nYb2"
NPM_TOKEN = "npm_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A"
YAML_PASSWORD = "Hq3!vN8" + "sW2rLx"
YAML_API_TOKEN = "tk_" + "7Fh2Kd9Lm4Qp8Rs1"
SMTP_PW = "Mx4rT8" + "vB2nQw"
REQ_PW = "Bu1ld3r" + "Kp9Zq7"
K8S_PW = "Kz8Wn3" + "pR5tYv"
K8S_FLOW_TOKEN = "Fl0w" + "Tk9Jh2Gd"
FIXTURE_VALUES = [URL_PW_CODE, URL_PW_PIP, NPM_TOKEN, YAML_PASSWORD, YAML_API_TOKEN, SMTP_PW,
                  REQ_PW, K8S_PW, K8S_FLOW_TOKEN]

UNVAR_142_FILES = {
    "app.py": f'BASE = "https://svc:{URL_PW_CODE}@api.internal.example/v1"\n',
    "pip.conf": f"[global]\nindex-url = https://ci:{URL_PW_PIP}@pypi.internal.example/simple\n",
    ".npmrc": f"//registry.npmjs.org/:_authToken={NPM_TOKEN}\n",
    "config.yaml": f"db:\n  password: {YAML_PASSWORD}\n  api_token: {YAML_API_TOKEN}\n",
    ".env": f"SMTP_URL=smtps://mailer:{SMTP_PW}@smtp.internal.example:465\n",
    "requirements.txt": (f"--index-url https://builder:{REQ_PW}@pypi.internal.example/simple\n"
                         "requests==2.32.3\n"),
    "deploy.yaml": ("spec:\n  containers:\n    - name: app\n      env:\n"
                    "        - name: LOG_LEVEL\n          value: debug-verbose\n"
                    f"        - name: DB_PASSWORD\n          value: {K8S_PW}\n"),
    "worker.yaml": ("env: [{name: MODE, value: production},"
                    f" {{name: API_TOKEN, value: {K8S_FLOW_TOKEN}}}]\n"),
    "notes.md": ("Run against http://localhost:3000 after cloning git@github.com:org/repo.git;\n"
                 "questions to ops@internal.example or https://internal.example/help.\n"),
}


def test_urls_and_unquoted_config_values_are_findings(engagement: Engagement, tmp_path: Path):
    out = _scan_pile(engagement, tmp_path, UNVAR_142_FILES)
    by_path: dict[str, list] = {}
    for f in out.findings:
        by_path.setdefault(f.evidence[0].path, []).append(f)
    for path in ("app.py", "pip.conf", ".npmrc", ".env", "requirements.txt", "deploy.yaml",
                 "worker.yaml"):
        assert len(by_path.get(path, [])) == 1, (path, sorted(by_path))  # one per shape
    assert len(by_path["config.yaml"]) == 2  # password and api_token
    assert len(by_path["worker.yaml"]) == 1
    assert "notes.md" not in by_path
    for fs in by_path.values():
        for f in fs:
            assert f.severity == Severity.critical
            ev = f.evidence[0]
            assert ev.fingerprint and len(ev.fingerprint) == 12
            assert "redacted" in (ev.excerpt or "")
    raw_json = engagement.tool_paths("pile").scanner_findings.read_text(encoding="utf-8")
    for value in FIXTURE_VALUES:
        assert value not in raw_json, value


def test_url_password_rule_and_its_negatives():
    for text in (f'u = "https://svc:{URL_PW_CODE}@api.internal.example/v1"\n',
                 f"amqps://u:{URL_PW_CODE}@mq.internal.example\n",
                 f"postgresql+psycopg2://u:{URL_PW_CODE}@db.internal.example/app\n"):
        found = scan_text("f.py", text)
        assert [m.raw for m in found] == [URL_PW_CODE], text
    # a database URL keeps its own rule, once
    db = scan_text("f.py", f'db = "{LEAKED_DB_URL}"\n')
    assert [m.rule for m in db] == ["connection_string"]
    for text in ("http://localhost:3000\n", "git@github.com:org/repo.git\n",
                 "mail ops@internal.example\n", "https://internal.example?e=a@b.example\n",
                 "https://u:${PASSWORD}@h.example\n", "https://u:<password>@h.example\n",
                 "https://u:changeme@h.example\n", "https://u:xxx@h.example\n",
                 "https://u:@h.example\n", "https://user:password@h.example\n",
                 'f"https://{user}:{password}@h.example"\n',
                 "https://u:%(password)s@h.example\n"):
        assert scan_text("f.py", text) == [], text


def test_unquoted_config_placeholders_and_code_are_not_findings():
    yaml = ("password: changeme\napi_token: ${API_TOKEN}\nsecret: <password>\ntoken: xxx\n"
            "password:\nauth_token: xxxxxxxxxxxx\nclient_secret: ${{ secrets.CLIENT }}\n"
            "password: *db_password\nsecret: /run/secrets/db\nmax_tokens: 4096000000\n"
            "password_file: /etc/app/pw.txt\n")
    assert scan_text("config.yaml", yaml) == []
    assert scan_text(".env", "DB_PASSWORD=${DB_PASSWORD}\nAPI_KEY=changeme\n") == []
    assert scan_text("app.ini", "password = <password>\n") == []
    k8s = ("env:\n  - name: DB_PASSWORD\n    value: changeme\n"
           "  - name: API_TOKEN\n    valueFrom:\n      secretKeyRef: {name: s, key: k}\n"
           "  - name: JWT_SECRET\n    value: ${JWT_SECRET}\n")
    assert scan_text("deploy.yaml", k8s) == []
    # Ordinary code: an unquoted value is a call or a type, never a literal.
    code = ("password = get_password()\ntoken: str\napi_key = settings.API_KEY\n"
            "secret: Optional[str] = None\npassword = os.environ['DB_PASSWORD']\n")
    for path in ("app.py", "app.ts", "Main.java"):
        assert scan_text(path, code) == [], path


def test_unquoted_config_value_rule():
    assert [m.raw for m in scan_text("c.yml", f"  password: {YAML_PASSWORD}  # prod\n")] \
        == [YAML_PASSWORD]
    assert [m.raw for m in scan_text("app.ini", f"db.password = {YAML_PASSWORD}\n")] \
        == [YAML_PASSWORD]
    assert [m.raw for m in scan_text(".env.local", f"export API_KEY={YAML_API_TOKEN}\n")] \
        == [YAML_API_TOKEN]
    npm = scan_text(".npmrc", f"//registry.npmjs.org/:_authToken={NPM_TOKEN}\n")
    assert [m.raw for m in npm] == [NPM_TOKEN]
    assert NPM_TOKEN not in redact_line(npm[0].line_text, npm)
    # a value another rule already matched on the line is one match, not two
    token = "ghp_" + "Zq7Xw2Vr9Ts4Up6Ny8Mk3Lj5Hg1Fd0Sa7Pb2"
    assert [m.rule for m in scan_text("c.yaml", f"token: {token}\n")] == ["github_token"]


def test_kubernetes_env_literal_in_history():
    lines = ["\x1e" + "c" * 40, "+++ b/k8s/deploy.yaml",
             "+        - name: DB_PASSWORD", f"+          value: '{K8S_PW}'"]
    matches = scan_history_lines(iter(lines))
    assert [(m.rule, m.raw) for m in matches] == [("kubernetes_env", K8S_PW)]


def test_env_file_finding_counts_a_url_with_a_password(engagement: Engagement,
                                                       tmp_path: Path):
    from unvarnish.scanners.client_exposure import ClientExposureScanner

    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / ".env").write_text(
        f"SMTP_URL=smtps://mailer:{SMTP_PW}@smtp.internal.example:465\n"
        "HOME_URL=https://internal.example/\nCACHE_URL=redis://cache:${REDIS_PW}@cache:6379\n",
        encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile")
    assert InventoryPhase().run(ctx).status == PhaseStatus.ok
    assert GitPhase().run(ctx).status == PhaseStatus.ok
    assert ScanPhase(scanners=[ClientExposureScanner()]).run(ctx).status == PhaseStatus.ok
    out = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    creds = [f for f in out.findings if f.title == "Credentials in committed .env file"]
    assert len(creds) == 1
    assert len(creds[0].evidence) == 1 and creds[0].evidence[0].line_start == 1
    raw_json = ctx.paths.scanner_findings.read_text(encoding="utf-8")
    assert SMTP_PW not in raw_json


def test_url_password_with_a_raw_at_sign_is_redacted_whole():
    pw = "abc1@" + "Defg9"
    text = f"u = 'https://u:{pw}@h.example/x?e=a@b.example'\n"
    found = scan_text("f.py", text)
    assert [m.raw for m in found] == [pw]
    excerpt = redact_line(found[0].line_text, found)
    assert "Defg9" not in excerpt and "h.example/x" in excerpt


# --- UNVAR-142 review: shapes the first cut missed or misread ----------------------------------
def test_url_password_with_an_empty_user_or_an_encoded_first_character():
    for text, raw in ((f"redis://:{URL_PW_CODE}@cache.internal.example:6379\n", URL_PW_CODE),
                      (f"https://:{URL_PW_CODE}@h.internal.example/x\n", URL_PW_CODE),
                      (f"https://u:%21{URL_PW_CODE}@h.internal.example\n", "%21" + URL_PW_CODE)):
        assert [m.raw for m in scan_text("f.py", text)] == [raw], text
    # an image digest pinned after a tag, and anonymous FTP, hold no password
    for text in ("docker://nginx:1.25@sha256:0123456789abcdef0123456789abcdef\n",
                 "ftp://anonymous:anonymous@ftp.internal.example/pub\n"):
        assert scan_text("f.py", text) == [], text


def test_database_url_rule_stays_linear_on_a_long_line():
    import time

    line = "redis://a:" * 20_000  # 200 KB with no "@": each start scanned to the end
    start = time.perf_counter()
    assert scan_text("f.py", line + "\n") == []
    assert time.perf_counter() - start < 3  # 30 s before the bound


def test_kubernetes_env_with_crlf_line_endings():
    text = f"env:\r\n  - name: DB_PASSWORD\r\n    value: {K8S_PW}\r\n"
    assert [(m.rule, m.raw) for m in scan_text("deploy.yaml", text)] \
        == [("kubernetes_env", K8S_PW)]


def test_unquoted_values_that_are_not_literal_secrets():
    sops = "password: ENC[AES256_GCM,data:" + "q8Zk2Lw9" + ",iv:Xy3=,tag:Ab4=,type:str]\n"
    helm = "auth:\n  existingSecret: postgres-credentials\n  existing_secret: app-creds-v2\n"
    assert scan_text("secrets.enc.yaml", sops) == []
    assert scan_text("values.yaml", helm) == []
    # a URL with a password under a secret-named key is one secret, reported by the URL rule
    env = f"DATABASE_PASSWORD=https://u:{SMTP_PW}@h.internal.example/x\n"
    assert [(m.rule, m.raw) for m in scan_text(".env", env)] == [("url_password", SMTP_PW)]


def test_secret_key_names_are_secret_named():
    value = "dj-" + "Wq8Lz3Nx7Rv2Tk"
    assert [m.raw for m in scan_text(".env", f"SECRET_KEY={value}\n")] == [value]
    assert [m.raw for m in scan_text("values.yaml", f"minio:\n  secretKey: {value}\n")] \
        == [value]
    k8s = f"env:\n  - name: SECRET_KEY\n    value: {value}\n"
    assert [m.raw for m in scan_text("deploy.yaml", k8s)] == [value]


def test_long_unquoted_values_are_reported_whole():
    value = "eyJ" + "hb7Gc2Lq9Zx4" * 30  # over 256 characters, like a service JWT
    for path, text in (("c.yaml", f"service_token: {value}\n"),
                       (".env", f"SERVICE_ROLE_SECRET={value}\n"),
                       ("w.yaml", f"env: [{{name: API_TOKEN, value: {value}}}]\n"),
                       ("d.yaml", f"- name: API_TOKEN\n  value: {value}\n")):
        found = scan_text(path, text)
        assert [m.raw for m in found] == [value], path
        assert value[-12:] not in redact_line(found[0].line_text, found)


# --- UNVAR-142 QC: a match never ends inside the value, so no tail of it survives ------------
QC_S = "Sx" + "Qz7Lm2Vp9K"
QC_S2 = "Sy" + "Rw4Hn8Bt3J"
QC_T = "TAIL" + "wB4nR8"
# (path, text, the raws expected; [] when the value is not reported at all)
QC_SHAPES = [
    # config values: one token to the end of the line or a " #" comment, or not reported
    ("c.yaml", f"password: {QC_S} {QC_T} horse\n", []),
    ("c.yaml", f"api_token: {QC_S}'{QC_T}\n", [f"{QC_S}'{QC_T}"]),
    ("c.yaml", f"secret: {QC_S}#{QC_T}\n", [f"{QC_S}#{QC_T}"]),
    ("c.yaml", f"password: {QC_S} {QC_T} # rotated\n", []),
    ("c.yaml", f"password: {QC_S}  # rotated 2026\n", [QC_S]),
    ("c.yaml", f"{{user: admin, password: {QC_S}, token: {QC_S2}}}\n", [QC_S, QC_S2]),
    (".env", f"SECRET={QC_S} {QC_T}\n", []),
    (".env", f'PASSWORD={QC_S}"{QC_T}\n', [f'{QC_S}"{QC_T}']),
    (".env", f"API_KEY={QC_S}`{QC_T}\n", [f"{QC_S}`{QC_T}"]),
    ("a.ini", f"password = {QC_S}'s{QC_T}\n", [f"{QC_S}'s{QC_T}"]),
    ("a.ini", f"password = {QC_S} ; {QC_T} note\n", []),
    ("a.properties", f"db.password={QC_S}\\ {QC_T}\n", []),
    # Kubernetes values: a quoted value to its closing quote, a plain one to "," or "}"
    ("d.yaml", f'- name: DB_PASSWORD\n  value: "{QC_S}\\"{QC_T}"\n', [f'{QC_S}\\"{QC_T}']),
    ("d.yaml", f"- name: API_TOKEN\n  value: '{QC_S}''{QC_T}'\n", [f"{QC_S}''{QC_T}"]),
    ("d.yaml", f"- name: API_TOKEN\n  value: {QC_S} {QC_T} # c\n", [f"{QC_S} {QC_T}"]),
    ("w.yaml", f"env: [{{name: API_TOKEN, value: '{QC_S} {QC_T}'}}]\n", [f"{QC_S} {QC_T}"]),
    ("w.yaml", f'env: [{{name: X_SECRET, value: "{QC_S},{QC_T}"}}]\n', [f"{QC_S},{QC_T}"]),
    ("w.yaml", f"env: [{{name: X_SECRET, value: {QC_S}}}]\n", [QC_S]),
    # text after a closing quote (not valid YAML): the whole rest is the value, or no match
    ("d.yaml", f"- name: DB_PASSWORD\n  value: '{QC_S}' '{QC_T}'\n", [f"{QC_S}' '{QC_T}'"]),
    ("d.yaml", f'- name: DB_PASSWORD\n  value: "{QC_S}"{QC_T}\n', [f'{QC_S}"{QC_T}']),
    ("w.yaml", f'env: [{{name: A_TOKEN, value: "{QC_S}"{QC_T}}}]\n', []),
    ("w.yaml", f'env: [{{name: A_TOKEN, value: "{QC_S}\\\\"{QC_T}}}]\n', []),
    # a URL password longer than the 256-character window with a raw "@" in it
    ("f.py", f"u = 'https://u:{QC_S}@{'x' * 300}{QC_T}@h.example/x'\n", []),
]


@pytest.mark.parametrize(("path", "text", "raws"), QC_SHAPES)
def test_no_tail_of_a_value_survives_in_the_excerpt(path: str, text: str, raws: list[str]):
    found = scan_text(path, text)
    assert [m.raw for m in found] == raws
    for line in {m.line_text for m in found}:
        excerpt = redact_line(line, [m for m in found if m.line_text == line])
        for fragment in (QC_S, QC_S2, QC_T):
            assert fragment not in excerpt, (fragment, excerpt)
    history = scan_history_lines(iter(["\x1e" + "c" * 40, f"+++ b/{path}",
                                       *("+" + line for line in text.splitlines())]))
    assert [m.raw for m in history] == raws
    for m in history:
        excerpt = redact_line(m.line_text, [h for h in history if h.line_text == m.line_text])
        assert QC_T not in excerpt and QC_S not in excerpt


def test_no_tail_of_a_value_survives_in_the_artifact(engagement: Engagement, tmp_path: Path):
    files: dict[str, str] = {}
    for n, (path, text, _) in enumerate(QC_SHAPES):
        name = f"d{n}/{path}"
        files[name] = text
    pile = tmp_path / "pile"
    for name, text in files.items():
        (pile / name).parent.mkdir(parents=True, exist_ok=True)
        (pile / name).write_text(text, encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    _scan(engagement, "pile")
    raw_json = engagement.tool_paths("pile").scanner_findings.read_text(encoding="utf-8")
    for fragment in (QC_S, QC_S2, QC_T):
        assert fragment not in raw_json, fragment


# Lines where a secret-keyed value is not reported (spaces, an aligned flow map, a bare CR)
# but another value on the same line is: the unreported one must not show in the excerpt.
QC_MIXED = [
    ("c.yaml", f"{{a: 1,  password: {QC_S}, b: [x, token: {QC_S2}]}}\n"),
    (".env", f"export PASSWORD={QC_S} TOKEN={QC_S2}\n"),
    ("c.yaml", f"{{password: {QC_S} {QC_T}, token: {QC_S2}}}\n"),
    (".env", f"SECRET={QC_S}\rTOKEN={QC_S2}\r\n"),
    (".env", f"SECRET={QC_S}\u2028TOKEN={QC_S2}\n"),
    ("w.yaml", f"env: [{{name: API_TOKEN, value: {QC_S2}}}, "
     f"{{name: DB_PASSWORD, value: {QC_S} {QC_T}}}]\n"),
    ("w.yaml", f"env: [{{name: DB_PASSWORD, value: {QC_S} {QC_T}}}, "
     f"{{name: API_TOKEN, value: {QC_S2}}}]\n"),
    ("w.yaml", f"env: [{{name: API_TOKEN, value: {QC_S2}}}, "
     f"{{value: {QC_S} {QC_T}, name: DB_PASSWORD}}]\n"),
]


@pytest.mark.parametrize(("path", "text"), QC_MIXED)
def test_an_unreported_value_beside_a_reported_one_stays_hidden(path: str, text: str):
    history = scan_history_lines(iter(["\x1e" + "c" * 40, f"+++ b/{path}",
                                       *("+" + line for line in text.split("\n") if line)]))
    for found in (scan_text(path, text), history):
        assert found
        for line in {m.line_text for m in found}:
            excerpt = redact_line(line, [m for m in found if m.line_text == line])
            for fragment in (QC_S, QC_S2, QC_T):
                assert fragment not in excerpt, (fragment, excerpt)


def test_a_lone_redacted_value_keeps_its_marker_in_a_config_file():
    key = "sk-ant-" + "api03-Wq8Lz3Nx7Rv2Tk5Pm9Hb4Jc"
    for line in (f"api_key: {key}", f"api_key: '{key}'"):
        found = scan_text("c.yaml", line + "\n")
        assert redact_line(found[0].line_text, found).startswith("api_key: "), line
        assert "sk-a…[redacted" in redact_line(found[0].line_text, found), line


def test_unquoted_config_rule_stays_linear_on_a_long_line():
    import time

    # each line once to its end, and once with a trailing word, so every start fails late
    units = ("pwd:", "token:", "api_key=", "'token':'", "a.password: ", "token=ab&")
    for unit, tail in ((u, t) for u in units for t in ("", " x")):
        line = unit * (200_000 // len(unit)) + tail
        start = time.perf_counter()
        scan_text("c.yaml", line + "\n")
        assert time.perf_counter() - start < 1, unit


# --- UNVAR-155: every rule stays linear on long lines where each start fails late ------------
def _adversarial_lines() -> dict[str, str]:
    import base64
    import random

    size = 200_000
    blob = base64.urlsafe_b64encode(random.Random(155).randbytes(size * 3 // 4)).decode()

    def rep(unit: str, tail: str = "") -> str:
        return unit * (size // len(unit)) + tail

    return {
        "dashed run then token": rep("a-", "token=x"),
        "dashed run alone": rep("a-") + " token",
        "json base64url blob": '{"id_token": "' + blob + '"}',
        "base64url blob then token": blob + "token",
        "json blob then key": '{"data": "' + blob + '", "token": "x"}',
        "pwd colon": rep("pwd:", " x"),
        "token equals": rep("token=", " x"),
        "token double quote": rep('token="', " x"),
        "token single quote": rep("token='", " x"),
        "json key": rep("'token':'", " x"),
        "dotted key": rep("a.password: ", " x"),
        "escaped quotes": 'token="' + rep('a\\"', " x"),
        "escaped single quotes": "token='" + rep("a\\'", " x"),
        "doubled quotes": "token='" + rep("a''", " x"),
        "nested quotes": rep("token='a\"token=\"a'", " x"),
        "backslash runs": rep('token="\\', " x"),
        "quoted runs with spaces": rep('token="abcdefgh\\"x '),
        "whitespace": "token" + " " * size + "x",
        "database urls": rep("redis://a:"),
        "urls": rep("https://a:"),
        "url credentials": rep("h://a:b@"),
        "key prefixes": rep("sk-ant-a") + "\u00e9",
        "long key body": "sk-ant-" + "a" * size + "\u00e9",
        "slack prefixes": rep("xoxb-a") + "\u00e9",
        "kubernetes flow env": rep('{name: x_token, value: "\\a', " x"),
        "unicode words": rep("\u00e9-", "token=x"),
        # UNVAR-235's prefixes: a typed, `:=`, `=>` or `As String` key, an env fallback
        "typed colon equals": rep('password:="', " x"),
        "typed annotation": rep("password: Optional[str] = '", " x"),
        "hash rocket": rep("'password'=>'", " x"),
        "env fallback": rep('getenv("DB_PASSWORD",', " x"),
        "process env or": rep('process.env.TOKEN||"', " x"),
    }


ADVERSARIAL_LINES = _adversarial_lines()


@pytest.mark.parametrize("name", list(ADVERSARIAL_LINES))
def test_every_rule_stays_linear_on_a_long_adversarial_line(name: str):
    import time

    line = ADVERSARIAL_LINES[name]
    for rule in secrets_mod.RULES:
        start = time.perf_counter()
        for _ in rule.pattern.finditer(line):
            pass
        # each takes well under 0.1 s; the unbounded generic run took minutes on these lines
        assert time.perf_counter() - start < 1, (name, rule.name)


# --- UNVAR-155: a quoted value runs to its real closing quote, so no tail of it survives -----
QC_KEY = "sk-ant-" + "api03-Wq8Lz3Nx7Rv2Tk5Pm9Hb4Jc"
# (path, text, the generic raws expected)
ESCAPED_SHAPES = [
    ("c.json", f'{{"password": "{QC_S}\\"{QC_T}"}}\n', [f'{QC_S}\\"{QC_T}']),
    ("c.json", f'{{"token": "S\\"{QC_T}"}}\n', [f'S\\"{QC_T}']),
    ("c.json", f'{{"password": "{QC_S}\\"{QC_T}", "token": "{QC_S2}"}}\n',
     [f'{QC_S}\\"{QC_T}', QC_S2]),
    ("c.json", f'{{"api_key": "{QC_KEY}", "password": "{QC_S}\\"{QC_T} two words"}}\n',
     [f'{QC_S}\\"{QC_T} two words']),
    ("c.json", f'{{"api_key": "{QC_KEY}", "password": "{QC_S}\\"{QC_T}\n',
     [f'{QC_S}\\"{QC_T}']),
    ("c.yaml", f'password: "{QC_S}\\"{QC_T}"\n', [f'{QC_S}\\"{QC_T}']),
    ("c.yaml", f"api_key: '{QC_S}''{QC_T}'\n", [f"{QC_S}''{QC_T}"]),
    ("a.md", f"api_key: '{QC_S}''{QC_T}'\n", [f"{QC_S}''{QC_T}"]),
    # a doubled quote before a space is not the closing quote: the value runs to its real one
    ("a.md", f"api_key: '{QC_S}'' {QC_T}'\n", [f"{QC_S}'' {QC_T}"]),
    ("c.yaml", f"api_key: '{QC_S}'' {QC_T}'\n", [f"{QC_S}'' {QC_T}"]),
    ("a.cs", f'password = "{QC_S}"" {QC_T}"\n', [f'{QC_S}"" {QC_T}']),
    ("a.py", f"password = '{QC_S}\\'{QC_T}'\n", [f"{QC_S}\\'{QC_T}"]),
    ("a.py", f"password = \"{QC_S}'{QC_T}\"\n", [f"{QC_S}'{QC_T}"]),
    ("a.js", f"const c = {{secret: '{QC_S}\"{QC_T}'}}\n", [f'{QC_S}"{QC_T}']),
    # an escaped backslash ends the value; a final backslash before the last quote is literal
    ("a.py", f'password = "{QC_S}\\\\"  # rotated\n', [f"{QC_S}\\\\"]),
    ("c.yaml", f"password: '{QC_S}\\'\n", [f"{QC_S}\\"]),
]


@pytest.mark.parametrize(("path", "text", "raws"), ESCAPED_SHAPES)
def test_no_fragment_of_an_escaped_value_survives_in_the_excerpt(path: str, text: str,
                                                                 raws: list[str]):
    history = scan_history_lines(iter(["\x1e" + "c" * 40, f"+++ b/{path}",
                                       *("+" + line for line in text.splitlines())]))
    for found in (scan_text(path, text), history):
        assert [m.raw for m in found if m.rule == "generic_assignment"] == raws
        for line in {m.line_text for m in found}:
            excerpt = redact_line(line, [m for m in found if m.line_text == line])
            for fragment in (QC_S, QC_S2, QC_T, QC_KEY[8:]):
                assert fragment not in excerpt, (fragment, excerpt)
    for fragment in (QC_S, QC_S2, QC_T):
        assert fragment not in secrets_mod.redact_text(text), fragment


# --- UNVAR-157: translations, secret-name references and public keys are not secrets ---------
# Each exclusion sits beside a control that is still reported.
CTRL_PW = "Xk9$" + "mQ2!vR"
CTRL_RANDOM = "k8x2m9q4" + "w7e1r5t3"
CTRL_HEX = "3f9a1c7e" + "5b2d8f04a6c1e9b7d3f5a2c8"
FIREBASE_KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstu"
LOCALE_DE = "de:\n  password: Passwort\n  reset_password: Zurücksetzen\n  token: Zugangscode\n"


@pytest.mark.parametrize("path", ["config/locales/de.yml", "config/locale/de.yml",
                                  "app/i18n/de.yaml", "src/l10n/de.yml", "lang/de.yml",
                                  "res/I18N/de.properties"])
def test_locale_files_are_not_read_for_unquoted_values(path: str):
    assert scan_text(path, LOCALE_DE) == []
    # the same lines in an ordinary config file are reported, and so is a real secret
    assert [m.raw for m in scan_text("config/app.yml", LOCALE_DE)] \
        == ["Passwort", "Zurücksetzen", "Zugangscode"]
    assert [m.raw for m in scan_text("config/app.yml", f"password: {CTRL_PW}\n")] == [CTRL_PW]


def test_message_bundles_and_translations_beside_po_files_are_locale_files():
    line = "label.password=Motdepasse\n"
    assert scan_text("src/main/resources/messages_fr.properties", line) == []
    assert [m.raw for m in scan_text("src/main/resources/app.properties", line)] \
        == ["Motdepasse"]
    assert scan_text("po/fr.yml", "password: Motdepasse\n", po_dirs={"po"}) == []
    assert [m.raw for m in scan_text("po/fr.yml", "password: Motdepasse\n")] == ["Motdepasse"]
    assert [m.raw for m in scan_text("conf/fr.yml", "password: Motdepasse\n",
                                     po_dirs={"po"})] == ["Motdepasse"]
    history = scan_history_lines(iter(["\x1e" + "c" * 40, "+++ b/messages_de.properties",
                                       "+label.password=Passwort1"]))
    assert history == []


def test_locale_files_keep_the_other_rules():
    key = "sk-ant-" + "api03-Wq8Lz3Nx7Rv2Tk5Pm9Hb4Jc"
    assert [m.rule for m in scan_text("config/locales/de.yml", f"api_key: {key}\n")] \
        == ["anthropic_key"]


@pytest.mark.parametrize("line", ["adminPasswordSecret: grafana-admin",
                                  "tls.secret: my-tls-cert-name",
                                  "imagePullSecret: regcred-private",
                                  "tls:\n  secret: app.creds-v2"])
def test_a_key_naming_a_kubernetes_secret_object_is_not_a_secret(line: str):
    path = ".env" if "=" in line else "values.yaml"
    assert scan_text(path, line + "\n") == [], line


@pytest.mark.parametrize("value", [CTRL_RANDOM, CTRL_HEX, f"app-{CTRL_RANDOM}", "Grafana-Admin1",
                                   "grafana_admin-x1", "uuid-" + "3f9a1c7e-5b2d-4f6a-8c3d"])
def test_a_secret_named_key_with_a_random_looking_value_is_still_reported(value: str):
    for key in ("adminPasswordSecret", "client_secret", "tls.secret"):
        assert [m.raw for m in scan_text("values.yaml", f"{key}: {value}\n")] == [value], key


def test_a_secret_name_reference_in_a_kubernetes_env_entry():
    k8s = "env:\n  - name: tlsSecret\n    value: my-tls-cert-name\n"
    assert scan_text("deploy.yaml", k8s) == []
    assert scan_text("w.yaml", "env: [{name: tlsSecret, value: my-tls-cert-name}]\n") == []
    k8s = f"env:\n  - name: tlsSecret\n    value: {CTRL_RANDOM}\n"
    assert [m.raw for m in scan_text("deploy.yaml", k8s)] == [CTRL_RANDOM]


def test_resource_references_are_not_secrets():
    for line in ("security.token=classpath:token.txt", "jwt.secret=classpath*:keys/jwt.pem",
                 "app.api_key=file:/etc/app/api.key", "ssl.password=FILE:./keystore.pw"):
        assert scan_text("application.properties", line + "\n") == [], line
    assert [m.raw for m in scan_text("application.properties",
                                     f"security.token={CTRL_PW}\n")] == [CTRL_PW]


def test_name_value_lists_outside_an_env_list_are_not_kubernetes_env():
    for parent in ("params", "parameters", "settings"):
        text = f"{parent}:\n  - name: db-password\n    value: {CTRL_PW}\n"
        assert scan_text("x.yaml", text) == [], parent
    nested = (f"spec:\n  template:\n    env:\n      - name: A\n        valueFrom:\n"
              f"          secretKeyRef:\n            name: s\n            key: k\n"
              f"      - name: DB_PASSWORD\n        value: {CTRL_PW}\n"
              f"  args:\n  - name: db-password\n    value: {CTRL_RANDOM}\n")
    assert [m.raw for m in scan_text("deploy.yaml", nested)] == [CTRL_PW]
    for parent in ("env", "extraEnv", "extraEnvVars", "environment", "- env"):
        text = f"{parent}:\n- name: DB_PASSWORD\n  value: {CTRL_PW}\n"
        assert [m.raw for m in scan_text("values.yaml", text)] == [CTRL_PW], parent
    # a file that is the list, with no parent key, is still read as one
    assert [m.raw for m in scan_text("env.yaml", f"- name: DB_PASSWORD\n  value: {CTRL_PW}\n")] \
        == [CTRL_PW]


def test_name_value_lists_in_history_follow_the_hunk_context():
    head = ["\x1e" + "c" * 40, "+++ b/x.yaml", "@@ -1,2 +1,4 @@"]
    added = ["+  - name: db-password", f"+    value: {CTRL_PW}"]
    assert scan_history_lines(iter([*head, " params:", *added])) == []
    assert [m.raw for m in scan_history_lines(iter([*head, " env:", *added]))] == [CTRL_PW]
    # a hunk that starts inside the list does not show its parent: still reported
    assert [m.raw for m in scan_history_lines(iter([*head, *added]))] == [CTRL_PW]
    later = ["@@ -9,1 +9,2 @@", *added]
    assert [m.raw for m in scan_history_lines(iter([*head, " params:", "+  x: 1", *later]))] \
        == [CTRL_PW]


def test_public_by_design_names_are_shared_with_client_exposure():
    from unvarnish.config import DEFAULT_SCANNER_OPTIONS

    assert secrets_mod.PUBLIC_NAMES is DEFAULT_SCANNER_OPTIONS["client_exposure"]["public_names"]
    # each name was reported before UNVAR-157, and its control (the public part swapped for
    # a private one) still is, so no case passes for a reason other than the public name
    for path, line, control in (
            (".env", f"NEXT_PUBLIC_FIREBASE_API_KEY={FIREBASE_KEY}", "FIREBASE_API_KEY"),
            ("app.yaml", f"stripe_publishable_api_key: {CTRL_RANDOM}", "publishable"),
            ("w.yaml", f"env: [{{name: MAPBOX_TOKEN, value: {CTRL_RANDOM}}}]", "MAPBOX"),
            ("d.yaml", f"env:\n  - name: STRIPE_PUBLISHABLE_API_KEY\n    value: {CTRL_RANDOM}",
             "PUBLISHABLE"),
            ("d.yaml", f"env:\n  - name: POSTHOG_KEY_TOKEN\n    value: {CTRL_RANDOM}",
             "POSTHOG_KEY")):
        assert scan_text(path, line + "\n") == [], line
        private = line.replace(control, "PRIVATE_API_KEY" if "_KEY" in control else "private")
        assert scan_text(path, private + "\n") != [], private
    assert [m.raw for m in scan_text(".env", f"FIREBASE_ADMIN_API_KEY={FIREBASE_KEY}\n")] \
        == [FIREBASE_KEY]


def test_flow_mapping_values_end_before_a_comma_or_brace():
    pw2 = "Yk9$" + "mQ2!vR"
    for text in (f"{{password: {CTRL_PW}, token: {pw2}}}\n",
                 f"{{a: 1,  password: {CTRL_PW},   token: {pw2}}}\n",
                 f"creds: {{  password: {CTRL_PW},\ttoken: {pw2} }}\n"):
        assert [m.raw for m in scan_text("c.yaml", text)] == [CTRL_PW, pw2], text
    # the same value elsewhere has the same fingerprint
    block = scan_text("c.yaml", f"password: {CTRL_PW}\n")
    flow = scan_text("c.yaml", f"{{user: admin,   password: {CTRL_PW}}}\n")
    assert [secrets_mod.fingerprint_of(m) for m in flow] \
        == [secrets_mod.fingerprint_of(m) for m in block]


def test_unquoted_rules_stay_linear_on_a_long_aligned_flow_line():
    import time

    size = 200_000
    for line in ("{" + " " * size + "x", ", " * (size // 2) + "token: x y",
                 "{a: 1," + " " * size + "password: x y}", "{ password: " * (size // 12),
                 "- name: x\n" * 1000 + "  value: y",
                 # block keys with indicators, and keys the tracker cannot read (QC)
                 "env:" + " " * size + "x", "env:" + "\t" * size + "|x",
                 "env:" + " &a" * (size // 3) + " x", " " * size + "env:",
                 "a: " + "!x " * (size // 3) + ":", ":a" * (size // 2)):
        start = time.perf_counter()
        scan_text("c.yaml", line + "\n")
        assert time.perf_counter() - start < 1, line[:20]


def test_documentation_example_urls_are_low_severity(engagement: Engagement, tmp_path: Path):
    example = "https://myuser:mypassword@example.com"
    real = f"https://svc:{URL_PW_CODE}@git.internal.lan/v1"
    out = _scan_pile(engagement, tmp_path, {
        "README.md": f"Clone with {example}/repo.git\n",
        "notes.rst": "postgres://app:" + "Lq8Zr3Wn" + "@db.test/app\n",
        "GUIDE.md": f"Use {real}\n",
        "app.py": "U = 'https://u:" + "Mn4Kp9Qx" + "@example.com/x'\n",
        "docs/clone.sh": "git clone https://admin:" + "Wq5Hn2Rt" + "@example.com/repo.git\n",
    })
    by_path = {f.evidence[0].path: f for f in out.findings}
    # a prose file on an example host is not reported at all since UNVAR-194
    assert "README.md" not in by_path and "notes.rst" not in by_path
    # code in a docs directory on an example host is still a low documentation example
    assert by_path["docs/clone.sh"].severity == Severity.low
    assert "example host" in (by_path["docs/clone.sh"].evidence[0].note or "")
    assert by_path["GUIDE.md"].severity == Severity.critical  # not a reserved example host
    assert by_path["app.py"].severity == Severity.critical  # not documentation


def test_example_hosts_and_docs_paths():
    for host in ("example.com", "api.example.org", "h.example", "db.test", "localhost",
                 "x.invalid"):
        assert secrets_mod.is_example_host(host), host
    for host in ("example.com.evil.io", "myexample.com", "github.com", "testing.io"):
        assert not secrets_mod.is_example_host(host), host
    for path in ("README", "readme.txt", "docs/setup.py", "a/b/guide.md", "doc/x.yaml"):
        assert secrets_mod.is_docs_path(path), path
    for path in ("app.py", "config.yaml", "requirements.txt"):
        assert not secrets_mod.is_docs_path(path), path


# --- UNVAR-157 review: what the exclusions must not drop -----------------------------------
@pytest.mark.parametrize("path, line", [
    (".env", "JWT_SECRET=super-long-jwt-signing-secret"),
    (".env", "SESSION_SECRET=keyboard-cat-session"),
    (".env", "IMAGE_PULL_SECRET=regcred-private"),
    ("config.yml", "client_secret: correct-horse-battery-staple"),
    ("config.yml", "jwt-secret: correct-horse-battery-staple"),
    ("config.yml", "clientsecret: correct-horse-battery-staple"),
])
def test_a_snake_or_upper_case_secret_key_holds_its_value(path: str, line: str):
    # Only a camelCase `...Secret` or a dotted or bare `secret` key names a Secret object: a
    # `.env` JWT_SECRET of words joined by "-" is the hardcoded secret it looks like.
    value = line.split("=", 1)[-1].split(": ", 1)[-1]
    assert [m.raw for m in scan_text(path, line + "\n")] == [value], line


def test_a_snake_case_secret_in_a_kubernetes_env_entry_is_reported():
    value = "jwt-signing-key-dev"
    k8s = f"env:\n  - name: JWT_SECRET\n    value: {value}\n"
    assert [m.raw for m in scan_text("deploy.yaml", k8s)] == [value]
    flow = f"env: [{{name: JWT_SECRET, value: {value}}}]\n"
    assert [m.raw for m in scan_text("w.yaml", flow)] == [value]


@pytest.mark.parametrize("path", ["lang/.env", "i18n/settings.ini", "locales/app.conf",
                                  "config/locale/.npmrc", "i18n/deploy.cfg"])
def test_a_config_file_in_a_locale_directory_is_still_read(path: str):
    # a translation is YAML, JSON or properties; an .env, INI or .npmrc file is config
    assert [m.raw for m in scan_text(path, f"password = {CTRL_PW}\n")] == [CTRL_PW], path


def test_a_documentation_example_reused_outside_docs_in_history_keeps_its_severity(
    engagement: Engagement, tmp_path: Path
):
    pw = "Rq7Lm2" + "Xv9Tz4"
    root = tmp_path / "hist"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "README.md").write_text(f"Clone https://admin:{pw}@example.com/repo.git\n")
    (root / "app.py").write_text(f"DB = 'postgres://admin:{pw}@db.prod.lan/app'\n")
    _commit(root, "leak", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    (root / "app.py").write_text("DB = None\n")
    _commit(root, "scrub", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    ingest_tool(engagement, "hist", str(root), "repo")
    out = _scan(engagement, "hist")
    # the README still holds it, so the working-tree finding is the one reported
    found = [f for f in out.findings if f.evidence[0].path == "README.md"]
    assert len(found) == 1 and found[0].severity == Severity.critical
    assert "example host" not in (found[0].evidence[0].note or "")


def test_a_history_only_documentation_example_reused_in_code_is_high(
    engagement: Engagement, tmp_path: Path
):
    pw = "Rq7Lm2" + "Xv9Tz4"
    repo = _history_repo(tmp_path, {
        "README.md": f"Clone https://admin:{pw}@example.com/repo.git\n",
        "app.py": f"DB = 'postgres://admin:{pw}@db.prod.lan/app'\n",
    })
    ingest_tool(engagement, "hist", str(repo), "repo")
    out = _scan(engagement, "hist")
    found = [f for f in out.findings if f.title.endswith("in git history")]
    assert len(found) == 1 and found[0].severity == Severity.high
    assert "example host" not in (found[0].evidence[0].note or "")
    # a documentation example alone in history is still low (code in a docs directory: in a
    # README it is a placeholder URL, not reported since UNVAR-194)
    pw2 = "Hb3Nc8" + "Wd5Kp1"
    (tmp_path / "two").mkdir()
    repo2 = _history_repo(tmp_path / "two", {
        "docs/clone.sh": f"git clone https://admin:{pw2}@example.com/repo.git\n"})
    ingest_tool(engagement, "hist2", str(repo2), "repo")
    out2 = _scan(engagement, "hist2")
    low = [f for f in out2.findings if f.title.endswith("in git history")]
    assert len(low) == 1 and low[0].severity == Severity.low


# --- UNVAR-157 QC: what the exclusions must not drop, second pass --------------------------
@pytest.mark.parametrize("path, line, value", [
    ("src/main/resources/application.properties",
     "jwt.secret=acme-portal-jwt-signing-secret", "acme-portal-jwt-signing-secret"),
    (".env", "secret=prod-db-pass-2024", "prod-db-pass-2024"),
    ("settings.ini", "app.secret = prod-db-pass-2024", "prod-db-pass-2024"),
    ("app.conf", "clientSecret=prod-db-pass-2024", "prod-db-pass-2024"),
])
def test_a_secret_object_name_is_read_only_in_yaml(path: str, line: str, value: str):
    # A Kubernetes Secret is named in a YAML manifest or values file; in a properties, .env
    # or INI file the same words joined by "-" are the hardcoded secret they look like.
    assert [m.raw for m in scan_text(path, line + "\n")] == [value], path
    # the masking of model prompts reads the same rules, by the file's path
    from unvarnish.scanners.secret_mask import ToolSecrets

    assert value not in ToolSecrets().mask_text(path, line + "\n")


@pytest.mark.parametrize("opener", ["extraEnv: |", "extraEnv: |-", "extraEnv: >+2",
                                    "extraEnv: &env |", "extraEnv: !!str |",
                                    "extraEnv: |  # rendered by tpl"])
def test_an_env_list_in_a_helm_block_scalar_is_read(opener: str):
    text = f"grafana:\n  {opener}\n    - name: DB_PASSWORD\n      value: {CTRL_PW}\n"
    assert [m.raw for m in scan_text("values.yaml", text)] == [CTRL_PW], opener
    history = scan_history_lines(iter(["\x1e" + "c" * 40, "+++ b/values.yaml",
                                       *("+" + t for t in text.splitlines())]))
    assert [m.raw for m in history] == [CTRL_PW], opener


@pytest.mark.parametrize("opener", ['"extra env vars":', "app/config:", "{{ .Values.k }}:",
                                    "x" * 200 + ":"])
def test_an_unreadable_block_key_makes_the_parent_unknown(opener: str):
    # a key the tracker cannot read could be an env list: fail safe, as with no parent
    text = f"params:\n  {opener}\n    - name: DB_PASSWORD\n      value: {CTRL_PW}\n"
    assert [m.raw for m in scan_text("values.yaml", text)] == [CTRL_PW], opener
    # a readable non-env parent still ends it
    text = f"params:\n  settings:\n    - name: DB_PASSWORD\n      value: {CTRL_PW}\n"
    assert scan_text("values.yaml", text) == []


@pytest.mark.parametrize("path, text", [
    ("lang/docker-compose.yml", f"environment:\n  DB_PASSWORD: {CTRL_PW}\n"),
    ("i18n/compose.yaml", f"environment:\n  DB_PASSWORD: {CTRL_PW}\n"),
    ("services/i18n/src/main/resources/application.properties",
     f"spring.datasource.password={CTRL_PW}\n"),
    ("i18n/application-prod.yml", f"password: {CTRL_PW}\n"),
    ("services/i18n/k8s/deployment.yaml",
     f"env:\n  - name: DB_PASSWORD\n    value: {CTRL_PW}\n"),
    ("locales/values.yaml", f"password: {CTRL_PW}\n"),
    ("locale/Chart.yaml", f"password: {CTRL_PW}\n"),
    ("lang/helm/de.yaml", f"password: {CTRL_PW}\n"),
    ("i18n/deploy/de.yml", f"password: {CTRL_PW}\n"),
    ("charts/app/locales/de.yaml", f"password: {CTRL_PW}\n"),
    ("i18n/a/b/c.yml", f"password: {CTRL_PW}\n"),
    ("po/docker-compose.yml", f"environment:\n  DB_PASSWORD: {CTRL_PW}\n"),
    # a service or module named i18n or lang holds config too: only a file that shows it is
    # a translation (a locale-tag name or folder, or a bundle name) is skipped
    ("services/i18n/config.yml", f"password: {CTRL_PW}\n"),
    ("lang/secrets.yml", f"password: {CTRL_PW}\n"),
    ("i18n/secret.yaml", f"stringData:\n  password: {CTRL_PW}\n"),
    ("i18n/configmap.yaml", f"env:\n  - name: DB_PASSWORD\n    value: {CTRL_PW}\n"),
    ("lang/.gitlab-ci.yml", f"variables:\n  DB_PASSWORD: {CTRL_PW}\n"),
    ("packages/i18n/serverless.yml", f"environment:\n  DB_PASSWORD: {CTRL_PW}\n"),
    ("i18n/config/database.yml", f"password: {CTRL_PW}\n"),
    ("services/lang/gradle.properties", f"db.password={CTRL_PW}\n"),
    ("i18n/statefulset.yaml", f"env:\n  - name: DB_PASSWORD\n    value: {CTRL_PW}\n"),
    ("lang/group_vars/all.yml", f"password: {CTRL_PW}\n"),
    ("i18n/appsettings.json", f'{{"ConnectionStrings": {{"password": "{CTRL_PW}"}}}}\n'),
    ("po/settings.yml", f"password: {CTRL_PW}\n"),
    # a language code followed by a word that is no region or script is not a locale tag
    ("i18n/my_keys.yml", f"password: {CTRL_PW}\n"),
    ("lang/my_db.yml", f"password: {CTRL_PW}\n"),
    ("i18n/no_auth.yml", f"password: {CTRL_PW}\n"),
    ("i18n/to_prod.yml", f"password: {CTRL_PW}\n"),
    ("i18n/is-prod.yml", f"password: {CTRL_PW}\n"),
    ("lang/id_keys.yml", f"password: {CTRL_PW}\n"),
    ("services/i18n/db_my_keys.yml", f"password: {CTRL_PW}\n"),
    ("po/my_keys.yml", f"password: {CTRL_PW}\n"),
])
def test_deployment_config_and_deep_files_are_not_translations(path: str, text: str):
    po = {"po"}
    assert [m.raw for m in scan_text(path, text, po_dirs=po)] == [CTRL_PW], path
    assert not secrets_mod.is_locale_path(path, po), path


@pytest.mark.parametrize("path", ["locales/de.yml", "locales/de/messages.yml",
                                  "config/locales/de.yml", "app/i18n/fr/common.json",
                                  "Lang/de.properties", "config/locales/devise.de.yml",
                                  "i18n/pt_BR.json", "locales/zh-Hans/strings.yml",
                                  "i18n/translations.yml", "locale/app_de.properties",
                                  "locales/es-419.yml", "locales/en-us.json"])
def test_a_locale_directory_counts_as_the_parent_or_grandparent(path: str):
    assert secrets_mod.is_locale_path(path), path
    assert scan_text(path, LOCALE_DE) == [], path


# --- UNVAR-190: every secret-named value on a line with a reported secret is redacted -------
# Built from fragments, like every credential-shaped fixture, so no scanner flags this file.
LINE_PW = "Fk9" + "Lm2Qx7Rv4Tz8"  # unquoted, or quoted with a space: never reported itself
LINE_PW_SPACED = "Fk9Lm2" + " Qx7Rv4Tz8"
LINE_TOKEN = "tk_" + "9Hq2Wm7Rx4Lp8Vz3Nc6Bj1Ks5D"  # quoted: reported, 29 characters
LINE_TOKEN2 = "tk_" + "4Vb8Nm2Qw6Er9Ty3Ui7Op1As5F"
LINE_SHAPES = [
    ("Dockerfile", f'ENV DB_PASSWORD={LINE_PW} API_TOKEN="{LINE_TOKEN}"\n'),
    ("Dockerfile", f'ENV API_TOKEN="{LINE_TOKEN}" DB_PASSWORD={LINE_PW}\n'),
    ("Dockerfile", f"ENV DB_PASSWORD {LINE_PW} API_TOKEN='{LINE_TOKEN}'\n"),
    ("deploy.sh", f'export DB_PASSWORD={LINE_PW}; export API_TOKEN="{LINE_TOKEN}"\n'),
    ("deploy.sh", f"run --db-password {LINE_PW} --api-token='{LINE_TOKEN}'\n"),
    ("app/settings.py", f'DB_PASSWORD = "{LINE_PW_SPACED}"; API_TOKEN = "{LINE_TOKEN}"\n'),
    ("app/client.ts", f'connect({{password: {LINE_PW}, "api_key": "{LINE_TOKEN}"}})\n'),
]


@pytest.mark.parametrize(("path", "text"), LINE_SHAPES)
def test_every_secret_named_value_on_a_reported_line_is_redacted(path: str, text: str):
    history = scan_history_lines(iter(["\x1e" + "c" * 40, f"+++ b/{path}",
                                       *("+" + line for line in text.splitlines())]))
    for found in (scan_text(path, text), history):
        assert [m.raw for m in found] == [LINE_TOKEN], (path, text)
        excerpt = redact_line(found[0].line_text, found)
        for fragment in (LINE_PW, LINE_PW_SPACED, "Qx7Rv4Tz8", LINE_TOKEN):
            assert fragment not in excerpt, (fragment, excerpt)
        assert "…[redacted]" in excerpt or excerpt.endswith("…[redacted]"), excerpt
    # A scanner that quotes the line through `redact_text` (SAST, imported SARIF) hides it too
    out = secrets_mod.redact_text(text.rstrip("\n"))
    for fragment in (LINE_PW, "Qx7Rv4Tz8", LINE_TOKEN):
        assert fragment not in out, (fragment, out)


def test_the_reported_value_keeps_its_marker_beside_a_masked_one():
    text = f'ENV DB_PASSWORD={LINE_PW} API_TOKEN="{LINE_TOKEN}"\n'
    found = scan_text("Dockerfile", text)
    assert redact_line(found[0].line_text, found) == (
        'ENV DB_PASSWORD=…[redacted] API_TOKEN="…[redacted 29 chars]"')
    shell = f'export DB_PASSWORD={LINE_PW}; export API_TOKEN="{LINE_TOKEN}"\n'
    found = scan_text("deploy.sh", shell)
    assert redact_line(found[0].line_text, found) == (
        'export DB_PASSWORD=…[redacted] export API_TOKEN="…[redacted 29 chars]"')
    # a line with nothing else secret-named is unchanged
    lone = f'  API_TOKEN="{LINE_TOKEN}" make build\n'
    found = scan_text("Makefile", lone)
    assert redact_line(found[0].line_text, found) == 'API_TOKEN="…[redacted 29 chars]" make build'


def test_no_unreported_line_value_reaches_the_artifact_or_the_sarif(engagement: Engagement,
                                                                   tmp_path: Path):
    from unvarnish.export.findings_data import load_findings, sarif_documents

    out = _scan_pile(engagement, tmp_path, {
        "Dockerfile": f'FROM alpine\nENV DB_PASSWORD={LINE_PW} API_TOKEN="{LINE_TOKEN}"\n',
        "deploy.sh": f'export DB_PASSWORD={LINE_PW}; export API_TOKEN="{LINE_TOKEN2}"\n',
    })
    assert {f.evidence[0].path for f in out.findings} >= {"Dockerfile", "deploy.sh"}
    paths = engagement.tool_paths("pile")
    raw_json = paths.scanner_findings.read_text(encoding="utf-8")
    sarif = json.dumps(sarif_documents("pile", load_findings(paths)))
    for text in (raw_json, sarif):
        for fragment in (LINE_PW, LINE_TOKEN, LINE_TOKEN2):
            assert fragment not in text, fragment


def test_masking_named_values_stays_linear_on_a_long_line():
    import time

    units = ("token=a1 ", "token ", "--password x ", "'api_key': '…[redacted 9 chars]', ",
             "t\\", "pwd:")
    for unit in units:
        line = unit * (200_000 // len(unit))
        start = time.perf_counter()
        secrets_mod.mask_named_values(line)
        assert time.perf_counter() - start < 1, unit


def test_a_model_quote_of_a_masked_line_hides_its_other_values():
    """A model is shown the reported value as `[masked***]` (UNVAR-109) and told to quote the
    line as shown, so its quote carries the marker, not the value: the redactor reads the
    marker as a reported secret and masks the line's other secret-named values (UNVAR-190)."""
    from unvarnish.scanners.secret_mask import mask_marker

    marker = mask_marker(len(LINE_TOKEN))
    quoted = f'ENV DB_PASSWORD={LINE_PW} API_TOKEN="{marker}"'
    assert secrets_mod.redact_text(quoted) == f'ENV DB_PASSWORD=…[redacted] API_TOKEN="{marker}"'
    assert secrets_mod.redact_text(f"one\n{quoted}\nthree").split("\n")[1] == (
        f'ENV DB_PASSWORD=…[redacted] API_TOKEN="{marker}"')
    # a line with no marker and no reported secret is untouched
    assert secrets_mod.redact_text(f"DB_PASSWORD={LINE_PW}") == f"DB_PASSWORD={LINE_PW}"


def test_verify_reads_a_masked_named_value_as_a_redaction():
    """A model excerpt masked by `mask_named_values` still grounds against its source, and its
    value is not read as a placeholder (UNVAR-190)."""
    from unvarnish.phases.verify import _cited_values, is_verbatim

    source = f'FROM alpine\nENV DB_PASSWORD={LINE_PW} API_TOKEN="{LINE_TOKEN}"\n'
    excerpt = secrets_mod.redact_text(source.splitlines()[1])
    assert LINE_PW not in excerpt and "…[redacted]" in excerpt
    assert is_verbatim(excerpt, source)
    assert _cited_values("DB_PASSWORD=…[redacted]") is None


def test_a_stored_model_quote_is_masked_in_findings_md_and_the_sarif(engagement: Engagement,
                                                                     tmp_path: Path):
    """Model findings stored before UNVAR-190 are not asked again: findings.md and the
    exports pass them through the redactor when they are written."""
    from unvarnish.artifacts import write_artifact
    from unvarnish.export.findings_data import load_findings, sarif_documents
    from unvarnish.phases.base import PhaseRunner
    from unvarnish.phases.render import RenderPhase
    from unvarnish.scanners.secret_mask import mask_marker
    from unvarnish.schemas.finding import Category, Evidence, Finding, Source
    from unvarnish.schemas.verify import ModelFindings

    _scan_pile(engagement, tmp_path, {
        "Dockerfile": f'FROM alpine\nENV DB_PASSWORD={LINE_PW} API_TOKEN="{LINE_TOKEN}"\n'})
    ctx = build_context(engagement, "pile")
    quoted = f'ENV DB_PASSWORD={LINE_PW} API_TOKEN="{mask_marker(len(LINE_TOKEN))}"'
    stored = Finding(tool="pile", category=Category.security, severity=Severity.high,
                     title="Hardcoded credentials in the image", summary="Two credentials.",
                     impact="Anyone with the image has them.", remediation="Use secrets.",
                     evidence=[Evidence(path="Dockerfile", line_start=2, excerpt=quoted)],
                     source=Source.model)
    write_artifact(ctx.paths.model_findings, ModelFindings(tool="pile", findings=[stored]),
                   produced_by="test", inputs_hash="x")
    PhaseRunner([RenderPhase()]).run(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "Hardcoded credentials in the image" in doc
    sarif = json.dumps(sarif_documents("pile", load_findings(ctx.paths)))
    for text in (doc, sarif):
        assert LINE_PW not in text


# --- UNVAR-198: a private key in free text is masked from BEGIN through END -------------
PEM_END = "-----END RSA " + "PRIVATE KEY-----"
PEM_BODY = [REAL_PEM_BODY, "q1w2e3r4t5y6u7i8o9p0asdfghjklzxcvbnmQWERTYU" + "1234abcd+/==",
            "Zx9" + "Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"]


def _body_shown(out: str) -> list[str]:
    return [b for b in PEM_BODY if b in out or b[:12] in out]


def test_redact_text_masks_a_private_key_block_through_its_end_line():
    text = ("The model summary quotes the key:\n" + f"key = '''{PEM}\n"
            + "\n".join(PEM_BODY) + f"\n{PEM_END}''' was committed.\nAfter the key.")
    out = secrets_mod.redact_text(text)
    assert _body_shown(out) == [], out
    assert out.startswith("The model summary quotes the key:\nkey = '''")
    assert "''' was committed.\nAfter the key." in out
    assert len(out.split("\n")) == len(text.split("\n"))


def test_redact_text_masks_a_private_key_block_to_the_end_without_an_end_line():
    text = f"note: {PEM}\n" + "\n".join(PEM_BODY) + "\nmore text"
    out = secrets_mod.redact_text(text)
    assert _body_shown(out) == [], out
    assert "more text" not in out  # no END: everything after the header is masked
    assert out.startswith("note: ")


def test_redact_text_masks_an_inline_private_key_body():
    text = f'k = "{PEM}\\n{PEM_BODY[0]}\\n{PEM_BODY[1]}\\n{PEM_END}"\nx = 1'
    out = secrets_mod.redact_text(text)
    assert _body_shown(out) == [], out
    assert out.endswith("\nx = 1") and out.startswith('k = "')


def test_redact_text_pem_masking_is_linear_with_many_headers():
    import time

    text = (f"{PEM}\n{REAL_PEM_BODY}\n" * 3000) + "tail"
    start = time.perf_counter()
    out = secrets_mod.redact_text(text)
    assert time.perf_counter() - start < 5
    assert REAL_PEM_BODY not in out and REAL_PEM_BODY[:12] not in out


def test_a_redacted_private_key_excerpt_is_still_a_verbatim_quote():
    """UNVAR-198 QC: the key mask must be a marker verify reads as an elision, or every model
    finding quoting a key loses its excerpt to the note."""
    from unvarnish.phases.verify import is_verbatim

    block = f"{PEM}\n" + "\n".join(PEM_BODY) + f"\n{PEM_END}"
    source = f"x = 1\nkey = '''{block}'''\ny = 2\n"
    for excerpt in (f"key = '''{PEM}", f"key = '''{block}'''",
                    f'k = "{PEM}\\n{PEM_BODY[0]}\\n{PEM_END}"'):
        src = source if not excerpt.startswith("k =") else excerpt + "\n"
        assert is_verbatim(secrets_mod.redact_text(excerpt), src), secrets_mod.redact_text(excerpt)


def test_redact_text_masks_two_private_key_blocks_with_end_lines():
    one = f"{PEM}\n" + "\n".join(PEM_BODY) + f"\n{PEM_END}"
    text = f"first:\n{one}\nbetween\n{one}\nlast"
    out = secrets_mod.redact_text(text)
    assert _body_shown(out) == [], out
    assert "\nbetween\n" in out and out.endswith("\nlast")
    assert len(out.split("\n")) == len(text.split("\n"))


# --- UNVAR-201: encrypted, one-line, body-only and previously redacted private keys ------
# Bodies are generated at runtime, so no key-shaped literal sits in the source.
ENC_HEADER = "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----"
ENC_END = "-----END ENCRYPTED " + "PRIVATE KEY-----"


def _key_body(seed: str, lines: int = 6) -> list[str]:
    """Base64 body lines, 64 characters each but the last, as a PEM body is laid out."""
    import base64
    import hashlib

    raw = b"".join(hashlib.sha512(f"{seed}{i}".encode()).digest() for i in range(lines))
    text = base64.b64encode(raw[: lines * 48 - 20]).decode()
    return [text[i:i + 64] for i in range(0, len(text), 64)]


def _shown(out: str, body: list[str]) -> list[str]:
    return [b for b in body if b in out or b[:16] in out]


def test_an_encrypted_private_key_is_reported_and_masked_through_its_end_line():
    body = _key_body("enc")
    block = "\n".join([ENC_HEADER, *body, ENC_END])
    assert [m.rule for m in scan_text("key.pem", block + "\n")] == ["private_key"]
    text = f"The model quotes it:\n{block}\nAfter the key."
    out = secrets_mod.redact_text(text)
    assert _shown(out, body) == [], out
    assert out.endswith(f"\n{ENC_END}\nAfter the key.")
    assert len(out.split("\n")) == len(text.split("\n"))


def test_an_encrypted_private_key_is_masked_in_the_scanners_own_report(engagement: Engagement,
                                                                        tmp_path: Path):
    body, one = _key_body("enc-file"), _key_body("enc-env")
    out = _scan_pile(engagement, tmp_path, {
        "key.pem": "\n".join([ENC_HEADER, *body, ENC_END]) + "\n",
        "app.env": f"DEPLOY_KEY={ENC_HEADER}{''.join(one)}{ENC_END}\nDEBUG=1\n"})
    keys = [f for f in out.findings if "private_key" in f.tags]
    assert sorted(f.evidence[0].path for f in keys) == ["app.env", "key.pem"]
    dumped = out.model_dump_json()
    assert _shown(dumped, body + one) == [], dumped


def test_a_one_line_private_key_is_reported_and_masked():
    body = _key_body("one-line")
    line = f"DEPLOY_KEY={PEM}{''.join(body)}{PEM_END}"
    text = f"{line}\nDEBUG=1\n"  # the next line is no body: the key is judged by its own line
    found = scan_text("app.env", text)
    assert [m.rule for m in found] == ["private_key"]
    history = scan_history_lines(iter(["\x1e" + "c" * 40, "+++ b/app.env"]
                                      + ["+" + ln for ln in text.splitlines()]))
    assert [m.rule for m in history] == ["private_key"]
    out = secrets_mod.redact_text(f"quoted: {line}\nnext")
    assert _shown(out, body) == [], out
    assert out.endswith(f"{PEM_END}\nnext")
    excerpt = secrets_mod.redact_line(found[0].line_text, found)
    assert _shown(excerpt, body) == [], excerpt


def test_a_header_ending_in_concatenation_is_still_judged_by_the_next_line():
    body = _key_body("concat")
    real = f'k = "{PEM}" +\n  "{body[0]}" +\n  "{body[1]}"\n'
    assert [m.rule for m in scan_text("k.js", real)] == ["private_key"]
    placeholder = f'k = "{PEM}" +\n  "MIIE..." +\n  "{PEM_END}"\n'
    assert scan_text("k.js", placeholder) == []


def test_a_stored_body_after_the_old_header_mask_is_masked_at_render():
    """Extractions stored before UNVAR-198 hold `…[redacted N chars]` for the header and the
    body in clear: the redactor masks the body lines that follow the old mask."""
    body = _key_body("legacy")
    old = f"key = '''…[redacted {len(PEM)} chars]\n" + "\n".join(body) + f"\n{PEM_END}'''"
    text = f"The summary:\n{old}\nAfter the key."
    out = secrets_mod.redact_text(text)
    assert _shown(out, body) == [], out
    assert out.endswith(f"{PEM_END}'''\nAfter the key.")
    assert len(out.split("\n")) == len(text.split("\n"))
    inline = f'k = "…[redacted {len(PEM)} chars]\\n{body[0]}\\n{body[1]}\\n{PEM_END}"'
    out = secrets_mod.redact_text(inline)
    assert _shown(out, body) == [], out


def test_a_body_quoted_without_its_header_is_masked():
    body = _key_body("body-only")
    text = "The model quoted three lines:\n" + "\n".join(f"  {b}" for b in body) + "\nend"
    out = secrets_mod.redact_text(text)
    assert _shown(out, body) == [], out
    assert out.startswith("The model quoted three lines:\n") and out.endswith("\nend")


def test_base64_like_text_that_is_not_a_key_body_is_kept():
    import hashlib

    hexes = "\n".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(4))
    words = "Summary\nDetails\nNotes\nMore"
    camel = "\n".join(["AbstractSingletonProxyFactoryBeanConfigurer"] * 3)
    single = _key_body("one")[0]
    for text in (hexes, words, camel, f"before\n{single}\nafter"):
        assert secrets_mod.redact_text(text) == text


def test_stored_key_bodies_are_masked_in_findings_md_sarif_and_csv(engagement: Engagement,
                                                                   tmp_path: Path):
    """A stored model finding with the old header mask, or with the header in one field and
    the body in another, renders with no body line (no model call, no re-extract)."""
    from unvarnish.artifacts import write_artifact
    from unvarnish.export.findings_data import csv_text, load_findings, sarif_documents
    from unvarnish.phases.base import PhaseRunner
    from unvarnish.phases.render import RenderPhase
    from unvarnish.schemas.finding import Category, Evidence, Finding, Source
    from unvarnish.schemas.verify import ModelFindings

    legacy, split = _key_body("stored-legacy"), _key_body("stored-split")
    _scan_pile(engagement, tmp_path, {"app.py": "x = 1\n"})
    ctx = build_context(engagement, "pile")
    old = f"KEY = '''…[redacted {len(PEM)} chars]\n" + "\n".join(legacy) + f"\n{PEM_END}'''"
    stored = [
        Finding(tool="pile", category=Category.security, severity=Severity.high,
                title="Private key in the source", summary="A key is committed.",
                impact="Anyone with the code has it.", remediation="Rotate it.",
                evidence=[Evidence(path="app.py", line_start=1, excerpt=old)],
                source=Source.model),
        Finding(tool="pile", category=Category.security, severity=Severity.high,
                title="Second private key", summary="Its body:\n" + "\n".join(split),
                impact="Anyone with the code has it.", remediation="Rotate it.",
                evidence=[Evidence(path="app.py", line_start=1, excerpt=PEM)],
                source=Source.model),
    ]
    write_artifact(ctx.paths.model_findings, ModelFindings(tool="pile", findings=stored),
                   produced_by="test", inputs_hash="x")
    PhaseRunner([RenderPhase()]).run(ctx)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "Private key in the source" in doc
    found = load_findings(ctx.paths)
    sarif = json.dumps(sarif_documents("pile", found))
    for text in (doc, sarif, csv_text(found)):
        assert _shown(text, legacy + split) == [], text


def test_a_space_separated_one_line_private_key_is_reported_and_masked():
    """A key flattened onto one line with spaces for its newlines (`echo $KEY` unquoted) is
    judged by its own body, not by the next line, and masked to its END."""
    body = _key_body("spaced")
    line = f"DEPLOY_KEY={PEM} {' '.join(body)} {PEM_END}"
    found = scan_text("app.env", f"{line}\nDEBUG=1\n")
    assert [m.rule for m in found] == ["private_key"]
    out = secrets_mod.redact_text(f"quoted: {line}\nnext")
    assert _shown(out, body) == [], out
    assert out.endswith(f"{PEM_END}\nnext")
    excerpt = secrets_mod.redact_line(found[0].line_text, found)
    assert _shown(excerpt, body) == [], excerpt
    prose = f"A key file starts with {PEM} and ends with {PEM_END}.\nKeep it out of git.\n"
    assert scan_text("README.md", prose) == []


def test_a_short_body_straight_after_the_old_header_mask_is_masked():
    """A stored body of one or two lines (an Ed25519 or EC key) right under the old header
    mask is masked too; a generic value's mask followed by a word is not touched."""
    one = _key_body("ed25519", 2)[0]
    two = _key_body("ec", 3)[:2]
    for text, body in (
        (f"key = '''…[redacted 27 chars]\n{one}\n-----END " + "PRIVATE KEY-----'''", [one]),
        (f'k = "…[redacted 30 chars]\\n" +\n  "{two[0]}\\n" +\n  "{two[1]}\\n" +\n'
         '  "-----END EC ' + 'PRIVATE KEY-----"', two),
    ):
        out = secrets_mod.redact_text(f"Summary:\n{text}\nAfter.")
        assert _shown(out, body) == [], out
        assert out.endswith("\nAfter.")
    kept = "token = …[redacted 31 chars]\nSummary\nDetails"
    assert secrets_mod.redact_text(kept) == kept


def test_a_body_quoted_as_a_string_list_masks_its_first_and_last_lines():
    """A JSON or Python list of body lines: the first line's string after `[` or a key, and
    the last one before `]`, are body lines too."""
    body = _key_body("listed")
    for text in ('k = ["' + '",\n     "'.join(body) + '"]',
                 '{"key": "' + body[0] + '",\n' + "\n".join(f' "{b}",' for b in body[1:])
                 + "\n}"):
        out = secrets_mod.redact_text(text)
        assert _shown(out, body) == [], out
    assert secrets_mod.redact_text('{"name": "' + body[0] + '"}') == '{"name": "' + body[0] + '"}'



@pytest.mark.parametrize("sep", ["\\r\\n", "\\\\n", "\\\\r\\\\n", " "])
def test_a_one_line_key_with_an_escaped_or_spaced_separator_is_reported_and_masked(sep):
    """An escaped CRLF, a double-escaped newline and spaces separate a one-line key's lines
    as an escaped newline does: the key is judged by its own body, and the body is masked in
    free text, in the excerpt and after an old header mask."""
    body = _key_body("sep" + sep)
    line = f'KEY="{PEM}{sep}{sep.join(body)}{sep}{PEM_END}"'
    found = scan_text("app.env", f"{line}\nDEBUG=1\n")
    assert [m.rule for m in found] == ["private_key"]
    assert _shown(secrets_mod.redact_line(found[0].line_text, found), body) == []
    out = secrets_mod.redact_text(f"{line}\nnext")
    assert _shown(out, body) == [], out
    old = line.replace(PEM, f"…[redacted {len(PEM)} chars]")
    out = secrets_mod.redact_text(f"{old}\nnext")
    assert _shown(out, body) == [], out


def test_key_body_lines_behind_quote_list_and_line_number_prefixes_are_masked():
    body = _key_body("prefixed")
    for fmt in ("> {}", "- {}", "{n}: {}", "  {n} | {}", "> > {}", "* {}"):
        text = "Quoted:\n" + "\n".join(fmt.format(b, n=n + 10) for n, b in enumerate(body))
        out = secrets_mod.redact_text(text + "\nend")
        assert _shown(out, body) == [], out
        assert out.startswith("Quoted:\n") and out.endswith("\nend")
    prose = "\n".join(f"- item {n}: see the notes" for n in range(4))
    assert secrets_mod.redact_text(prose) == prose


def test_a_line_number_equal_to_a_short_last_body_line_keeps_the_number():
    """The mask lands on the body after the prefix, never on a line number that reads the
    same as the body's short last line."""
    body = _key_body("numbered")[:4] + ["14"]
    text = "\n".join(f"  {n + 10} | {b}" for n, b in enumerate(body))
    out = secrets_mod.redact_text(text)
    assert _shown(out, body[:4]) == [], out
    assert out.splitlines()[-1].startswith("  14 | "), out


def test_secrets_masked_is_bumped_so_units_the_model_read_a_key_in_are_asked_again(
    engagement: Engagement, tmp_path: Path, monkeypatch
):
    """UNVAR-201 masks encrypted and one-line keys before the model call. A unit extracted
    before that was shown the key in clear, so the extract phase must run again: its phase
    hash, not only the unit's, changes with SECRETS_MASKED (UNVAR-109)."""
    from unvarnish.phases import extract
    from unvarnish.scanners.secret_mask import SECRETS_MASKED

    assert SECRETS_MASKED == "secrets-masked-2"
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "app.py").write_text("x = 1\n")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile")
    before = extract.ExtractPhase().inputs_hash(ctx)
    monkeypatch.setattr(extract, "SECRETS_MASKED", "secrets-masked-1")
    assert extract.ExtractPhase().inputs_hash(ctx) != before


# --- UNVAR-194: placeholder credentials in URLs ---------------------------------------------
# A real-looking password, built from fragments like every credential-shaped fixture.
EX_PW = "Xk93" + "jzQ7"
# (path, text, raw, reported): `raw` is the value scan_text matches (None: no match at all,
# the placeholder rule drops it in any file), `reported` whether the scanner reports it.
PLACEHOLDER_URL_CASES = [
    # 1. placeholder user and password, whatever the file and host
    ("ac1/app.py", 'DB = "postgres://user:pass@db.internal.lan:5432/app"\n', None, False),
    ("ac1/settings.py", 'DB = "mysql://username:passwd@db.internal.lan/app"\n', None, False),
    ("ac1/.env", "DATABASE_URL=postgresql://myuser:mypassword@db.internal.lan/app\n",
     None, False),
    ("ac1/deploy.yaml", "url: redis://USER:PW@cache.internal.lan:6379\n", None, False),
    ("ac1/client.ts", 'const u = "https://u:pwd@api.internal.lan/v1";\n', None, False),
    ("ac1/README.md", "postgres://user:pass@localhost:5432/db\n", None, False),
    # ...but not a password the database rule cuts at a raw `@` it holds: still reported
    ("ac1/at_sign.py", 'DB = "mysql://user:Pass@123@10.0.0.5/app"\n', "Pass", True),
    ("ac1/at_sign2.py", 'DB = "mongodb://username:pwd@2024!@10.1.2.3/app"\n', "pwd", True),
    # 2. a placeholder host in a docstring, a comment or a Markdown file
    ("ac2/pipelines.py",
     'def f():\n    """A URL cut short\n    (`"https://u:pw;rest@host"`), and an `@`.\n'
     '    """\n', "pw;rest", False),
    ("ac2/one.py", f'def f():\n    """See https://u:{EX_PW}@example.com."""\n', EX_PW, False),
    ("ac2/app.py", f"# connect with postgres://admin:{EX_PW}@localhost:5432/app\n",
     EX_PW, False),
    ("ac2/trailing.py", f"x = 1  # e.g. https://svc:{EX_PW}@api.example.org/v1\n",
     EX_PW, False),
    ("ac2/app.ts", f"const x = 1; // e.g. https://svc:{EX_PW}@api.example.com\n",
     EX_PW, False),
    ("ac2/Main.java", f"/**\n * Example: mongodb://admin:{EX_PW}@db.example/app\n */\n",
     EX_PW, False),
    ("ac2/setup.sh", f"# export URL=https://deploy:{EX_PW}@host/x\n", EX_PW, False),
    ("ac2/values.yaml", f"# url: https://u:{EX_PW}@example.org\n", EX_PW, False),
    ("ac2/README.md", f"postgres://user:{EX_PW}@localhost:5432/db\n", EX_PW, False),
    ("ac2/guide.rst", f"redis://:{EX_PW}@cache.example:6379\n", EX_PW, False),
    # 3. a real-looking password on those hosts in a non-doc source file
    ("ac3/app.py", f'DB = "postgres://admin:{EX_PW}@localhost:5432/app"\n', EX_PW, True),
    ("ac3/client.ts", f"const u = `https://svc:{EX_PW}@api.example.com`;\n", EX_PW, True),
    ("ac3/config.yaml", f"url: https://u:{EX_PW}@host/v1\n", EX_PW, True),
    ("ac3/query.py", f'SQL = """\npostgres://admin:{EX_PW}@localhost/app\n"""\n', EX_PW, True),
    ("ac3/hash.py", f'X = "# not a comment https://u:{EX_PW}@localhost"\n', EX_PW, True),
    ("ac3/after.py", f'"""Doc."""\nDB = "postgres://admin:{EX_PW}@localhost/app"\n',
     EX_PW, True),
    ("ac3/define.c", f'#define DB "postgres://admin:{EX_PW}@localhost/app"\n', EX_PW, True),
    # a triple-quoted string that starts its line but continues a statement is code
    ("ac3/call.py", f'cur.execute(\n    conn,\n    """\n    postgres://admin:{EX_PW}@localhost/app'
     '\n    """,\n)\n', EX_PW, True),
    ("ac3/paren.py", f'DSN = (\n    """postgres://admin:{EX_PW}@localhost/app"""\n)\n',
     EX_PW, True),
    ("ac3/dict.py", f'CFG = {{\n    "db":\n        """postgres://admin:{EX_PW}@localhost/a""",\n}}\n',
     EX_PW, True),
    ("ac3/concat.py", f'DSN = (\n    "x"\n    """postgres://admin:{EX_PW}@localhost/app"""\n)\n',
     EX_PW, True),
    # ...and a docstring after a signature over several lines is still one
    ("ac2/signature.py", f'def f(\n    a,\n) -> str:\n    # note\n\n'
     f'    """postgres://admin:{EX_PW}@localhost/app"""\n', EX_PW, False),
    # a file whose name starts with "readme" is prose only as a document, not as code
    ("ac3/readme_tool.py", f'DB = "postgres://admin:{EX_PW}@localhost/app"\n', EX_PW, True),
    ("ac2/README.txt", f"postgres://admin:{EX_PW}@localhost/app\n", EX_PW, False),
    ("ac2/README", f"postgres://admin:{EX_PW}@localhost/app\n", EX_PW, False),
    # ...and a comment or Markdown file on a real host
    ("ac3/comment.py", f"# https://u:{EX_PW}@git.internal.lan/x\n", EX_PW, True),
    ("ac3/GUIDE.md", f"Use https://svc:{EX_PW}@git.internal.lan/v1\n", EX_PW, True),
    # `--!>` also closes an HTML comment, so the link after it is markup, not a comment
    ("ac3/page.html", f'<!-- note --!><a href="https://svc:{EX_PW}@localhost/x">x</a>\n',
     EX_PW, True),
]


@pytest.mark.parametrize(("path", "text", "raw", "reported"), PLACEHOLDER_URL_CASES,
                         ids=[c[0] for c in PLACEHOLDER_URL_CASES])
def test_placeholder_url_credentials(path: str, text: str, raw: str | None, reported: bool):
    """UNVAR-194: placeholder words are no credential anywhere; a placeholder host in a
    docstring, a comment or a Markdown file is an example, matched (so it is still masked
    before a model call) but not reported."""
    found = scan_text(path, text)
    assert [m.raw for m in found] == ([raw] if raw else []), text
    assert [m.placeholder_url for m in found] == ([not reported] if raw else []), text


def test_placeholder_url_credentials_are_not_reported(engagement: Engagement, tmp_path: Path):
    # each file its own password, so no value is one finding over several files
    out = _scan_pile(engagement, tmp_path, {p: t.replace(EX_PW, f"{EX_PW}{i}")
                                            for i, (p, t, _, _) in
                                            enumerate(PLACEHOLDER_URL_CASES)})
    reported = {f.evidence[0].path for f in out.findings}
    expected = {p for p, _, _, r in PLACEHOLDER_URL_CASES if r}
    assert reported == expected
    # critical, but for `readme_tool.py`: UNVAR-157's docs paths still rate it low
    assert all(f.severity == Severity.critical for f in out.findings
               if not secrets_mod.is_docs_path(f.evidence[0].path))


def test_a_placeholder_url_in_history_is_reported_only_when_also_in_code(
    engagement: Engagement, tmp_path: Path
):
    doc = f'def f():\n    """Connect with postgres://admin:{EX_PW}@localhost/app."""\n'
    repo = _history_repo(tmp_path, {"lib.py": doc, "README.md": f"redis://:{EX_PW}@host\n"})
    ingest_tool(engagement, "hist", str(repo), "repo")
    assert _scan(engagement, "hist").findings == []
    # the same value also written in code in history: reported, and the docstring with it
    other = tmp_path / "two"
    other.mkdir()
    repo2 = _history_repo(other, {"lib.py": doc,
                                  "app.py": f'DB = "postgres://admin:{EX_PW}@db.lan/app"\n'})
    ingest_tool(engagement, "hist2", str(repo2), "repo")
    found = _scan(engagement, "hist2").findings
    assert len(found) == 1 and found[0].severity == Severity.high


def test_a_gitleaks_history_hit_beside_a_placeholder_docstring_is_reported(
    engagement: Engagement, tmp_path: Path, monkeypatch
):
    """A placeholder URL example in a commit's file does not hide what gitleaks alone found
    in that commit and file: only a reported built-in match makes a gitleaks one a duplicate."""
    import subprocess

    doc = (f'def f():\n    """Connect with postgres://admin:{EX_PW}@localhost/app."""\n'
           '    token = load()\n')
    repo = _history_repo(tmp_path, {"lib.py": doc})
    sha = subprocess.run(["git", "rev-list", "--max-parents=0", "HEAD"], cwd=repo, check=True,
                         capture_output=True, text=True).stdout.strip()
    hit = {"RuleID": "generic-api-key", "Description": "Generic API Key", "File": "lib.py",
           "StartLine": 3, "Commit": sha, "Fingerprint": f"{sha}:lib.py:generic-api-key:3"}
    monkeypatch.setattr(secrets_mod, "run_gitleaks", lambda *a, **k: ([], [hit], None))
    ingest_tool(engagement, "hist", str(repo), "repo")
    found = _scan(engagement, "hist").findings
    assert [(f.title, f.severity) for f in found] == [
        ("Generic API key (gitleaks) in git history", Severity.high)], found


def test_a_placeholder_url_in_a_docstring_reused_in_history_code_is_reported(
    engagement: Engagement, tmp_path: Path
):
    root = tmp_path / "hist"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "lib.py").write_text(f'"""Use postgres://admin:{EX_PW}@localhost/app."""\n')
    (root / "app.py").write_text(f'DB = "postgres://admin:{EX_PW}@localhost/app"\n')
    _commit(root, "leak", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    (root / "app.py").write_text("DB = None\n")
    _commit(root, "scrub", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    ingest_tool(engagement, "hist", str(root), "repo")
    found = _scan(engagement, "hist").findings
    # the docstring still holds it and code once did: the working-tree finding stands
    assert [f.evidence[0].path for f in found] == ["lib.py"]
    assert found[0].severity == Severity.critical


def test_a_history_hunk_that_closes_a_docstring_reads_the_code_after_it_as_code(
    engagement: Engagement, tmp_path: Path
):
    # a later commit's hunk starts inside an existing docstring and adds its closing quotes
    # on a line of their own, then code: that code is not a docstring
    root = tmp_path / "hist"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "lib.py").write_text('def f():\n    """Doc.\n\n    Old."""\n')
    _commit(root, "one", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    (root / "lib.py").write_text(
        'def f():\n    """Doc.\n\n    New.\n    """\n'
        f'    DB = "postgres://admin:{EX_PW}@localhost/app"\n    return DB\n')
    _commit(root, "two", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    (root / "lib.py").write_text('def f():\n    """Doc.\n\n    New.\n    """\n')
    _commit(root, "three", "Alice", "alice@example.com", "2026-01-07T10:00:00+00:00")
    ingest_tool(engagement, "hist", str(root), "repo")
    found = _scan(engagement, "hist").findings
    assert len(found) == 1 and found[0].title.endswith("in git history")
    assert found[0].severity == Severity.high


def test_history_hunks_know_a_docstring_only_from_the_file_start_or_a_def():
    url = f"postgres://admin:{EX_PW}@localhost/app"

    def flags(hunk: str, body: list[str]) -> list[bool]:
        stream = ["\x1eabc", "+++ b/lib.py", hunk, *("+" + b for b in body)]
        return [m.placeholder_url for m in secrets_mod.scan_history_lines(stream)]

    # a new file's first hunk, and a function added mid-file: docstrings
    assert flags("@@ -0,0 +1,2 @@", [f'"""{url}"""', "x = 1"]) == [True]
    assert flags("@@ -9,0 +10,2 @@", ["def g():", f'    """{url}"""']) == [True]
    # a mid-file hunk whose first triple quote has no context: code
    assert flags("@@ -9,0 +10,2 @@", ["    text.", f'    """{url}"""']) == [False]


def test_doc_spans_on_long_lines_stay_linear():
    import time
    size = 200_000
    url = f" # https://u:{EX_PW}@localhost\n"
    for path, line in (("a.py", '"a" ' * (size // 4)), ("a.py", "'" + "\\" * size),
                       ("a.js", "`" + "x" * size), ("a.js", "/*" + "*" * size),
                       ("a.py", '"""' + '"' * size), ("a.html", "<!--" + "-" * size)):
        start = time.perf_counter()
        scan_text(path, line + url + line + url)
        assert time.perf_counter() - start < 1, (path, line[:10])


def test_comment_languages_by_path():
    assert secrets_mod.comment_language("a.py") == "python"
    assert secrets_mod.comment_language("app.properties") == "ini"
    assert secrets_mod.comment_language(".npmrc") == "ini"
    assert secrets_mod.comment_language("data.json") is None
    assert secrets_mod.comment_language("README.md") is None  # prose: the whole file counts
    for host in ("host", "HOST", "localhost", "example.com", "db.example", "host."):
        assert secrets_mod.is_placeholder_host(host), host
    for host in ("db.host", "hosting.io", "prod.lan"):
        assert not secrets_mod.is_placeholder_host(host), host


# --- UNVAR-171: residual gaps left by UNVAR-157 ---------------------------------------------
# A Mapbox secret token's shape (`sk.` then two dotted parts), built at run time.
MAPBOX_SECRET = "sk." + "eyJ1IjoiZmFrZXVzZXIifQ" + "." + CTRL_RANDOM
MAPBOX_PUBLIC = "pk." + "eyJ1IjoiZmFrZXVzZXIifQ" + "." + CTRL_RANDOM


@pytest.mark.parametrize("path, line", [
    (".env", "MAPBOX_TOKEN={}"),
    (".env", "NEXT_PUBLIC_MAPBOX_TOKEN={}"),
    ("app.yaml", "mapbox_token: {}"),
    ("w.yaml", "env: [{{name: MAPBOX_TOKEN, value: {}}}]"),
    ("d.yaml", "env:\n  - name: MAPBOX_TOKEN\n    value: {}"),
])
def test_a_mapbox_secret_token_under_a_public_name_is_reported(path: str, line: str):
    """UNVAR-171 (4): `MAPBOX_TOKEN` is public by design for a `pk.` token, but a `sk.` one
    is Mapbox's secret scope token, wherever it is filed."""
    assert [m.raw for m in scan_text(path, line.format(MAPBOX_SECRET) + "\n")] \
        == [MAPBOX_SECRET], line
    assert scan_text(path, line.format(MAPBOX_PUBLIC) + "\n") == [], line


@pytest.mark.parametrize("path, line", [
    (".env", "STRIPE_PUBLISHABLE_API_KEY={}"),
    (".env", "NEXT_PUBLIC_FIREBASE_API_KEY={}"),
    (".env", "RECAPTCHA_SITE_KEY_SECRET={}"),
    ("app.yaml", "supabase_anon_key_token: {}"),
])
def test_a_sk_value_under_any_public_name_is_reported(path: str, line: str):
    """UNVAR-215 (3): the `sk.` exception holds under every secret-named key that holds a
    `public_names` entry, not only Mapbox's: a secret-scope token filed under another public
    name is still a secret, and a false report there costs a reader one look where a miss
    would cost a leak."""
    assert [m.raw for m in scan_text(path, line.format(MAPBOX_SECRET) + "\n")] \
        == [MAPBOX_SECRET], line
    assert scan_text(path, line.format(MAPBOX_PUBLIC) + "\n") == [], line


@pytest.mark.parametrize("host", ["localhost", "db.localhost", "localhost:5432"])
def test_a_docs_url_password_on_localhost_is_not_a_documentation_example(
        engagement: Engagement, tmp_path: Path, host: str):
    """UNVAR-171 (5): `localhost` is the reader's own machine, not a reserved example host,
    so a URL password there keeps its severity in a docs directory; RFC 2606 hosts in the
    same file are still low."""
    out = _scan_pile(engagement, tmp_path, {
        "docs/setup.sh": "psql postgres://admin:" + "Wq5Hn2Rt" + f"@{host}/app\n",
        "docs/clone.sh": "git clone https://admin:" + "Lq8Zr3Wn" + "@example.com/repo.git\n",
    })
    by_path = {f.evidence[0].path: f for f in out.findings}
    assert by_path["docs/setup.sh"].severity == Severity.critical
    assert "example host" not in (by_path["docs/setup.sh"].evidence[0].note or "")
    assert by_path["docs/clone.sh"].severity == Severity.low
    # a localhost URL in a comment or a prose file is still a placeholder example (UNVAR-194)
    assert secrets_mod.is_placeholder_host(host.split(":")[0])


# --- UNVAR-235: typed, `:=`, `=>`, `As String` and env-fallback credential assignments ----
# Values built from fragments, as every credential-shaped fixture is: a 19-character password
# and a 24-character random key.
TYPED_PW = "Tr0ub4dor" + "&3xQz9pLm7"
TYPED_KEY = "q7Xm2Lp9" + "Vr4tW8yZ" + "3bN6cK1d"
assert (len(TYPED_PW), len(TYPED_KEY)) == (19, 24)

# (path, line with {} for the value, the rule that reports it)
TYPED_SHAPES = [
    ("settings.py", 'password: str = "{}"', "typed_assignment"),
    ("settings.py", 'password: Optional[str] = "{}"', "typed_assignment"),
    ("settings.py", "    db_password: str | None = '{}'", "typed_assignment"),
    ("config.ts", 'const apiKey: string = "{}";', "typed_assignment"),
    ("client.ts", '  private apiKey: string = "{}";', "typed_assignment"),
    ("main.rs", 'let api_key: &str = "{}";', "typed_assignment"),
    ("main.rs", 'const API_KEY: &str = "{}";', "typed_assignment"),
    ("main.rs", "static API_TOKEN: &'static str = \"{}\";", "typed_assignment"),
    ("App.kt", 'val apiKey: String = "{}"', "typed_assignment"),
    ("App.swift", 'let apiKey: String = "{}"', "typed_assignment"),
    ("main.go", 'password := "{}"', "typed_assignment"),
    ("main.go", 'const dbPassword string = "{}"', "typed_assignment"),
    ("main.go", '\tvar apiToken string = "{}"', "typed_assignment"),
    ("config.php", "    'password' => '{}',", "typed_assignment"),
    ("config.rb", '  "api_key" => nil, "password" => "{}"', "typed_assignment"),
    ("Module1.bas", 'Public Const DB_PASSWORD As String = "{}"', "typed_assignment"),
    ("Module1.vb", 'Private Const API_KEY As String = "{}"', "typed_assignment"),
    ("settings.py", 'DB = os.getenv("DB_PASSWORD", "{}")', "env_fallback"),
    ("settings.py", 'password = os.getenv("DB_PASS", "{}")', "env_fallback"),
    ("settings.py", "token = os.environ.get('GH_TOKEN', '{}')", "env_fallback"),
    ("settings.py", 'secret = os.environ.get("APP_SIGNING") or "{}"', "env_fallback"),
    ("settings.py", 'SECRET_KEY = env("DJANGO_SECRET_KEY", default="{}")', "env_fallback"),
    ("db.js", 'const password = process.env.PW || "{}";', "env_fallback"),
    ("db.js", 'connect(process.env.API_KEY ?? "{}")', "env_fallback"),
    ("db.js", "connect(process.env['DB_PASSWORD'] || '{}')", "env_fallback"),
    ("db.ts", 'const apiKey: string = process.env.KEY ?? "{}";', "env_fallback"),
    ("db.rb", 'ENV.fetch("SECRET_TOKEN", "{}")', "env_fallback"),
    ("db.rb", 'ENV["DB_PASSWORD"] || "{}"', "env_fallback"),
    ("db.php", "$pw = getenv('DB_PASSWORD') ?: '{}';", "env_fallback"),
    ("db.kt", 'val token = System.getenv("TOKEN") ?: "{}"', "env_fallback"),
    ("main.rs", 'let key = env::var("API_KEY").unwrap_or("{}".into());', "env_fallback"),
    ("deno.ts", 'const k = Deno.env.get("API_TOKEN") ?? "{}";', "env_fallback"),
    # controls the generic rule already read
    ("settings.py", 'password = "{}"', "generic_assignment"),
    ("App.cs", 'string apiKey = "{}";', "generic_assignment"),
    ("db.py", 'connect(password="{}")', "generic_assignment"),
]


@pytest.mark.parametrize("value", [TYPED_PW, TYPED_KEY])
@pytest.mark.parametrize("path, line, rule", TYPED_SHAPES)
def test_each_credential_assignment_shape_is_one_redacted_finding(path, line, rule, value):
    text = line.format(value)
    found = scan_text(path, text + "\n")
    assert [(m.rule, m.raw) for m in found] == [(rule, value)], text
    assert secrets_mod._rule(rule).title == "Hardcoded credential assignment"
    excerpt = redact_line(text, found)
    assert value not in excerpt and value[:6] not in excerpt and "…[redacted" in excerpt


@pytest.mark.parametrize("path, line", [
    ("settings.py", 'password: str = ""'),
    ("settings.py", "password: str = Field(...)"),
    ("settings.py", 'password: str = Field(default="")'),
    ("config.ts", "token: string = process.env.X"),
    ("config.ts", "const token: string = process.env.API_TOKEN ?? '';"),
    ("settings.py", "max_tokens: int = 4096"),
    ("settings.py", 'max_tokens: str = "4096abcdef"'),
    ("settings.py", 'token_type: str = "bearer-token-x9"'),
    ("settings.py", 'api_key_header: str = "X-Api-Key-v2"'),
    ("settings.py", 'password: str = "changeme"'),
    ("settings.py", 'api_key: str = "<your-api-key>"'),
    ("settings.py", 'api_key: str = "${API_KEY}"'),
    ("settings.py", 'password: str = "user_password"'),
    ("config.php", "    'password' => 'required|string|min:8|confirmed',"),
    # Laravel's password strength rules: a regex argument and `required_with`-style names
    ("Request.php", "'password' => 'required|string|min:8|regex:/[a-z]/|regex:/[0-9]/',"),
    ("Request.php", "'password' => 'required|min:8|regex:/^(?=.*[A-Z])/',"),
    ("Request.php",
     "'password' => 'required_with:password_confirmation|same:password_confirmation|min:6',"),
    # translated attribute names (resources/lang/es/validation.php): a word, not a value
    ("resources/lang/es/validation.php", "        'password' => 'contraseña',"),
    ("lang/es/validation.php", "        'password' => 'Contraseña',"),
    ("config.php", "'password' => 'Contraseña',"),
    ("config.php", "'api_token' => 'jeton_d_accès',"),
    # translated messages in languages written without spaces (stock Laravel lang files)
    ("lang/ja/auth.php", "    'password' => 'パスワードが正しくありません。',"),
    ("lang/ja/passwords.php",
     "    'token' => 'このパスワード再設定トークンは無効です。',"),
    ("lang/ja/validation.php",
     "    'password' => 'パスワードは8文字以上で入力してください。',"),
    ("lang/ja/validation.php", "    'password' => 'パスワード（確認）',"),
    ("lang/zh_CN/passwords.php", "    'token' => '密码重置令牌无效。',"),
    ("lang/zh_CN/auth.php", "    'password' => '密码错误，请重新输入。',"),
    ("lang/th/auth.php", "    'password' => 'รหัสผ่านไม่ถูกต้อง',"),
    ("lang/ko/auth.php", "    'password' => '비밀번호가 올바르지 않습니다.',"),
    # validation lists that start with any rule name, not only a listed one
    ("Request.php", "'password' => 'unique:users,password',"),
    ("Request.php", "'api_token' => 'exists:users,api_token',"),
    ("Request.php", "'token' => 'in:access_token,refresh_token',"),
    ("Request.php", "'api_key' => 'uuid|required',"),
    ("Request.php", "'password' => 'exclude_if:sso,true|required',"),
    ("Request.php", "'password' => 'prohibited_unless:type,local',"),
    # an env default that is a path or a URL names where the secret is, not the secret
    ("settings.py",
     'token = os.getenv("TOKEN_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token")'),
    ("settings.py", 'api_key = os.getenv("KEY_URL", "https://vault.internal:8200/v1/kv")'),
    ("db.js", 'const token = process.env.TOKEN_SERVICE || "http://auth.svc:8080/token";'),
    ("config.php", "    'api_key' => 'services.stripe.key',"),
    ("config.php", "    'password' => env('DB_PASSWORD', ''),"),
    ("main.go", 'password := os.Getenv("DB_PASSWORD")'),
    ("main.go", "if password == \"abcdefgh1\" {"),
    ("settings.py", 'level = os.getenv("LOG_LEVEL", "debug12345x")'),
    ("db.js", 'const host = process.env.DB_HOST || "db1.internal"'),
    ("db.js", "items.map(token => 'Bearer ' + token)"),
    ("db.js", 'const getToken = token => "abcdefgh123"'),
    ("Module1.bas", 'Public Const DB_HOST As String = "db1.corp.local"'),
    ("Module1.bas", "Dim password As String"),
])
def test_typed_and_fallback_near_misses_stay_silent(path: str, line: str):
    assert scan_text(path, line + "\n") == [], line


def test_a_typed_fixture_value_in_a_test_file_is_still_a_test_credential():
    line = 'password: str = "s3cret-fixture-123"\n'
    found = scan_text("tests/test_login.py", line)
    assert [m.rule for m in found] == ["typed_assignment"]
    assert secrets_mod.is_test_credential(found[0])
    found = scan_text("tests/test_login.py", 'os.getenv("API_TOKEN", "ci-mock-token-123")\n')
    assert [m.rule for m in found] == ["env_fallback"]
    assert secrets_mod.is_test_credential(found[0])


def test_a_typed_assignment_is_reported_as_a_critical_redacted_finding(
        engagement: Engagement, tmp_path: Path):
    out = _scan_pile(engagement, tmp_path, {
        "settings.py": f'class S:\n    db_password: str = "{TYPED_PW}"\n',
        "db.js": f'const pw = process.env.DB_PASSWORD || "{TYPED_KEY}";\n',
    })
    found = [f for f in out.findings if f.title == "Hardcoded credential assignment"]
    assert sorted(f.evidence[0].path for f in found) == ["db.js", "settings.py"]
    assert all(f.severity == Severity.critical for f in found)
    dumped = out.model_dump_json()
    assert TYPED_PW not in dumped and TYPED_KEY not in dumped


# The new prefixes, repeated so that each start fails late (UNVAR-155's shapes for them).
TYPED_ADVERSARIAL_UNITS = [
    "password:=", 'password:="', "password: str =", 'password: str = "a', "'password'=>'",
    "password: " + "a " * 40, "token:&'a str='", "password As String=",
    'getenv("DB_PASSWORD",', 'getenv("' + "a" * 60, 'process.env.TOKEN||"',
    'process.env["', 'password=os.getenv("x",', 'env::var("API_KEY").unwrap_or("',
    'password: str = "abcdefgh\\"x ', "password:='abcdefgh\"token:=\"abcdefgh'",
    "password=a.", "token = os.environ.", "password=a::b::c::d::",
]


@pytest.mark.parametrize("unit", TYPED_ADVERSARIAL_UNITS)
def test_typed_and_fallback_rules_grow_linearly(unit: str):
    """Measured as growth from n to 4n, never a wall-clock bound (UNVAR-220)."""
    from tests.test_secret_masking import LINEAR_GROWTH, _growth

    rules = [r for r in secrets_mod.RULES if r.name in ("typed_assignment", "env_fallback")]
    assert len(rules) == 2

    def runner(count: int):
        line = unit * count + " x"

        def run() -> str:
            for r in rules:
                for _ in r.pattern.finditer(line):
                    pass
            return line
        return run

    count = 100_000 // len(unit) + 1  # about 100 KB, then 400 KB
    growth, _ = _growth(runner(count), runner(4 * count))
    assert growth < LINEAR_GROWTH, f"{unit!r}: {growth:.1f} times from n to 4n: not linear"


# --- UNVAR-243: the generic rule reads `SECRET_KEY` and the typed rule's value checks -------
# A value shaped like Django's generated key, built from fragments as every fixture is.
DJANGO_KEY = "django-insecure-" + "q7x!m2lp9" + "@vr4tw8yz3bn6ck1d"

GENERIC_SECRET_KEY_SHAPES = [
    ("settings.py", 'SECRET_KEY = "{}"'),
    ("settings.py", "SECRET_KEY = '{}'"),
    ("settings.py", "    SECRET_KEY='{}'"),
    ("app.py", 'app = Flask(__name__, secret_key="{}")'),
    ("config.json", '{{"secret_key": "{}"}}'),
    ("config.yaml", 'secret-key: "{}"'),
    ("minio.js", "const cfg = {{ secretKey: '{}' }};"),
]


@pytest.mark.parametrize("value", [TYPED_KEY, DJANGO_KEY])
@pytest.mark.parametrize("path, line", GENERIC_SECRET_KEY_SHAPES)
def test_a_plain_secret_key_assignment_is_one_redacted_finding(path: str, line: str,
                                                               value: str):
    text = line.format(value)
    found = scan_text(path, text + "\n")
    assert [(m.rule, m.raw) for m in found] == [("generic_assignment", value)], text
    assert secrets_mod._rule("generic_assignment").title == "Hardcoded credential assignment"
    excerpt = redact_line(text, found)
    assert value not in excerpt and value[:6] not in excerpt and "…[redacted" in excerpt


@pytest.mark.parametrize("line", [
    "SECRET_KEY = get_random_secret_key()",
    "SECRET_KEY = os.environ['DJANGO_SECRET_KEY']",
    'SECRET_KEY = ""',
    'SECRET_KEY = "changeme"',
    'SECRET_KEY = "<your-secret-key>"',
    'SECRET_KEY = "your-secret-key-here"',
    'SECRET_KEY = "${SECRET_KEY}"',
    "SECRET_KEY = '{{ secret_key }}'",
    'SECRET_KEY = "xxxxxxxxxxxxxxxx"',
])
def test_a_secret_key_call_or_placeholder_stays_silent(line: str):
    assert scan_text("settings.py", line + "\n") == [], line


@pytest.mark.parametrize("path, line", [
    # a Laravel validation rule list in a YAML or JSON rules file
    ("rules.yaml", "password: 'required|string|min:8|confirmed'"),
    ("rules.json", '{"password": "required|string|min:8"}'),
    ("rules.json", '{"api_token": "nullable|string|size:64"}'),
    ("validation.js", "  password: 'required|min:8|regex:/[A-Z]/',"),
    # a translated message or label in a lang file outside a locale folder
    ("resources/js/ja.json", '{"password": "パスワードが正しくありません。"}'),
    ("src/messages.json", '  "password": "パスワードは8文字以上で入力してください。",'),
    ("app/zh.json", '{"token": "密码重置令牌无效。"}'),
    ("app/th.yaml", "password: 'รหัสผ่านไม่ถูกต้อง'"),
    ("src/es.json", '{"password": "Contraseña"}'),
    ("config.json", '  "password": "Contraseña",'),
    ("src/i18n.js", "  password: 'Contraseña',"),
    ("src/fr.js", "  api_token: 'jeton_d_accès',"),
    ("app/de.json", '{"password": "Passwörter"}'),
])
def test_rule_lists_and_translated_messages_in_a_mapping_entry_stay_silent(path: str,
                                                                            line: str):
    assert scan_text(path, line + "\n") == [], line


@pytest.mark.parametrize("path, line, value", [
    ("a.py", 'password = "{}"', "mysecretpassword"),
    ("a.py", 'password = "{}"', "CorrectHorseBattery"),
    ("a.py", "secret = '{}'", "fixture-bypass-must-not-print"),
    ("c.yaml", 'password: "{}"', "Hunter2!"),
    ("c.json", '{{"password": "{}"}}', "hunter2hunter2"),
    ("c.json", '{{"password": "{}"}}', "Contraseña1"),
    ("c.json", '{{"password": "{}"}}', "pässwört!"),
    # one `name:value` pair with no `|` is a user and password, not a rule list
    ("a.py", 'token = "{}"', "admin:Xy9Lp2Qr7v"),
    ("a.py", 'api_key = "{}"', "Tr0ub4dor&3xyz"),
])
def test_real_values_in_an_assignment_or_mapping_entry_are_still_reported(path: str,
                                                                           line: str,
                                                                           value: str):
    found = scan_text(path, line.format(value) + "\n")
    assert [(m.rule, m.raw) for m in found] == [("generic_assignment", value)], line


# The generic rule's new key word and the values its new checks read, repeated so each start
# fails late, or so one long value reaches the checks.
GENERIC_ADVERSARIAL_UNITS = [
    "secret_key=", 'secret_key="', "SECRET-KEY: '", "secretKey='a", "secret_", "secret_k",
    "secret-key ", 'password="ab|', 'password="ab:', 'password="éa-', 'password="ab|cd:',
    'password="パス', '"password" = "パ', "password :  'a|b", 'password: "' + "é" * 8 + '" ',
]


@pytest.mark.parametrize("unit", GENERIC_ADVERSARIAL_UNITS)
def test_the_generic_rule_and_its_value_checks_grow_linearly(unit: str):
    """Measured as growth from n to 4n, never a wall-clock bound (UNVAR-220)."""
    from tests.test_secret_masking import LINEAR_GROWTH, _growth

    rule = secrets_mod._rule("generic_assignment")

    def runner(count: int):
        line = unit * count + " x"
        value = unit[unit.find('"') + 1:] * count  # one long value for the checks

        def run() -> str:
            for m in rule.pattern.finditer(line):
                rule.is_text(m)
            secrets_mod._accepts(rule, value)
            secrets_mod._reads_as_text(value)
            return line
        return run

    count = 100_000 // len(unit) + 1  # about 100 KB, then 400 KB
    growth, _ = _growth(runner(count), runner(4 * count))
    assert growth < LINEAR_GROWTH, f"{unit!r}: {growth:.1f} times from n to 4n: not linear"


# The text checks hold in a mapping entry (`key: "..."`, `"key": "..."`, `"key" = "..."` in
# an Apple `.strings` file), where rule lists and translations sit. A plain `key = "..."`
# assignment in code is the value itself, so a password with a letter outside ASCII, a `|`
# or a CJK character there is still reported.
@pytest.mark.parametrize("path, line, value", [
    ("a.py", 'password = "{}"', "Geheimnisäpfel"),
    ("a.py", 'password = "{}"', "abc|defgh"),
    ("a.py", "secret = '{}'", "密码abc123!"),
    ("app.py", 'app = Flask(__name__, secret_key="{}")', "Geheimnisäpfel"),
    ("a.php", '$password = "{}";', "Contraseña"),
    ("a.sh", "DB_PASSWORD='{}'", "pässwört_geheim"),
])
def test_a_plain_assignment_of_text_shaped_value_is_still_reported(path: str, line: str,
                                                                   value: str):
    found = scan_text(path, line.format(value) + "\n")
    assert [(m.rule, m.raw) for m in found] == [("generic_assignment", value)], line


@pytest.mark.parametrize("path, line", [
    ("es.lproj/Localizable.strings", '"password" = "Contraseña";'),
    ("ja.lproj/Localizable.strings", '"api_token" = "パスワードが正しくありません。";'),
    ("app/strings.txt", "'password' = 'required|string|min:8'"),
])
def test_a_quoted_key_and_equals_is_a_mapping_entry_and_stays_silent(path: str, line: str):
    assert scan_text(path, line + "\n") == [], line


# The generic rule skips text in a mapping entry, but masking errs on the side of hiding: a
# value it skips is still masked in another scanner's excerpt (`redact_text`) and before a
# model call (`secret_mask`), as before UNVAR-243. Real passwords the rule list misreads as
# text (a letter outside ASCII, lower-case words joined by `|`, a CJK character) included.
TEXT_SHAPED_VALUES = [
    ("a.py", 'cfg = {{"password": "{}"}}', "Geheimnisäpfel"),
    ("a.py", 'q = {{"password": "{}"}}', "hunter|two:Zx9!"),
    ("a.py", '# password: "{}"', "密码abc123!"),
    ("c.yaml", "password: '{}'", "abc|def:XYZ99!"),
    ("c.json", '{{"api_key": "{}"}}', "sk|live|abcdefgh"),
    ("rules.yaml", "password: '{}'", "required|string|min:8|confirmed"),
    ("rules.json", '{{"password": "{}"}}', "required|string|min:8"),
    ("resources/js/ja.json", '{{"password": "{}"}}', "パスワードが正しくありません。"),
    ("app/th.yaml", "password: '{}'", "รหัสผ่านไม่ถูกต้อง"),
    ("src/es.json", '{{"password": "{}"}}', "Contraseña"),
    ("es.lproj/Localizable.strings", '"password" = "{}";', "Contraseña"),
]


@pytest.mark.parametrize("path, line, value", TEXT_SHAPED_VALUES)
def test_a_text_shaped_value_in_a_mapping_entry_is_not_reported(path: str, line: str,
                                                                  value: str):
    assert scan_text(path, line.format(value) + "\n") == [], line


@pytest.mark.parametrize("path, line, value", TEXT_SHAPED_VALUES)
def test_a_text_shaped_value_in_a_mapping_entry_is_still_redacted(path: str, line: str,
                                                                  value: str):
    text = line.format(value)
    for quoted in (text, f"one\n{text}\nthree"):
        out = secrets_mod.redact_text(quoted)
        assert value not in out and "…[redacted" in out, out


@pytest.mark.parametrize("path, line, value", TEXT_SHAPED_VALUES)
def test_a_text_shaped_value_in_a_mapping_entry_is_masked_for_a_model(path: str, line: str,
                                                                      value: str):
    from unvarnish.scanners.secret_mask import ToolSecrets

    text = line.format(value) + "\nx = 1\n"
    for shown in (ToolSecrets().mask_text(path, text),
                  ToolSecrets().mask_text(path, "y = 2\r" + text)):  # read the scanner's way
        assert value not in shown and "x = 1" in shown, shown


def test_a_text_shaped_value_is_hidden_wherever_it_appears(tmp_path: Path):
    from unvarnish.analysis.languages import Classification
    from unvarnish.scanners.secret_mask import load_tool_secrets
    from unvarnish.schemas.inventory import Census, FileRecord

    value = "Geheimnisäpfel"
    (tmp_path / "config.json").write_text(f'{{"password": "{value}"}}\n', encoding="utf-8")
    rec = FileRecord(path="config.json", language="json", classification=Classification.source,
                     lines=1, bytes=40, excluded=False, exclusion_reason=None)
    secrets = load_tool_secrets(tmp_path, Census.model_construct(files=[rec]),
                                tmp_path / "missing.json")
    shown = secrets.mask_text("db.py", f'connect("admin", "{value}")\n')
    assert value not in shown


def test_a_text_shaped_value_in_a_workflow_node_is_masked_but_not_reported():
    from unvarnish.analysis.workflows import parse_workflow

    body = "{ password: 'Geheimnisäpfel', note: 'password: \"密码abc123!\"' }"
    data = {"nodes": [{"name": "N", "type": "n8n-nodes-base.httpRequest", "id": "1",
                       "typeVersion": 1, "position": [0, 0], "parameters": {"body": body}}],
            "connections": {}}
    wf = parse_workflow(json.dumps(data).encode())
    assert "Geheimnisäpfel" not in wf.view and "密码abc123!" not in wf.view
    assert "{ password: '[masked" in wf.view
    assert wf.secrets == ()
