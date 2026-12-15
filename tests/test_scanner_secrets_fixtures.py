"""UNVAR-172: test fixtures, env-template placeholders, Stripe test-mode keys and hits the
repository's .gitleaksignore lists are not reported as critical credentials.

Every credential-shaped value is built from fragments (tests/test_repo_hygiene.py)."""

import os
import time
from pathlib import Path

import pytest

from tests.conftest import _commit, _git
from tests.test_gitleaks import fake_gitleaks, item
from unvarnish.artifacts import read_artifact
from unvarnish.engagement import Engagement
from unvarnish.phases.base import PhaseStatus, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners import secrets as secrets_mod
from unvarnish.scanners.secrets import SecretsScanner, scan_history_lines, scan_text
from unvarnish.schemas.finding import Finding, Severity
from unvarnish.schemas.scan import ScannerFindings

RANDOM = "Zq8Lm3Wn" + "7Rv2Tk5P"
STRIPE_BODY = "51HxQ2vKq8" + "ZrT9mPw3LbN7cYd"
SK_TEST = "sk_" + "test_" + STRIPE_BODY
SK_LIVE = "sk_" + "live_" + STRIPE_BODY
ANTHROPIC_TEST = "sk-ant-" + "api03-test" + "abcdefghijklmnopqrstuvwxyz0123"
TEST_CRED_NOTE = "test credential: a fixture value in a test file"


def _run(ctx) -> list[Finding]:
    assert InventoryPhase().run(ctx).status == PhaseStatus.ok
    assert GitPhase().run(ctx).status == PhaseStatus.ok
    assert ScanPhase(scanners=[SecretsScanner()]).run(ctx).status == PhaseStatus.ok
    return read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def _pile(engagement: Engagement, tmp_path: Path, files: dict[str, str],
          name: str = "pile") -> list[Finding]:
    root = tmp_path / name
    _write(root, files)
    ingest_tool(engagement, name, str(root), "files")
    return _run(build_context(engagement, name))


def _history(engagement: Engagement, tmp_path: Path, files: dict[str, str],
             keep: dict[str, str] | None = None, name: str = "hist") -> list[Finding]:
    """A repository whose first commit adds `files` and whose second scrubs them; `keep`
    stays in the working tree."""
    root = tmp_path / name
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, {**files, **(keep or {})})
    _commit(root, "leak", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    for rel in files:
        (root / rel).write_text("clean = 1\n")
    _commit(root, "scrub", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    ingest_tool(engagement, name, str(root), "repo")
    return _run(build_context(engagement, name))


def _at(findings: list[Finding], path: str) -> list[Finding]:
    return [f for f in findings if f.evidence[0].path == path and f.scanner == "secrets"
            and "suppression" not in f.tags]


# --- what a test path and a fixture value are ------------------------------------------------
@pytest.mark.parametrize("path", [
    "scripts/verify-live-csp.test.mjs", "apps/plan/src/lib/subscription.test.ts",
    "apps/e2e/tests/production/analytics-strip-query.spec.ts", "src/a.test.mts",
    "src/a.spec.cts", "src/a.test.cjs", "tests/conftest.py", "pkg/test_auth.py",
    "src/__mocks__/stripe.ts", "src/__fixtures__/keys.json", "spec/fixtures/keys.yml",
    "internal/auth_test.go", "src/Tests/AuthTests.cs", "app/mocks/server.ts",
])
def test_test_paths(path: str):
    assert secrets_mod.is_test_path(path)


@pytest.mark.parametrize("path", [
    "src/app.ts", "src/config.py", "apps/plan/.env.example", "src/latest.ts",
    "src/contest/rules.py", "src/testimonials.tsx", "docs/README.md",
])
def test_paths_that_are_not_tests(path: str):
    assert not secrets_mod.is_test_path(path)


@pytest.mark.parametrize("value", [
    "fixture-bypass", "fixture-bypass-must-not-print", "cs_test_secret123", "sk_test_xxx",
    "xxx", "whsec_xxx", "my-mock-key-9", "DUMMY_VALUE_1", "FakeToken99", "example-key-9",
    "abc_TEST_42",
])
def test_values_that_read_as_fixtures(value: str):
    assert secrets_mod.reads_as_fixture(value)


@pytest.mark.parametrize("value", [
    RANDOM, "latest-build-9a8b", "contest99Zx", "attestation-key-7", "xxxa-12345678",
    "sk_" + "live_test_" + STRIPE_BODY, "rk_" + "live_" + "fixture" + STRIPE_BODY,
    "AKIA" + "TESTZZZZZZZZZZZ9", "ghp_" + "test" + "a" * 32,
])
def test_values_that_do_not_read_as_fixtures(value: str):
    assert not secrets_mod.reads_as_fixture(value)


@pytest.mark.parametrize("line", [
    "test" * 250_000, "x" * 10**6, "x" * 10**6 + "a", "a-" * 500_000, "Ax" * 500_000,
    "_x" * 500_000, "xx_" * 333_333,
])
def test_reading_a_fixture_value_stays_linear(line: str):
    start = time.perf_counter()
    secrets_mod.reads_as_fixture(line)
    assert time.perf_counter() - start < 1


# --- fixture values in test files ---------------------------------------------------------------
def test_fixture_values_in_test_files_are_low_test_credentials(engagement: Engagement,
                                                               tmp_path: Path):
    csp = ("// verify the CSP\n" * 3
           + "const opts = {\n  bypassSecret: 'fixture-bypass',\n};\n"
           + "const secret = 'fixture-bypass-must-not-print'\n")
    found = _pile(engagement, tmp_path, {
        "scripts/verify-live-csp.test.mjs": csp,
        "src/esm.test.mts": "const secret = 'esm-mock-secret-1'\n",
    })
    hits = _at(found, "scripts/verify-live-csp.test.mjs")
    assert sorted(f.evidence[0].line_start for f in hits) == [5, 7]
    for f in hits + _at(found, "src/esm.test.mts"):
        assert f.severity == Severity.low, f
        assert f.title == "Hardcoded credential assignment"  # same title: the id holds
        assert TEST_CRED_NOTE in (f.evidence[0].note or "")
        assert "test-credential" in f.tags
        assert "fixture" in f.impact
    assert len(_at(found, "src/esm.test.mts")) == 1


def test_the_same_fixture_value_outside_a_test_file_keeps_its_severity(engagement: Engagement,
                                                                       tmp_path: Path):
    found = _pile(engagement, tmp_path, {
        "scripts/verify-live-csp.test.mjs": "const secret = 'fixture-bypass-must-not-print'\n",
        "src/config.ts": "const secret = 'fixture-bypass-must-not-print'\n",
    })
    (f,) = [f for f in found if "suppression" not in f.tags]
    assert f.severity == Severity.critical
    assert TEST_CRED_NOTE not in (f.evidence[0].note or "")
    assert "test-credential" not in f.tags


def test_a_live_looking_value_in_a_test_file_stays_critical(engagement: Engagement,
                                                            tmp_path: Path):
    live = "sk_" + "live_test_" + STRIPE_BODY
    found = _pile(engagement, tmp_path, {
        "src/pay.test.ts": (f"const secret = '{RANDOM}'\n"
                            f"const stripeSecret = '{live}'\n"
                            f"const anthropic = '{ANTHROPIC_TEST}'\n"),
    })
    hits = _at(found, "src/pay.test.ts")
    assert len(hits) == 3
    assert all(f.severity == Severity.critical for f in hits), hits
    assert not any("test-credential" in f.tags for f in hits)


def test_a_history_only_fixture_in_a_test_file_is_low_and_names_stripe_test_mode(
    engagement: Engagement, tmp_path: Path
):
    found = _history(engagement, tmp_path, {
        "apps/plan/src/lib/subscription.test.ts": (
            "const session = {\n  clientSecret: 'cs_test_secret123',\n};\n"),
    })
    (f,) = _at(found, "apps/plan/src/lib/subscription.test.ts")
    assert f.title.endswith("in git history")
    assert f.severity == Severity.low
    note = f.evidence[0].note or ""
    assert TEST_CRED_NOTE in note and "Checkout Session secret (cs_test_)" in note
    assert "test-credential" in f.tags


def test_a_history_only_live_looking_value_in_a_test_file_stays_high(engagement: Engagement,
                                                                     tmp_path: Path):
    found = _history(engagement, tmp_path, {"src/auth.test.ts": f"const secret = '{RANDOM}'\n"})
    (f,) = _at(found, "src/auth.test.ts")
    assert f.severity == Severity.high and "test-credential" not in f.tags


def test_a_fixture_value_also_in_history_outside_tests_keeps_its_severity(
    engagement: Engagement, tmp_path: Path
):
    value = "fixture-bypass-must-not-print"
    found = _history(engagement, tmp_path, {"src/config.ts": f"const secret = '{value}'\n"},
                     keep={"src/csp.test.ts": f"const secret = '{value}'\n"})
    (f,) = _at(found, "src/csp.test.ts")
    assert f.severity == Severity.critical
    assert "test-credential" not in f.tags


# --- commented placeholders in env templates ---------------------------------------------------
ENV_TEMPLATE = (
    "# STRIPE_SECRET_KEY=sk_test_xxx\n"
    "# STRIPE_WEBHOOK_SECRET=whsec_xxx\n"
    "  #API_KEY=<your-key>\n"
    "# DB_PASSWORD=changeme\n"
    "# SESSION_SECRET=your-secret\n"
    "# LIVE_SECRET_KEY=sk_live_xxx\n"
)


@pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template"])
def test_commented_placeholders_in_env_templates_are_not_credentials(name: str):
    path = f"apps/plan/{name}"
    assert scan_text(path, ENV_TEMPLATE) == []
    lines = ["\x1e" + "c" * 40, f"+++ b/{path}", "@@ -0,0 +1,6 @@",
             *("+" + line for line in ENV_TEMPLATE.splitlines())]
    assert scan_history_lines(iter(lines)) == []


def test_real_values_in_env_templates_are_still_found():
    text = (f"STRIPE_SECRET_KEY={SK_LIVE}\n"
            f"# STRIPE_SECRET_KEY={SK_LIVE}\n"
            f"# SESSION_SECRET={RANDOM}\n")
    found = scan_text("apps/plan/.env.example", text)
    assert sorted(m.line or 0 for m in found) == [1, 2, 3]
    # a placeholder left uncommented, or a commented one in a real .env, is read as before
    assert scan_text(".env", "# STRIPE_SECRET_KEY=sk_test_xxx\n")
    assert scan_text("apps/plan/.env.example", "STRIPE_SECRET_KEY=sk_test_xxx\n")


def test_commented_vendor_keys_in_env_templates_are_read_as_before():
    """The placeholder drop is for values found after a secret-named key: a vendor-shaped key
    (OpenAI, Slack, GitHub...) is read exactly as it is in any other file."""
    openai = "sk-" + "your-placeholder-key-0123456789"
    slack = "xoxb-" + "your-team-token-0123"
    gh = "ghp_" + "placeholder" + "x" * 25
    text = (f"# OPENAI_API_KEY={openai}\n"
            f"# SLACK_BOT_TOKEN={slack}\n"
            f"# GITHUB_TOKEN={gh}\n"
            "# AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE\n")
    found = scan_text("apps/plan/.env.example", text)
    assert sorted((m.line, m.rule) for m in found) == [
        (1, "openai_key"), (2, "slack_token"), (3, "github_token")]
    as_elsewhere = scan_text("apps/plan/settings.txt", text)
    assert ([(m.line, m.rule, m.raw) for m in found]
            == [(m.line, m.rule, m.raw) for m in as_elsewhere])


def test_env_template_placeholders_in_history_are_not_findings(engagement: Engagement,
                                                               tmp_path: Path):
    found = _history(engagement, tmp_path, {"apps/plan/.env.example": ENV_TEMPLATE})
    assert _at(found, "apps/plan/.env.example") == []


# --- Stripe test mode ---------------------------------------------------------------------------
def test_stripe_test_mode_keys_are_medium_and_live_keys_critical(engagement: Engagement,
                                                                 tmp_path: Path):
    pi = "pi_3MtwBwLk" + "dIwHu7ix" + "_secret_" + RANDOM
    found = _pile(engagement, tmp_path, {
        "pay.py": f'STRIPE_SECRET = "{SK_TEST}"\nSTRIPE_LIVE_SECRET = "{SK_LIVE}"\n',
        "src/checkout.test.ts": f"const clientSecret = '{pi}'\n",
        "src/checkout.ts": "const clientSecret = 'pi_9Xy" + "_secret_" + RANDOM + "'\n",
    })
    by_line = {f.evidence[0].line_start: f for f in _at(found, "pay.py")}
    test_key, live_key = by_line[1], by_line[2]
    assert test_key.severity == Severity.medium
    assert ("Stripe test-mode key (sk_test_): reaches test data only; live keys start "
            "sk_live_") in (test_key.evidence[0].note or "")
    assert "stripe-test-mode" in test_key.tags and "test data" in test_key.impact
    assert test_key.title == "Hardcoded credential assignment"
    assert live_key.severity == Severity.critical
    assert "Stripe" not in (live_key.evidence[0].note or "")
    assert "Roll the test-mode key" in test_key.remediation
    (client,) = _at(found, "src/checkout.test.ts")
    assert client.severity == Severity.medium
    assert "Stripe PaymentIntent client secret" in (client.evidence[0].note or "")
    # a client secret opens one payment and cannot be rolled: its own impact and remediation
    assert "that one payment" in client.impact and "test data" in client.impact
    assert "cannot be rolled" in client.remediation and "do not ship it" in client.remediation
    assert "Roll the" not in client.remediation and "Stripe dashboard" not in client.remediation
    assert "PaymentIntent client secret" in client.summary
    assert {"stripe-test-mode", "stripe-client-secret"} <= set(client.tags)
    assert "stripe-client-secret" not in test_key.tags
    (app,) = _at(found, "src/checkout.ts")  # outside a test file, the mode is unknown
    assert app.severity == Severity.critical


def test_a_client_secret_holding_a_live_key_in_a_test_file_is_not_capped(
    engagement: Engagement, tmp_path: Path
):
    # The client-secret shape is read from its prefix alone; `_live_` later in the value
    # means it is no test-mode credential, as reads_as_fixture already decides (UNVAR-182).
    pi = "pi_3MtwBwLk" + "_secret_" + "sk_" + "live_" + STRIPE_BODY
    found = _pile(engagement, tmp_path, {"src/checkout.test.ts": f"const clientSecret = '{pi}'\n"})
    (f,) = _at(found, "src/checkout.test.ts")
    assert f.severity == Severity.critical
    assert "stripe-test-mode" not in f.tags and "Stripe" not in (f.evidence[0].note or "")


def test_a_checkout_session_secret_is_not_called_a_key(engagement: Engagement, tmp_path: Path):
    # cs_test_ is a Checkout Session secret: nothing to roll in the dashboard (UNVAR-182).
    cs = "cs_" + "test_" + STRIPE_BODY
    found = _pile(engagement, tmp_path, {"pay.py": f'STRIPE_CHECKOUT_SECRET = "{cs}"\n'})
    (f,) = _at(found, "pay.py")
    assert f.severity == Severity.medium
    note = f.evidence[0].note or ""
    assert ("Stripe test-mode Checkout Session secret (cs_test_): reaches test data only; live "
            "ones start cs_live_") in note
    assert "key" not in note.split("; ", 1)[1]
    assert "Roll the" not in f.remediation and "key" not in f.remediation
    assert "cannot be rolled" in f.remediation and "do not ship it" in f.remediation
    assert "Checkout Session" in f.impact and "key" not in f.impact
    assert "Checkout Session secret" in f.summary
    assert {"stripe-test-mode", "stripe-client-secret"} <= set(f.tags)


def test_a_stripe_test_mode_key_in_history_is_medium(engagement: Engagement, tmp_path: Path):
    found = _history(engagement, tmp_path, {"pay.py": f'STRIPE_SECRET = "{SK_TEST}"\n'})
    (f,) = _at(found, "pay.py")
    assert f.severity == Severity.medium and "sk_test_" in (f.evidence[0].note or "")


# --- hits the repository's .gitleaksignore lists -------------------------------------------------
SPEC = "apps/e2e/tests/production/analytics-strip-query.spec.ts"


@pytest.fixture
def gitleaks_on(monkeypatch):
    monkeypatch.delenv("UNVARNISH_DISABLE_GITLEAKS", raising=False)


def _gitleaks_pile(engagement: Engagement, tmp_path: Path, monkeypatch,
                   ignore: str | None) -> tuple[list[Finding], list[Finding]]:
    """(findings before, findings after) .gitleaksignore is added to the same tool."""
    root = tmp_path / "gl"
    _write(root, {SPEC: "const x = 1\n" * 90, "src/other.ts": "const y = 2\n" * 5})
    ingest_tool(engagement, "gl", str(root), "files")
    ctx = build_context(engagement, "gl")
    src = ctx.source_root.resolve()
    tree = [item(str(src / SPEC), 80, rule="generic-api-key"),
            item(str(src / SPEC), 81, rule="generic-api-key"),
            item(str(src / SPEC), 80, rule="stripe-access-token"),
            item(str(src / "src/other.ts"), 3, rule="generic-api-key")]
    bindir = fake_gitleaks(tmp_path, tree=tree, history=[])
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    before = _run(ctx)
    if ignore is not None:
        (ctx.paths.source / ".gitleaksignore").write_text(ignore)
    return before, _run(ctx)


def _gl(findings: list[Finding], path: str, line: int, rule: str) -> Finding:
    (f,) = [f for f in findings if "gitleaks" in f.tags and f.evidence[0].path == path
            and f.evidence[0].line_start == line and rule in f.tags]
    return f


@pytest.mark.parametrize("entry", [
    f"{SPEC}:generic-api-key:80", f"./{SPEC}:generic-api-key:80",
    f"/home/ci/work/{SPEC}:generic-api-key:80",
])
def test_a_gitleaks_hit_the_repository_ignores_is_low_and_still_shown(
    engagement: Engagement, tmp_path: Path, monkeypatch, gitleaks_on, entry: str
):
    before, after = _gitleaks_pile(engagement, tmp_path, monkeypatch,
                                   f"# false positives\n\n{entry}\n")
    listed = _gl(after, SPEC, 80, "generic-api-key")
    assert listed.severity == Severity.low
    assert "suppressed by the repository" in (listed.evidence[0].note or "")
    assert "suppressed by the repository" in listed.summary
    assert {"gitleaks", "suppressed"} <= set(listed.tags) and "history" not in listed.tags
    assert listed.id == _gl(before, SPEC, 80, "generic-api-key").id
    # another line, another rule or another file is not the entry
    for path, line, rule in ((SPEC, 81, "generic-api-key"), (SPEC, 80, "stripe-access-token"),
                             ("src/other.ts", 3, "generic-api-key")):
        other = _gl(after, path, line, rule)
        assert other.severity == Severity.critical and "suppressed" not in other.tags
    (supp,) = [f for f in after if "suppression" in f.tags]
    assert [e.path for e in supp.evidence] == [".gitleaksignore"]


def test_without_a_gitleaksignore_every_gitleaks_hit_stays_critical(
    engagement: Engagement, tmp_path: Path, monkeypatch, gitleaks_on
):
    _, after = _gitleaks_pile(engagement, tmp_path, monkeypatch, None)
    hits = [f for f in after if "gitleaks" in f.tags]
    assert len(hits) == 4 and all(f.severity == Severity.critical for f in hits)


def test_gitleaks_history_hits_match_only_entries_with_their_commit(
    engagement: Engagement, tmp_path: Path, monkeypatch, gitleaks_on
):
    commit = "c" * 40
    root = tmp_path / "glh"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _write(root, {"a.py": "a = 1\n", "b.py": "b = 1\n", "c.py": "c = 1\n",
                  ".gitleaksignore": (f"{commit}:a.py:generic-api-key:4\n"
                                      "b.py:generic-api-key:4\n"
                                      f"{'d' * 40}:c.py:generic-api-key:4\n")})
    _commit(root, "init", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    hist = [item(p, 4, commit=commit, rule="generic-api-key") for p in ("a.py", "b.py", "c.py")]
    bindir = fake_gitleaks(tmp_path, tree=[], history=hist)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    ingest_tool(engagement, "glh", str(root), "repo")
    found = _run(build_context(engagement, "glh"))
    sev = {f.evidence[0].path: f for f in found if "gitleaks" in f.tags}
    assert sev["a.py"].severity == Severity.low and "suppressed" in sev["a.py"].tags
    assert sev["b.py"].severity == Severity.high  # a commitless entry is a tree entry
    assert sev["c.py"].severity == Severity.high  # another commit


def test_reading_gitleaksignore(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    sha = "ab" * 20
    (root / ".gitleaksignore").write_text(
        "# comment\n\n"
        f"./src/a.ts:generic-api-key:12\n"
        f"{sha}:src/b.ts:aws-access-token:3\n"
        "src/c:d.ts:generic-api-key:7\n"
        "not an entry\n"
        "src/e.ts:generic-api-key:x\n")
    entries = secrets_mod.read_gitleaksignore(root)
    ignored = secrets_mod.gitleaks_ignored
    assert ignored(entries, "src/a.ts", "generic-api-key", 12, None)
    assert not ignored(entries, "src/a.ts", "generic-api-key", 12, sha)
    assert not ignored(entries, "x/src/a.ts", "generic-api-key", 12, None)
    assert ignored(entries, "src/b.ts", "aws-access-token", 3, sha)
    assert not ignored(entries, "src/b.ts", "aws-access-token", 3, None)
    assert ignored(entries, "src/c:d.ts", "generic-api-key", 7, None)
    assert not ignored(entries, "src/e.ts", "generic-api-key", 0, None)
    assert len(entries) == 3
    # an absolute entry matches by suffix only on a "/" boundary
    (root / ".gitleaksignore").write_text("/ci/repo/x.ts:r:1\n")
    entries = secrets_mod.read_gitleaksignore(root)
    assert ignored(entries, "x.ts", "r", 1, None)
    assert not ignored(entries, "ax.ts", "r", 1, None)
    assert not ignored(entries, "src/ax.ts", "r", 1, None)
    assert not ignored(entries, "src/x.ts", "r", 1, None)
    assert not ignored(entries, "x.ts", "r", None, None)


def test_a_gitleaksignore_outside_the_root_or_too_large_is_not_read(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "elsewhere"
    outside.write_text("src/a.ts:r:1\n")
    (root / ".gitleaksignore").symlink_to(outside)
    assert secrets_mod.read_gitleaksignore(root) == []
    (root / ".gitleaksignore").unlink()
    assert secrets_mod.read_gitleaksignore(root) == []
    (root / ".gitleaksignore").write_text("src/a.ts:r:1\n" + "#" * secrets_mod.MAX_IGNORE_BYTES)
    assert secrets_mod.read_gitleaksignore(root) == []


def test_an_absolute_entry_names_the_longest_path_the_scan_knows(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".gitleaksignore").write_text("/ci/repo/src/ax.ts:r:1\n")
    entries = secrets_mod.read_gitleaksignore(root)
    index = secrets_mod.GitleaksIgnore(entries, ["src/ax.ts", "ax.ts", "lib/ax.ts"])
    assert index.lists("src/ax.ts", "r", 1, None)
    # a root file of the same name is another file, not the one the entry names
    assert not index.lists("ax.ts", "r", 1, None)
    assert not index.lists("lib/ax.ts", "r", 1, None)
    # with no deeper file known, the entry names the root one, as before
    assert secrets_mod.GitleaksIgnore(entries, ["ax.ts"]).lists("ax.ts", "r", 1, None)


def test_matching_many_gitleaksignore_entries_stays_linear(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".gitleaksignore").write_text(
        "".join(f"/a/{i}/x.ts:r:1\n" for i in range(30_000))
        + "".join(f"d{i}/x.ts:r:1\n" for i in range(5_000))
        + "/" + "a/" * 80_000 + "x.ts:r:1\n")
    entries = secrets_mod.read_gitleaksignore(root)
    assert len(entries) == 35_001
    hits = [f"e{j}/x.ts" for j in range(5_000)]
    start = time.perf_counter()
    index = secrets_mod.GitleaksIgnore(entries, [*hits, "a/" * 40 + "x.ts"])
    assert not any(index.lists(p, "r", 1, None) for p in hits)
    assert time.perf_counter() - start < 2


def test_a_long_run_of_leading_dot_slash_is_stripped_in_linear_time(tmp_path: Path):
    # Stripping one `./` per pass copied the line each time: ~8 s for this ~980 KB line. The
    # bound is two orders of magnitude above a single strip, so CI load cannot trip it
    # (UNVAR-182).
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".gitleaksignore").write_text("./" * 490_000 + "src/a.ts:r:7\n")
    start = time.perf_counter()
    entries = secrets_mod.read_gitleaksignore(root)
    elapsed = time.perf_counter() - start
    assert [(e.path, e.line) for e in entries] == [("src/a.ts", 7)]
    assert elapsed < 1
    assert secrets_mod._ignore_path("./././/x") == "/x"  # only whole `./` pairs come off
    assert secrets_mod._ignore_path("../x") == "../x"


def test_a_gitleaksignore_line_number_too_long_for_int_is_skipped(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".gitleaksignore").write_text("x:r:" + "9" * 5000 + "\nsrc/a.ts:r:" + "1" * 10
                                          + "\nsrc/b.ts:r:7\n")
    entries = secrets_mod.read_gitleaksignore(root)
    assert [(e.path, e.line) for e in entries] == [("src/b.ts", 7)]
    (root / ".gitleaksignore").write_text("x:r:" + "9" * 5000 + "\n")
    assert secrets_mod.read_gitleaksignore(root) == []


def test_an_unreadable_gitleaksignore_line_number_does_not_skip_the_scanner(
    engagement: Engagement, tmp_path: Path, monkeypatch, gitleaks_on
):
    root = tmp_path / "glbig"
    _write(root, {"src/conf.py": f'secret = "{RANDOM}"\n', "src/other.ts": "const y = 2\n" * 5,
                  ".gitleaksignore": "x:r:" + "9" * 5000 + "\n"})
    ingest_tool(engagement, "glbig", str(root), "files")
    ctx = build_context(engagement, "glbig")
    src = ctx.source_root.resolve()
    bindir = fake_gitleaks(tmp_path, tree=[item(str(src / "src/other.ts"), 3,
                                                 rule="generic-api-key")], history=[])
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    found = _run(ctx)
    (builtin,) = _at(found, "src/conf.py")
    assert builtin.severity == Severity.critical
    assert _gl(found, "src/other.ts", 3, "generic-api-key").severity == Severity.critical


def test_a_backslash_gitleaks_path_is_noted_not_indexed_or_reported(
    engagement: Engagement, tmp_path: Path, monkeypatch, gitleaks_on
):
    """UNVAR-131 leaves a backslash name out with a note; the .gitleaksignore index never
    sees it, and a listed hit beside it is still low."""
    name = "src/back\\slash.ts"
    root = tmp_path / "glbs"
    _write(root, {"src/other.ts": "const y = 2\n" * 5, name: "const z = 3\n" * 5,
                  ".gitleaksignore": f"{name}:generic-api-key:3\nsrc/other.ts:generic-api-key:3\n"})
    ingest_tool(engagement, "glbs", str(root), "files")
    ctx = build_context(engagement, "glbs")
    bindir = fake_gitleaks(tmp_path, tree=[item(name, 3, rule="generic-api-key"),
                                           item("src/other.ts", 3, rule="generic-api-key")],
                           history=[])
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    known: list[str] = []
    real_index = secrets_mod.GitleaksIgnore

    def spy(entries, paths):
        paths = list(paths)
        known.extend(paths)
        return real_index(entries, paths)

    monkeypatch.setattr(secrets_mod, "GitleaksIgnore", spy)
    found = _run(ctx)
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    assert scan.skipped == []
    assert not any(f.evidence and "\\" in f.evidence[0].path for f in found)
    assert any(n.startswith("secrets:") and "`src/back\\slash.ts`" in n for n in scan.notes)
    assert "src/other.ts" in known and not any("\\" in p for p in known)
    listed = _gl(found, "src/other.ts", 3, "generic-api-key")
    assert listed.severity == Severity.low and "suppressed" in listed.tags
