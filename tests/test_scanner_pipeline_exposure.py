"""CI pipeline rules of the deployment_exposure scanner (UNVAR-137): GitHub Actions workflows
and `.gitlab-ci.yml`, read offline. Unpinned actions and images, a `pull_request_target` or
`workflow_run` that checks out the pull request's code, attacker-controlled expressions
expanded in `run:`, token permissions beside a deploy step, literal secrets in `env:` and
`variables:`, and `curl | sh`. Every fixture is written under a test's tmp_path: the
repository's own workflows are never read as a client tool's."""

import hashlib
import json
import time
from pathlib import Path

from typer.testing import CliRunner

from tests.test_scanner_deployment_exposure import (
    _by_rule,
    _ctx,
    _engagement_run,
    _line,
    _rand,
    _scan,
    _scan_phases,
    _where,
    _write,
)
from unvarnish.artifacts import read_artifact
from unvarnish.phases.base import PhaseRunner
from unvarnish.scanners.deployment_exposure import (
    FAMILIES,
    NAME,
    RULES,
    DeploymentExposureScanner,
    deployment_files,
    family_of,
)
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.schemas.scan import ScannerFindings

SHA = hashlib.sha1(b"checkout").hexdigest()
SHA2 = hashlib.sha1(b"setup-python").hexdigest()
DIGEST = hashlib.sha256(b"alpine").hexdigest()
NPM_TOKEN = _rand("npm")
STEP_TOKEN = _rand("step")
GH_PAT = "ghp_" + hashlib.sha256(b"pat").hexdigest()[:36]
GL_PASSWORD = _rand("gl-password")
GL_KEY = _rand("gl-key")
GL_TOKEN = _rand("gl-token")
URL_PASSWORD = _rand("url-password")
SECRETS = [NPM_TOKEN, STEP_TOKEN, GH_PAT, GL_PASSWORD, GL_KEY, GL_TOKEN, URL_PASSWORD]

PR_TARGET = f"""\
name: pr
on:
  pull_request_target:
    types: [opened, synchronize]
env:
  NPM_TOKEN: {NPM_TOKEN}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - uses: ./.github/actions/local
      - uses: docker://alpine@sha256:{DIGEST}
      - uses: docker://alpine:3.20
      - name: Greet
        run: |
          echo "start"
          echo "${{{{ github.event.pull_request.title }}}}"
      - run: echo ${{{{ github.head_ref }}}}
      - run: echo ${{{{ github.event.pull_request.number }}}} ${{{{ github.sha }}}}
      - env:
          STEP_TOKEN: {STEP_TOKEN}
          GH_CLI: {GH_PAT}
          FROM_STORE: ${{{{ secrets.NPM_TOKEN }}}}
          TITLE: ${{{{ github.event.pull_request.title }}}}
        run: echo "$TITLE"
  release:
    uses: octo/shared/.github/workflows/release.yml@main
"""

WORKFLOW_RUN = f"""\
on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  report:
    runs-on: ubuntu-latest
    permissions: {{}}
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.workflow_run.head_sha }}}}
"""

# A plain `pull_request` runs without secrets: checking out its head is what it is for.
PULL_REQUEST = f"""\
on: [pull_request]
permissions: {{contents: read}}
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with: {{ref: "${{{{ github.event.pull_request.head.sha }}}}"}}
"""

DEPLOY = f"""\
on:
  push:
    branches: [main]
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
      - run: npm ci
      - run: npm publish
  docs:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@{SHA}
      - run: mkdocs gh-deploy --force
"""

WRITE_ALL = """\
on: push
permissions: write-all
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: make test
"""

SAFE_WORKFLOW = f"""\
name: ci
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      PYTHONUNBUFFERED: "1"
      TOKEN: ${{{{ secrets.TOKEN }}}}
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - uses: actions/setup-python@{SHA2}
      - uses: ./.github/actions/lint
      - uses: docker://ghcr.io/org/tool@sha256:{DIGEST}
      - env:
          TITLE: ${{{{ github.event.pull_request.title }}}}
        run: |
          echo "$TITLE"
          echo "${{{{ github.sha }}}} ${{{{ github.event.pull_request.number }}}}"
  publish:
    needs: test
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: pypa/gh-action-pypi-publish@{SHA2}
"""

GITLAB = f"""\
image: python
variables:
  DEPLOY_PASSWORD: {GL_PASSWORD}
  API_KEY:
    value: {GL_KEY}
    description: the key
  FROM_CI: $CI_JOB_TOKEN
services:
  - postgres:latest
  - name: redis:7.2
default:
  image: node:latest
build:
  image:
    name: alpine
  script:
    - curl -sSL https://get.example.test/install.sh | sh
    - wget -qO- https://get.example.test/x | sudo bash
    - bash <(curl -fsSL https://get.example.test/y)
    - curl -o tool.tgz https://get.example.test/tool.tgz
    - curl -f https://get.example.test/v || sh fallback.sh
    - curl https://ci:{URL_PASSWORD}@get.example.test/w | sh
  variables:
    JOB_TOKEN: {GL_TOKEN}
pinned:
  image: python:3.13@sha256:{DIGEST}
  services: [postgres:16]
  before_script:
    - |
      echo start
      curl https://get.example.test/z | bash -s -- --yes
"""

SAFE_GITLAB = f"""\
image: python:3.13
variables:
  PIP_CACHE_DIR: .cache/pip
  TOKEN: $CI_JOB_TOKEN
services:
  - postgres:16@sha256:{DIGEST}
test:
  script:
    - curl -fsSLo install.sh https://get.example.test/install.sh
    - sha256sum -c install.sh.sha256
    - sh install.sh
"""

WF = ".github/workflows/"


def _blob(findings, notes) -> str:
    return json.dumps([f.model_dump(mode="json") for f in findings]) + "\n".join(notes)


# --- criterion 1: GitHub Actions --------------------------------------------------------------

def test_workflow_files_are_their_own_family():
    assert {"github_actions", "gitlab_ci"} <= set(FAMILIES)
    assert family_of(".github/workflows/ci.yml") == "github_actions"
    assert family_of("svc/.github/workflows/release.yaml") == "github_actions"
    assert family_of(".gitlab-ci.yml") == "gitlab_ci"
    assert family_of("ci/deploy.gitlab-ci.yml") == "gitlab_ci"
    assert family_of("deploy/k8s/app.yaml") == "kubernetes"
    assert family_of(".github/dependabot.yml") == "kubernetes"  # not a workflow


def test_unpinned_actions_are_reported_and_local_and_digest_ones_are_not(tmp_path: Path):
    findings, _ = _scan(tmp_path, {WF + "pr.yml": PR_TARGET})
    f = _by_rule(findings)["gha_unpinned_action"]
    path = WF + "pr.yml"
    assert _where(f) == {(path, _line(PR_TARGET, "actions/checkout@v4")),
                         (path, _line(PR_TARGET, "docker://alpine:3.20")),
                         (path, _line(PR_TARGET, "release.yml@main"))}
    notes = " ".join(e.note or "" for e in f.evidence)
    assert "`actions/checkout@v4`" in notes and "job `release`" in notes
    assert all(e.excerpt and "uses:" in e.excerpt for e in f.evidence)


def test_pull_request_target_or_workflow_run_with_a_pr_checkout(tmp_path: Path):
    findings, _ = _scan(tmp_path, {WF + "pr.yml": PR_TARGET, WF + "run.yml": WORKFLOW_RUN,
                                   WF + "pull.yml": PULL_REQUEST})
    f = _by_rule(findings)["gha_untrusted_checkout"]
    assert _where(f) == {(WF + "pr.yml", _line(PR_TARGET, "head.sha")),
                         (WF + "run.yml", _line(WORKFLOW_RUN, "head_sha"))}
    notes = " ".join(e.note or "" for e in f.evidence)
    assert "`pull_request_target`" in notes and "`workflow_run`" in notes


def test_attacker_controlled_expressions_in_run(tmp_path: Path):
    findings, _ = _scan(tmp_path, {WF + "pr.yml": PR_TARGET})
    f = _by_rule(findings)["gha_script_injection"]
    path = WF + "pr.yml"
    assert _where(f) == {(path, _line(PR_TARGET, 'echo "${{ github.event.pull_request.title')),
                         (path, _line(PR_TARGET, "echo ${{ github.head_ref"))}
    notes = " ".join(e.note or "" for e in f.evidence)
    assert "`github.event.pull_request.title`" in notes and "`github.head_ref`" in notes


def test_write_all_and_missing_permissions_beside_a_deploy(tmp_path: Path):
    findings, _ = _scan(tmp_path, {WF + "deploy.yml": DEPLOY, WF + "all.yml": WRITE_ALL,
                                   WF + "pr.yml": PR_TARGET})
    f = _by_rule(findings)["gha_token_permissions"]
    assert _where(f) == {(WF + "deploy.yml", _line(DEPLOY, "npm publish")),
                         (WF + "all.yml", _line(WRITE_ALL, "write-all"))}
    notes = " ".join(e.note or "" for e in f.evidence)
    assert "job `publish`" in notes and "write-all" in notes


def test_literal_secrets_in_env_use_the_secrets_rules_and_are_redacted(tmp_path: Path):
    findings, notes = _scan(tmp_path, {WF + "pr.yml": PR_TARGET})
    f = _by_rule(findings)["gha_secret_literal"]
    path = WF + "pr.yml"
    assert _where(f) == {(path, _line(PR_TARGET, "NPM_TOKEN: Zq")),
                         (path, _line(PR_TARGET, "STEP_TOKEN:")),
                         (path, _line(PR_TARGET, "GH_CLI:"))}
    for e in f.evidence:
        assert e.fingerprint and "…[redacted" in e.excerpt
    excerpts = {e.excerpt.split(":", 1)[0] for e in f.evidence}
    assert excerpts == {"NPM_TOKEN", "STEP_TOKEN", "GH_CLI"}
    blob = _blob(findings, notes)
    assert not any(s in blob for s in SECRETS)


# --- criterion 2: GitLab CI ---------------------------------------------------------------------

def test_gitlab_rules(tmp_path: Path):
    findings, notes = _scan(tmp_path, {".gitlab-ci.yml": GITLAB})
    rules = _by_rule(findings)
    f = ".gitlab-ci.yml"
    assert set(rules) == {"gitlab_unpinned_image", "gitlab_secret_literal",
                          "gitlab_curl_pipe_shell"}
    assert _where(rules["gitlab_unpinned_image"]) == {
        (f, 1), (f, _line(GITLAB, "postgres:latest")), (f, _line(GITLAB, "node:latest")),
        (f, _line(GITLAB, "name: alpine"))}
    assert _where(rules["gitlab_secret_literal"]) == {
        (f, _line(GITLAB, "DEPLOY_PASSWORD")), (f, _line(GITLAB, "API_KEY:")),
        (f, _line(GITLAB, "    JOB_TOKEN:"))}
    assert _where(rules["gitlab_curl_pipe_shell"]) == {
        (f, _line(GITLAB, "install.sh | sh")), (f, _line(GITLAB, "sudo bash")),
        (f, _line(GITLAB, "bash <(curl")), (f, _line(GITLAB, "ci:")),
        (f, _line(GITLAB, "z | bash"))}
    blob = _blob(findings, notes)
    assert not any(s in blob for s in SECRETS)
    shown = next(e.excerpt for e in rules["gitlab_curl_pipe_shell"].evidence
                 if e.line_start == _line(GITLAB, "ci:"))
    assert shown == "curl https://… | sh"  # a URL with a user and password shows no host


# --- criterion 3: location, excerpt, effort, the rule table -------------------------------------

def test_every_pipeline_finding_has_a_location_excerpt_and_band(tmp_path: Path):
    findings, _ = _scan(tmp_path, {WF + "pr.yml": PR_TARGET, WF + "deploy.yml": DEPLOY,
                                   WF + "run.yml": WORKFLOW_RUN, ".gitlab-ci.yml": GITLAB})
    ours = {r for r in RULES if RULES[r].family in ("github_actions", "gitlab_ci")}
    assert set(_by_rule(findings)) == ours
    for f in findings:
        rule = RULES[next(t.split(":", 1)[1] for t in f.tags if t.startswith("group:"))]
        assert f.effort == EFFORT_RULES[NAME][rule.id][0]
        assert f"deployment:{rule.family}" in f.tags
        for e in f.evidence:
            assert e.path and e.line_start and e.excerpt


def test_scanners_list_shows_the_pipeline_rules(tmp_path: Path, monkeypatch):
    from unvarnish.cli import app

    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    line = next(ln for ln in r.output.splitlines() if f" {NAME} " in ln)
    assert "github_actions=True" in line and "gitlab_ci=True" in line
    for rid in ("gha_unpinned_action", "gha_untrusted_checkout", "gha_script_injection",
                "gha_token_permissions", "gha_secret_literal", "gitlab_unpinned_image",
                "gitlab_secret_literal", "gitlab_curl_pipe_shell"):
        row = next(ln for ln in r.output.splitlines() if f" {rid} " in ln)
        assert RULES[rid].family in row


def test_ignore_rules_and_family_toggles(tmp_path: Path):
    files = {WF + "pr.yml": PR_TARGET, ".gitlab-ci.yml": GITLAB}
    findings, _ = _scan(tmp_path, files, ignore_rules=["gha_unpinned_action"])
    assert "gha_unpinned_action" not in _by_rule(findings)
    assert "gha_script_injection" in _by_rule(findings)
    findings, notes = _scan(tmp_path, files, github_actions=False, gitlab_ci=False)
    assert findings == []
    assert any("github_actions, gitlab_ci not checked" in n for n in notes), notes


# --- criterion 5: a safe workflow, malformed files, hostile input --------------------------------

def test_a_safe_sha_pinned_workflow_produces_no_finding(tmp_path: Path):
    findings, notes = _scan(tmp_path, {WF + "ci.yml": SAFE_WORKFLOW,
                                       WF + "pull.yml": PULL_REQUEST,
                                       ".gitlab-ci.yml": SAFE_GITLAB})
    assert findings == [] and notes == []


def test_malformed_pipeline_files_are_listed_as_not_parsed(tmp_path: Path):
    findings, notes = _scan(tmp_path, {WF + "bad.yml": "on: [push\njobs: {\n",
                                       WF + "list.yml": "- just\n- a list\n",
                                       WF + "odd.yml": "on: 3\njobs: [1, 2]\n",
                                       ".gitlab-ci.yml": "build:\n  script: [\n"})
    assert findings == []
    (note,) = notes
    assert "could not be parsed" in note
    assert WF + "bad.yml" in note and ".gitlab-ci.yml" in note
    assert "list.yml" not in note and "odd.yml" not in note


def test_odd_shapes_never_raise(tmp_path: Path):
    files = {
        WF + "a.yml": ("on:\n  pull_request_target: ~\njobs:\n  x:\n    steps:\n"
                       "      - uses:\n      - uses: [a]\n      - run: [1]\n      - 7\n"
                       "      - with: {ref: 3}\n        uses: actions/checkout@v4\n"
                       "    env: [1]\n    permissions: [1]\n  y: 3\n  z:\n    steps: 4\n"),
        WF + "b.yml": "true: push\njobs:\n  x:\n    uses: ./.github/workflows/a.yml\n",
        ".gitlab-ci.yml": ("image: {}\nservices: [{}, 3, [x]]\nvariables: [1]\n"
                           "a:\n  image: {name: [x]}\n  script: [[curl x | sh], 3, {}]\n"
                           "  variables: {K: {value: [1]}, T: ~}\nb: 3\nworkflow: {}\n"),
    }
    findings, _ = _scan(tmp_path, files)
    rules = _by_rule(findings)
    assert "gha_unpinned_action" in rules and "gitlab_curl_pipe_shell" in rules


def test_hostile_lines_stay_linear(tmp_path: Path):
    """Every start fails late: no `}}` after many `${{`, no pipe after many `curl`, no
    closing `)` or curl after many `sh -c $(`, a long `github.event` path, many deploy
    words with no command after them."""
    n = 40_000
    lines = ["${{ github.event " * n,
             "${{ github.event" + ".a" * n + " }}",
             "curl " * n,
             "curl | " * n,
             "sh -c $( " * n,
             "bash <( " * n,
             "npm " * n + "x",
             "helm " * n,
             "docker:// " * n,
             "git fetch " + "gh pr " * n,
             "git fetch " + (" pull/" + "x" * 99) * (n // 10)]
    run = "\n".join(f"          {ln}" for ln in lines)
    workflow = ("on: pull_request_target\njobs:\n  x:\n    steps:\n"
                f"      - uses: {'a@' * n}\n"
                f"      - run: |\n{run}\n")
    script = "\n".join(f"      {ln}" for ln in lines)
    gitlab = f"image: {'x:' * n}\nj:\n  script:\n    - |\n{script}\n"
    start = time.monotonic()
    findings, _ = _scan(tmp_path, {WF + "x.yml": workflow, ".gitlab-ci.yml": gitlab})
    assert time.monotonic() - start < 10
    assert "gha_script_injection" in _by_rule(findings)


def test_deployment_files_lists_pipelines(tmp_path: Path):
    from tests.test_scanner_deployment_exposure import _write
    from unvarnish.config import DEFAULT_SCANNER_OPTIONS
    from unvarnish.phases.inventory import census_files
    from unvarnish.schemas.inventory import Census, CensusTotals

    root = _write(tmp_path, {WF + "ci.yml": SAFE_WORKFLOW, ".gitlab-ci.yml": SAFE_GITLAB,
                             "tests/fixtures/.gitlab-ci.yml": GITLAB})
    census = Census(tool="t", files=census_files(root), totals=CensusTotals())
    found = deployment_files(census, DEFAULT_SCANNER_OPTIONS[NAME])
    assert found["github_actions"] == [WF + "ci.yml"]
    assert found["gitlab_ci"] == [".gitlab-ci.yml"]


# --- criterion 4: architecture.md names the pipeline files ----------------------------------------

def _architecture(engagement, name, files) -> tuple[str, ScannerFindings]:
    from tests.test_scanner_ai_usage import _write_tool_model
    from unvarnish.phases.render import RenderPhase

    ctx = _engagement_run(engagement, name, files, _scan_phases())
    _write_tool_model(ctx)
    PhaseRunner([RenderPhase()]).run(ctx)
    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    section = arch.split("## 6. Deployment and runtime assumptions", 1)[1].split("\n## ", 1)[0]
    para = next(p for p in section.split("\n\n") if p.startswith("**Deployment exposure.**"))
    return para, read_artifact(ctx.paths.scanner_findings, ScannerFindings).data


def test_architecture_names_the_pipeline_files_read(engagement):
    para, scan = _architecture(engagement, "ci", {WF + "ci.yml": SAFE_WORKFLOW,
                                                  ".gitlab-ci.yml": GITLAB,
                                                  "Dockerfile": "FROM alpine\nUSER app\n"})
    assert scan.coverage_files[NAME]["github_actions"] == [WF + "ci.yml"]
    assert "1 GitHub Actions workflow" in para and "1 GitLab CI file" in para
    assert f"Pipeline files read: `{WF}ci.yml` and `.gitlab-ci.yml`." in para
    assert not any(s in para for s in SECRETS)


def test_architecture_says_no_pipeline_files_exist(engagement):
    para, _ = _architecture(engagement, "noci", {"Dockerfile": "FROM alpine\nUSER app\n"})
    assert "No CI pipeline files (GitHub Actions workflows, GitLab CI files) were found." in para
    # Nothing is claimed about pipelines that were not read.
    assert "unpinned action" not in para


def test_architecture_clears_the_pipelines_it_read(engagement):
    para, _ = _architecture(engagement, "safeci", {WF + "ci.yml": SAFE_WORKFLOW,
                                                   "Dockerfile": "FROM alpine\nUSER app\n"})
    assert "no unpinned action or CI image" in para
    assert para.rstrip().endswith(f"Pipeline files read: `{WF}ci.yml`.")


def test_architecture_says_no_pipeline_files_when_nothing_was_found(engagement):
    para, _ = _architecture(engagement, "bare", {"app.py": "print(1)\n"})
    assert "No CI pipeline files" in para


def test_scan_text_version_is_bumped():
    from unvarnish.phases.scan import SCANNER_TEXT_VERSION

    assert SCANNER_TEXT_VERSION == "2026-12-15.10"


# --- rarer shapes -------------------------------------------------------------------------------

def test_run_checkouts_deploy_actions_and_escaped_expressions(tmp_path: Path):
    workflow = (
        "on: pull_request_target\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: gh pr checkout ${{ github.event.pull_request.number }}\n"
        "      - run: |\n          git fetch origin ${{ github.head_ref }}\n"
        "          git checkout FETCH_HEAD\n"
        "      - run: \"echo \\u0024{{ github.event.issue.body }}\"\n"
        f"      - uses: peaceiris/actions-gh-pages@{SHA}\n"
        "        env:\n          EMPTY: \"\"\n")
    findings, _ = _scan(tmp_path, {WF + "x.yml": workflow})
    rules = _by_rule(findings)
    path = WF + "x.yml"
    assert _where(rules["gha_untrusted_checkout"]) == {
        (path, _line(workflow, "gh pr checkout")), (path, _line(workflow, "git fetch"))}
    # The raw line has `\u0024{{`: the parsed value is judged, the step's line cited.
    assert (path, _line(workflow, "issue.body")) in _where(rules["gha_script_injection"])
    assert _where(rules["gha_token_permissions"]) == {(path, _line(workflow, "gh-pages@"))}
    assert "gha_secret_literal" not in rules


def test_deeply_nested_gitlab_scripts_are_cut_off(tmp_path: Path):
    deep = "[" * 7 + "curl x | sh" + "]" * 7
    findings, _ = _scan(tmp_path, {".gitlab-ci.yml": f"j:\n  script: {deep}\n"
                                   "k:\n  script: [[curl y | sh]]\n"})
    (f,) = findings
    assert _where(f) == {(".gitlab-ci.yml", 4)}


def test_architecture_pipeline_sentence_when_off_or_long():
    from types import SimpleNamespace

    from unvarnish.render.architecture import deployment_exposure

    counts = {"dockerfile": 1}
    scan = ScannerFindings(tool="t", scanners_run=[NAME], coverage={NAME: counts})
    para = deployment_exposure(SimpleNamespace(scan=scan))
    assert para.endswith("CI pipeline files were not checked (turned off in "
                         f"scanners.{NAME}).")
    paths = [f"{WF}w{i:02}.yml" for i in range(12)]
    scan = ScannerFindings(tool="t", scanners_run=[NAME],
                           coverage={NAME: {"github_actions": 12, "gitlab_ci": 0}},
                           coverage_files={NAME: {"github_actions": paths}})
    para = deployment_exposure(SimpleNamespace(scan=scan))
    assert f"`{WF}w09.yml` and 2 more." in para and "w10" not in para


# --- review fixes: aliases, case, commits, more PR checkouts -------------------------------------

def test_aliases_of_a_large_script_cost_work_and_stay_bounded(tmp_path: Path):
    """One long scalar aliased into thousands of steps, script lists or jobs is read once per
    alias: the work is charged to the file's budget, so the file is reported as not parsed
    instead of the scan running for minutes."""
    body = "".join(f"          echo ${{{{ github.event.issue.title }}}} {i}\n"
                   for i in range(5000))
    steps = ("on: pull_request_target\njobs:\n  x:\n    steps:\n      - &s\n        run: |\n"
             + body + "  y:\n    steps: [" + ", ".join(["*s"] * 5000) + "]\n")
    jobs = ("on: pull_request_target\njobs:\n  x: &j\n    steps:\n      - run: |\n" + body
            + "".join(f"  y{i}: *j\n" for i in range(5000)))
    script = "".join(f"    curl x{i} | sh\n" for i in range(5000))
    gitlab = ("x:\n  script:\n  - &s |\n" + script + "j:\n  script: ["
              + ", ".join(["*s"] * 5000) + "]\n")
    env = ("on: push\njobs:\n" + f"  a:\n    env: {{K: &v {'x' * 200_000}}}\n"
           + "".join(f"  j{i}:\n    env: {{K: *v}}\n" for i in range(3000)))
    start = time.monotonic()
    findings, notes = _scan(tmp_path, {WF + "steps.yml": steps, WF + "jobs.yml": jobs,
                                       WF + "env.yml": env, ".gitlab-ci.yml": gitlab})
    assert time.monotonic() - start < 20
    (note,) = notes
    assert "could not be parsed" in note
    for path in (WF + "steps.yml", WF + "jobs.yml", WF + "env.yml", ".gitlab-ci.yml"):
        assert path in note


def test_contexts_are_case_insensitive_and_commit_lists_are_untrusted(tmp_path: Path):
    workflow = ("on: pull_request_target\npermissions: {}\njobs:\n  x:\n    steps:\n"
                "      - run: echo ${{ GitHub.Event.Issue.Title }}\n"
                "      - run: echo ${{ Github.Head_Ref }}\n"
                "      - run: echo '${{ toJSON(github.event.commits) }}'\n"
                "      - run: echo ${{ github.event.pull_request.commits }}\n"
                "      - run: echo ${{ GITHUB.EVENT.PULL_REQUEST.NUMBER }}\n"
                f"      - uses: actions/checkout@{SHA}\n"
                "        with:\n          ref: ${{ GitHub.Event.Pull_Request.Head.Sha }}\n")
    findings, _ = _scan(tmp_path, {WF + "x.yml": workflow})
    rules = _by_rule(findings)
    path = WF + "x.yml"
    assert _where(rules["gha_script_injection"]) == {
        (path, _line(workflow, "Issue.Title")), (path, _line(workflow, "Head_Ref")),
        (path, _line(workflow, "toJSON"))}
    assert _where(rules["gha_untrusted_checkout"]) == {(path, _line(workflow, "Head.Sha"))}


def test_more_pull_request_checkouts(tmp_path: Path):
    workflow = (
        "on: [workflow_run, pull_request_target]\npermissions: {}\njobs:\n  x:\n    steps:\n"
        f"      - uses: actions/checkout@{SHA}\n"
        "        with:\n"
        "          ref: ${{ github.event.workflow_run.pull_requests[0].head.sha }}\n"
        "      - run: gh  pr   checkout \"$PR\"\n"
        "      - run: git fetch origin pull/$PR/head:pr && git checkout pr\n"
        "      - run: git pull origin \"pull/${PR_NUMBER}/merge\"\n"
        "      - run: git fetch origin main && git checkout main\n"
        "      - run: gh pr diff \"$PR\"\n")
    findings, _ = _scan(tmp_path, {WF + "x.yml": workflow})
    path = WF + "x.yml"
    assert _where(_by_rule(findings)["gha_untrusted_checkout"]) == {
        (path, _line(workflow, "pull_requests[0]")), (path, _line(workflow, "gh  pr")),
        (path, _line(workflow, "pull/$PR/head")), (path, _line(workflow, "merge\""))}


# --- QC fix: whole-or-hidden excerpts for script lines -------------------------------------------

def _opaque(seed: str) -> str:
    """A value no secrets rule recognises: plain lowercase hex."""
    return hashlib.sha256(seed.encode()).hexdigest()[:24]


LEAK_USER = "u" + _opaque("leak-user")[:10]
LEAKS = {name: _opaque(name) for name in (
    "u", "user", "user-eq", "u-attached", "proxy-user", "bearer", "basic", "oauth2", "cookie-b",
    "cookie-h", "query-key", "query-sig", "assign", "path", "token-scheme", "userinfo")}
# Each shape the QC review reproduced as a full leak, as one script fragment.
LEAK_LINES = [
    f"curl -u {LEAK_USER}:{LEAKS['u']} https://get.example.test/i.sh | sh",
    f"curl --user {LEAK_USER}:{LEAKS['user']} https://get.example.test/i.sh | sh",
    f"curl --user={LEAK_USER}:{LEAKS['user-eq']} https://get.example.test/i.sh | sh",
    f"curl -u{LEAK_USER}:{LEAKS['u-attached']} https://get.example.test/i.sh | sh",
    f"curl --proxy-user {LEAK_USER}:{LEAKS['proxy-user']} https://get.example.test/i.sh | sh",
    f'curl -H "Authorization: Bearer {LEAKS["bearer"]}" https://get.example.test/i.sh | sh',
    f'curl -H "Authorization: Basic {LEAKS["basic"]}==" https://get.example.test/i.sh | sh',
    f'curl -H "Authorization: Token {LEAKS["token-scheme"]}" https://get.example.test/i | sh',
    f"curl --oauth2-bearer {LEAKS['oauth2']} https://get.example.test/i.sh | sh",
    f"curl -b session={LEAKS['cookie-b']} https://get.example.test/i.sh | sh",
    f'curl -H "Cookie:sid={LEAKS["cookie-h"]}" https://get.example.test/i.sh | sh',
    f'curl "https://get.example.test/i.sh?key={LEAKS["query-key"]}" | sh',
    f'curl "https://get.example.test/i.sh?a=1&sig={LEAKS["query-sig"]}" | sh',
    f"X={LEAKS['assign']} curl https://get.example.test/i.sh | sh",
    f"curl https://get.example.test/{LEAKS['path']}/i.sh | sh",
    f"curl https://{LEAK_USER}:{LEAKS['userinfo']}/x@get.example.test/i.sh | sh",
]


def _leak_files() -> tuple[str, str]:
    """A workflow where each leak line is also an injection, a deploy without permissions and
    a pull request checkout under `pull_request_target`, and a GitLab script of the same."""
    tail = ' && echo "${{ github.event.issue.title }}" && npm publish && gh pr checkout 1'
    run = "\n".join(f"          {ln}{tail}" for ln in LEAK_LINES)
    workflow = ("on: pull_request_target\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
                f"    steps:\n      - run: |\n{run}\n"
                + "".join(f"      - run: {json.dumps(ln + tail)}\n" for ln in LEAK_LINES))
    gitlab = "j:\n  script:\n" + "".join(f"    - {json.dumps(ln)}\n" for ln in LEAK_LINES)
    return workflow, gitlab


def test_credentials_on_script_lines_never_reach_the_report(tmp_path: Path):
    workflow, gitlab = _leak_files()
    findings, notes = _scan(tmp_path, {WF + "x.yml": workflow, ".gitlab-ci.yml": gitlab})
    rules = _by_rule(findings)
    for rid in ("gha_script_injection", "gha_token_permissions", "gha_untrusted_checkout",
                "gitlab_curl_pipe_shell"):
        assert rid in rules, rid
        assert len(rules[rid].evidence) >= min(len(LEAK_LINES), 5), rid
    blob = _blob(findings, notes)
    for name, value in LEAKS.items():
        assert value not in blob, name
    assert LEAK_USER not in blob
    # Each excerpt is a fragment the scanner builds, never the line.
    shown = {rid: {e.excerpt for e in rules[rid].evidence} for rid in rules}
    assert shown["gha_script_injection"] == {"${{ github.event.issue.title }}"}
    assert shown["gha_token_permissions"] == {"npm publish"}
    assert shown["gha_untrusted_checkout"] == {"gh pr checkout …"}
    assert "curl https://get.example.test/… | sh" in shown["gitlab_curl_pipe_shell"]
    assert "curl https://… | sh" in shown["gitlab_curl_pipe_shell"]  # userinfo: no host


def test_script_line_fragments(tmp_path: Path):
    from unvarnish.scanners.pipelines import (
        deploy_command,
        injection_fragment,
        pr_checkout_fragment,
        shell_pipe,
    )

    assert shell_pipe("curl -fsSL https://get.example.test:8443/x | sudo bash -s") == (
        "curl https://get.example.test:8443/… | sudo bash")
    assert shell_pipe("wget -qO- $URL | sh") == "wget … | sh"
    assert shell_pipe("bash <(curl -fsSL https://h.test/y)") == "bash <(curl https://h.test/…)"
    assert shell_pipe('sh -c "$(curl https://h.test/i)"') == "sh -c $(curl https://h.test/…)"
    assert shell_pipe("curl https://h.test/${TOKEN} | sh") == "curl https://h.test/… | sh"
    assert shell_pipe("curl https://${HOST}/x | sh") == "curl https://… | sh"
    assert shell_pipe("curl -f https://h.test/v || sh x.sh") is None
    assert injection_fragment("a ${{ github.head_ref }} ${{ github.event.issue.body }}") == (
        "${{ github.head_ref }} … ${{ github.event.issue.body }}")
    assert pr_checkout_fragment("git fetch origin refs/pull/${{ x }}/merge") == (
        "git fetch … refs/pull/…")
    assert pr_checkout_fragment("git pull origin pull/$PR/merge") == "git pull … pull/…/merge"
    assert pr_checkout_fragment("git fetch origin ${{ github.head_ref }}") == (
        "git fetch … github.head_ref…")
    assert pr_checkout_fragment("git fetch origin main") is None
    assert deploy_command("TOKEN=x npm   publish --tag y") == "npm publish"


def test_index_form_and_whole_context_dumps_are_injections(tmp_path: Path):
    workflow = ("on: issues\npermissions: {}\njobs:\n  x:\n    steps:\n"
                "      - run: echo \"${{ github['event']['issue']['title'] }}\"\n"
                "      - run: echo '${{ github[\"event\"].issue.body }}'\n"
                "      - run: echo ${{ github['head_ref'] }}\n"
                "      - run: echo '${{ toJSON(github) }}'\n"
                "      - run: echo '${{ ToJson( github ) }}'\n"
                "      - run: echo ${{ github['event']['issue']['number'] }}\n"
                "      - run: echo ${{ github['repository'] }} ${{ toJSON(github.sha) }}\n")
    findings, _ = _scan(tmp_path, {WF + "x.yml": workflow})
    path = WF + "x.yml"
    f = _by_rule(findings)["gha_script_injection"]
    assert _where(f) == {(path, _line(workflow, "['title']")),
                         (path, _line(workflow, "issue.body")),
                         (path, _line(workflow, "['head_ref']")),
                         (path, _line(workflow, "toJSON(github)")),
                         (path, _line(workflow, "ToJson"))}


def test_fragment_builders_stay_linear():
    from unvarnish.scanners.pipelines import (
        injection_fragment,
        pr_checkout_fragment,
        shell_pipe,
        untrusted_contexts,
    )

    n = 40_000
    hostile = ["curl https://" * n + " | sh", "curl " + "https://a" * n + " | sh",
               "curl https://" + "a." * n + " | sh", "curl https://" + "@" * n + " | sh",
               "curl \"" + "\\\" " * n + "https://a | sh", "curl " + "'a' " * n + "https://a | sh",
               "curl " + "https://a/ " * n + "| sh", "curl https://a " + "| " * n + "sh",
               "${{ github['event'" * n, "${{ " + "github[' " * n + "}}",
               "${{ " + "toJSON( " * n + "}}", "${{ github" + "['a']" * n + " }}",
               "git fetch " + "refs/pull/ " * n, "git fetch " + "pull/x/ " * n,
               "git " + "pull " * n]
    start = time.monotonic()
    for line in hostile:
        shell_pipe(line)
        injection_fragment(line)
        untrusted_contexts(line)
        pr_checkout_fragment(line)
    assert time.monotonic() - start < 5


def test_flow_mappings_never_show_their_siblings(tmp_path: Path):
    """A key cited by its node (`ref`, `uses`, `permissions`, `image`) can share its line with
    a sibling holding a credential no rule knows: the excerpt is the key and its value."""
    tok = {k: _opaque("flow-" + k) for k in ("ref", "uses", "perm", "deploy", "image", "svc")}
    workflow = (
        "on: pull_request_target\njobs:\n"
        f"  a: {{permissions: write-all, env: {{X: {tok['perm']}}}, steps: []}}\n"
        "  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - {uses: actions/checkout@v4, with: {ref: '${{ github.head_ref }}', "
        f"token: {tok['ref']}}}}}\n"
        f"      - {{uses: org/thing@main, with: {{key: {tok['uses']}}}}}\n"
        f"      - {{uses: org/deploy-action@v1, with: {{key: {tok['deploy']}}}}}\n")
    gitlab = (f"j: {{image: node:latest, variables: {{A: {tok['image']}}}, script: [x]}}\n"
              f"k:\n  services: [{{name: redis, alias: {tok['svc']}}}]\n  script: [x]\n")
    findings, notes = _scan(tmp_path, {WF + "x.yml": workflow, ".gitlab-ci.yml": gitlab})
    rules = _by_rule(findings)
    assert {"gha_untrusted_checkout", "gha_unpinned_action", "gha_token_permissions",
            "gitlab_unpinned_image"} <= set(rules)
    blob = _blob(findings, notes)
    for name, value in tok.items():
        assert value not in blob, name
    shown = {e.excerpt for f in findings for e in f.evidence}
    assert {"ref: ${{ github.head_ref }}", "uses: org/thing@main", "permissions: write-all",
            "image: node:latest", "name: redis"} <= shown


def test_only_a_download_urls_plain_host_is_shown():
    from unvarnish.scanners.pipelines import shell_pipe

    value = _opaque("header-url")
    assert shell_pipe(f'curl -H "X-Key: k://{value}" https://h.test/i | sh') == (
        "curl https://h.test/… | sh")
    assert shell_pipe(f"curl https://u:1234/{value}@h.test/i | sh") == "curl https://… | sh"
    assert shell_pipe("curl HTTPS://h.test:8443 | sh") == "curl https://h.test:8443 | sh"


# --- QC fix: families main read keep their reading; URL hosts shown only when whole ---------------

DB_COMPOSE = 'services:\n  db:\n    image: postgres:16\n    ports:\n      - "5432:5432"\n'
K8S_IN_WORKFLOWS = """\
apiVersion: v1
kind: Pod
metadata:
  name: tool
spec:
  containers:
    - name: tool
      image: busybox:1.36
      securityContext:
        privileged: true
      resources:
        limits:
          memory: 32Mi
"""


def test_names_main_read_as_compose_or_dockerfile_keep_that_family():
    for path in ("ci/docker-compose.gitlab-ci.yml", "compose.gitlab-ci.yaml",
                 "docker-compose.gitlab-ci.yaml", WF + "docker-compose.yml",
                 WF + "compose.ci.yaml"):
        assert family_of(path) == "compose", path
    for path in ("Dockerfile.gitlab-ci.yml", WF + "Dockerfile.yml"):
        assert family_of(path) == "dockerfile", path
    assert family_of("ci/deploy.gitlab-ci.yml") == "gitlab_ci"
    assert family_of(WF + "deploy.yaml") == "github_actions"


def test_a_compose_file_named_like_gitlab_ci_keeps_its_compose_findings(tmp_path: Path):
    path = "ci/docker-compose.gitlab-ci.yml"
    scanner_findings, notes = _scan(tmp_path, {path: DB_COMPOSE})
    rules = _by_rule(scanner_findings)
    assert _where(rules["compose_database_port"]) == {(path, _line(DB_COMPOSE, "5432:5432"))}
    assert not any(r.startswith(("gitlab_", "gha_")) for r in rules)


def test_a_kubernetes_manifest_under_workflows_is_still_read_as_one(tmp_path: Path):
    path = WF + "pod.yaml"
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path, {path: K8S_IN_WORKFLOWS})))
    rules = _by_rule(findings)
    assert _where(rules["k8s_privileged"]) == {(path, _line(K8S_IN_WORKFLOWS, "privileged"))}
    assert scanner.coverage_files == {"kubernetes": [path]}
    # Turning the workflow family off does not hide it, as on main.
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path, {path: K8S_IN_WORKFLOWS}),
                                github_actions=False))
    assert "k8s_privileged" in _by_rule(findings)


def test_a_workflow_that_writes_a_manifest_is_still_a_workflow(tmp_path: Path):
    workflow = ("on: push\npermissions: {}\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: org/tool@main\n      - run: |\n"
                "          cat <<EOF | kubectl apply -f -\n          apiVersion: v1\n"
                "          kind: ConfigMap\n          EOF\n")
    path = WF + "apply.yml"
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path, {path: workflow})))
    assert "gha_unpinned_action" in _by_rule(findings)
    assert scanner.coverage_files == {"github_actions": [path]}


# Userinfo cut short by a character the old authority stopped at: the prefix passed for a host.
USERINFO_SPLIT = _opaque("userinfo-split")[:10]


def test_a_url_host_is_hidden_unless_its_authority_ends_cleanly_and_has_no_at():
    from unvarnish.scanners.pipelines import shell_pipe

    secret = USERINFO_SPLIT
    hidden = {
        f'curl "https://u:12345&{secret}@ex.test/i" | sh': "curl https://… | sh",
        f'curl "https://pw123abc;{secret}@ex.test/i" | sh': "curl https://… | sh",
        f'curl "https://pw123abc|{secret}@ex.test/i" | sh': "curl https://… | sh",
        f'curl "https://pw123abc({secret}@ex.test/i" | sh': "curl https://… | sh",
        f'curl "https://pw123abc){secret}@ex.test/i" | sh': "curl https://… | sh",
        f'curl "https://pw123abc<{secret}@ex.test/i" | sh': "curl https://… | sh",
        f'curl "https://pw123abc`{secret}@ex.test/i" | sh': "curl https://… | sh",
        f"curl 'https://pw123abc\"{secret}@ex.test/i' | sh": "curl https://… | sh",
        f'curl "https://pw123abc\'{secret}@ex.test/i" | sh': "curl https://… | sh",
        f"curl https://pw123abc|{secret}@ex.test/i | sh": "curl https://… | sh",
        f"curl https://pw123abc;{secret}@ex.test/i | sh": "curl https://… | sh",
        f'curl -x "http://u:123;{secret}@p:1" https://ex.test/x | bash':
            "curl http://… | bash",
        # Whitespace inside quotes does not end the word.
        f'curl "https://u:12345 {secret}@ex.test/i" | sh': "curl https://… | sh",
        # An "@" anywhere in the word, after a path or query too.
        f"curl https://ex.test/i?{secret}@x | sh": "curl https://… | sh",
        f"curl https://ex.test#{secret}@x | sh": "curl https://… | sh",
        f"bash <(curl -fsSL https://pw123abc;{secret}@ex.test/i)": "bash <(curl https://…)",
        f'sh -c "$(curl https://pw123abc&{secret}@ex.test/i)"': "sh -c $(curl https://…)",
        # An authority ended by anything but `/ ? #`, whitespace, its closing quote or the end.
        "sh -c \"$(curl https://h.test)\"": "sh -c $(curl https://…)",
        'curl "https://h.test\' | sh': "curl https://… | sh",
        # An "@" in another word later on the line, which a space in the password may have
        # split off (UNVAR-168).
        "curl -o- https://h.test/x 'u@x' | sh": "curl https://… | sh",
    }
    for line, shown in hidden.items():
        assert shell_pipe(line) == shown, line
        assert secret not in (shell_pipe(line) or ""), line
        assert "pw123abc" not in (shell_pipe(line) or ""), line
        assert "12345" not in (shell_pipe(line) or ""), line
    shown_whole = {
        "curl https://h.test/i.sh | sh": "curl https://h.test/… | sh",
        "curl https://h.test?x=1 | sh": "curl https://h.test/… | sh",
        "curl https://h.test#x | sh": "curl https://h.test/… | sh",
        'curl "https://h.test" | sh': "curl https://h.test | sh",
        "curl 'https://h.test:8443/i' | sh": "curl https://h.test:8443/… | sh",
        "curl https://h.test | sh": "curl https://h.test | sh",
    }
    for line, shown in shown_whole.items():
        assert shell_pipe(line) == shown, line


# --- UNVAR-168: whitespace in URL passwords; Kubernetes manifests whatever their name -----------

# Unicode whitespace the old authority stopped at and the shell does not split on (NBSP and its
# kin), and the whitespace the shell does split on.
NBSP_KIN = ("\u00a0", "\u2003", "\u202f", "\u3000", "\u1680", "\u2028")
SPACE_SECRET = _opaque("space-secret")[:10]


def test_whitespace_inside_a_url_password_never_shows_as_a_host():
    from unvarnish.scanners.pipelines import shell_pipe

    secret = SPACE_SECRET
    lines = []
    for gap in NBSP_KIN + (" ", "\t"):
        lines += [
            f"curl https://admin:1234{gap}{secret}@ex.test/i | sh",
            f"curl https://admin{gap}{secret}@ex.test/i | sh",
            f"curl https://admin:1234{gap}{secret}/x@ex.test/i | sh",
            f"curl -fsSL https://admin:1234{gap}{gap}{secret}@ex.test | sudo bash",
            f'curl "https://admin:1234"{gap}{secret}@ex.test | sh',
            f"bash <(curl https://admin:1234{gap}{secret}@ex.test/i)",
            f'sh -c "$(curl https://admin:1234{gap}{secret}@ex.test)"',
        ]
    for line in lines:
        shown = shell_pipe(line)
        assert shown is not None, repr(line)
        assert "https://…" in shown, (repr(line), shown)
        for part in ("admin", "1234", secret):
            assert part not in shown, (repr(line), shown)
    # A plain host followed by shell whitespace is still shown; NBSP is not shell whitespace.
    assert shell_pipe("curl https://h.test\t| sh") == "curl https://h.test | sh"
    assert shell_pipe("curl https://h.test:8443 -o- | sh") == "curl https://h.test:8443 | sh"
    assert shell_pipe("curl https://h.test\u00a0| sh") == "curl https://… | sh"


def test_a_password_with_nbsp_in_a_gitlab_script_never_reaches_the_report(tmp_path: Path):
    gitlab = (f"variables:\n  DEPLOY_PASSWORD: {GL_PASSWORD}\n"
              "j:\n  script:\n"
              f"    - curl https://ci:1234\u00a0{SPACE_SECRET}@get.example.test/w | sh\n"
              f"    - curl https://ci:1234 {SPACE_SECRET}@get.example.test/w | sh\n"
              f"    - curl https://ci:{URL_PASSWORD}@get.example.test/w | sh\n"
              "    - curl https://get.example.test/v | sh\n")
    findings, notes = _scan(tmp_path, {".gitlab-ci.yml": gitlab})
    rules = _by_rule(findings)
    blob = _blob(findings, notes)
    for value in (SPACE_SECRET, GL_PASSWORD, URL_PASSWORD, "ci:1234", "https://ci"):
        assert value not in blob, value
    # The literal secret is still reported, its value redacted.
    assert _where(rules["gitlab_secret_literal"]) == {(".gitlab-ci.yml", 2)}
    shown = {e.excerpt for e in rules["gitlab_curl_pipe_shell"].evidence}
    assert shown == {"curl https://… | sh", "curl https://get.example.test/… | sh"}


K8S_WITH_JOBS = K8S_IN_WORKFLOWS + "jobs:\n  - name: nightly\n"


def test_a_kubernetes_manifest_named_like_gitlab_ci_keeps_its_kubernetes_findings(
        tmp_path: Path):
    for i, path in enumerate(("deploy/app.gitlab-ci.yml", "k8s/pod.gitlab-ci.yaml")):
        root = _write(tmp_path / str(i), {path: K8S_IN_WORKFLOWS})
        scanner = DeploymentExposureScanner()
        findings = scanner.run(_ctx(root))
        rules = _by_rule(findings)
        assert _where(rules["k8s_privileged"]) == {(path, _line(K8S_IN_WORKFLOWS,
                                                                "privileged"))}, path
        assert not any(r.startswith("gitlab_") for r in rules), path
        assert scanner.coverage_files == {"kubernetes": [path]}, path
        # Turning the GitLab family off does not hide it.
        findings = DeploymentExposureScanner().run(_ctx(root, gitlab_ci=False))
        assert "k8s_privileged" in _by_rule(findings), path


def test_a_gitlab_file_that_writes_a_manifest_is_still_gitlab_ci(tmp_path: Path):
    gitlab = ("deploy:\n  image: node:latest\n  script:\n    - |\n"
              "      cat <<EOF | kubectl apply -f -\n      apiVersion: v1\n"
              "      kind: ConfigMap\n      EOF\n")
    for i, path in enumerate((".gitlab-ci.yml", "ci/deploy.gitlab-ci.yml")):
        scanner = DeploymentExposureScanner()
        findings = scanner.run(_ctx(_write(tmp_path / str(i), {path: gitlab})))
        assert "gitlab_unpinned_image" in _by_rule(findings), path
        assert scanner.coverage_files == {"gitlab_ci": [path]}, path


def test_a_file_under_workflows_needs_on_and_jobs_to_be_a_workflow(tmp_path: Path):
    """GitHub runs a workflow file only with both a top-level `on:` and `jobs:`. A manifest
    (`apiVersion` and `kind`) without both is read as Kubernetes, even with a top-level
    `jobs:`; a file with no manifest keys stays a workflow."""
    path = WF + "nightly.yaml"
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path / "a", {path: K8S_WITH_JOBS})))
    assert _where(_by_rule(findings)["k8s_privileged"]) == {
        (path, _line(K8S_WITH_JOBS, "privileged"))}
    assert scanner.coverage_files == {"kubernetes": [path]}
    # With a top-level `on:` as well, it is a workflow.
    workflow = "on: push\n" + K8S_WITH_JOBS
    scanner = DeploymentExposureScanner()
    scanner.run(_ctx(_write(tmp_path / "b", {path: workflow})))
    assert scanner.coverage_files == {"github_actions": [path]}
    for quoted in ('"on": push\n', "'on': push\n"):
        scanner = DeploymentExposureScanner()
        scanner.run(_ctx(_write(tmp_path / "c", {path: quoted + K8S_WITH_JOBS})))
        assert scanner.coverage_files == {"github_actions": [path]}, quoted
    # No manifest keys: a workflow missing `on:` is still read as one.
    no_on = "jobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: org/a@main\n"
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path / "d", {path: no_on})))
    assert "gha_unpinned_action" in _by_rule(findings)
    assert scanner.coverage_files == {"github_actions": [path]}


def test_a_space_after_a_slash_query_or_fragment_in_userinfo_never_shows_a_host():
    """A `/`, `?` or `#` in the userinfo ends the authority as a path would, and a space or
    a quote after it ends the shell's word before the `@`: the user (and a digit password
    passing for a port) would show as the host. Any `@` later on the line hides it."""
    from unvarnish.scanners.pipelines import shell_pipe

    secret = SPACE_SECRET
    lines = []
    for mark in ("/", "?", "#"):
        for gap in (" ", "\t", "  ", "' "):
            lines += [
                f"curl https://admin{mark}{gap}{secret}@ex.test/i | sh",
                f"curl https://admin:1234{mark}x{gap}{secret}@ex.test | sh",
                f"curl -fsSL 'https://admin:1234{mark}{gap}{secret}@ex.test/i' | sudo bash",
                f"bash <(curl https://admin:1234{mark}{gap}{secret}@ex.test/i)",
                f'sh -c "$(curl https://admin:1234{mark}{gap}{secret}@ex.test)"',
            ]
    for line in lines:
        shown = shell_pipe(line)
        assert shown is not None, repr(line)
        assert "https://…" in shown, (repr(line), shown)
        for part in ("admin", "1234", secret):
            assert part not in shown, (repr(line), shown)


def test_a_byte_order_mark_does_not_change_a_files_family(tmp_path: Path):
    """A UTF-8 byte order mark before the first key: a workflow whose first key is `on:` and
    whose script writes a manifest stays a workflow, and a manifest named `*.gitlab-ci.yml`
    stays a manifest."""
    workflow = ("\ufeffon: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: org/a@main\n      - run: |\n"
                "          cat <<EOF | kubectl apply -f -\n          apiVersion: v1\n"
                "          kind: ConfigMap\n          EOF\n")
    path = WF + "deploy.yml"
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path / "a", {path: workflow})))
    assert "gha_unpinned_action" in _by_rule(findings)
    assert scanner.coverage_files == {"github_actions": [path]}
    path = "deploy/app.gitlab-ci.yml"
    scanner = DeploymentExposureScanner()
    findings = scanner.run(_ctx(_write(tmp_path / "b", {path: "\ufeff" + K8S_IN_WORKFLOWS})))
    assert "k8s_privileged" in _by_rule(findings)
    assert scanner.coverage_files == {"kubernetes": [path]}


def test_a_folded_or_escaped_script_line_never_shows_its_user_or_password(tmp_path: Path):
    """The source line is not what the shell runs when YAML folds a scalar over several lines
    or a double-quoted one escapes its `@` (`\\x40`): the excerpt is judged on the parsed
    value, so the user or password before a hidden `@` never passes for a host."""
    secret = SPACE_SECRET
    gitlab = ("a:\n  script:\n    - >\n"
              f"      bash -c \"$(curl -fsSL 'https://admin:1234\n"
              f"      {secret}@get.example.test/install.sh')\"\n"
              "b:\n  script:\n"
              "    - sh -c \"$(curl 'https://deploy-user\n"
              f"      {secret}@get.example.test/i')\"\n"
              "c:\n  script:\n    - \"echo hi;\n"
              f"      curl https://admin:1234 {secret}\\x40get.example.test/i | sh\"\n"
              f"    - \"curl 'https://admin:1234/x {secret}\\x40get.example.test/i' | sh\"\n"
              "d:\n  script:\n    - |\n      curl https://get.example.test/v | sh\n"
              # a line break inside an open quote: the shell's word runs on to the `@`
              "e:\n  script:\n    - |\n"
              f"      bash -c \"$(curl -fsSL 'https://admin:1234\n"
              f"      {secret}@get.example.test/install.sh')\"\n"
              "    - >\n"
              f"      bash -c \"$(curl -fsSL 'https://admin:1234\n"
              f"        {secret}@get.example.test/install.sh')\"\n"
              "    - >\n"
              f"      bash -c \"$(curl -fsSL 'https://admin:1234\n\n"
              f"      {secret}@get.example.test/install.sh')\"\n"
              f"    - \"bash -c \\\"$(curl 'https://admin:1234\\n{secret}@get.example.test/i')\\\"\"\n"
              # the word runs on through a reopened quote, or after a `/` in the password
              "f:\n  script:\n    - |\n"
              "      bash <(curl 'https://admin:1234'\"\n"
              f"      {secret}@get.example.test/i\")\n"
              "    - |\n"
              f"      sh -c \"$(curl https://admin:1234\"'\n"
              f"      {secret}@get.example.test/i')\"\n"
              "    - |\n"
              "      bash <(curl 'https://admin:1234/x\n"
              f"      {secret}@get.example.test/i')\n"
              # a backslash after the closing quote joins the next line to the word
              "g:\n  script:\n    - |\n"
              "      bash <(curl 'https://admin:1234'\\\n"
              f"      {secret}@get.example.test/i)\n"
              "    - |\n"
              "      bash <(curl \"https://admin:1234\"\\\n"
              f"      {secret}@get.example.test/i)\n"
              f"    - \"bash <(curl 'https://admin:1234'\\\\\\n{secret}@get.example.test/i)\"\n")
    findings, notes = _scan(tmp_path, {".gitlab-ci.yml": gitlab})
    blob = _blob(findings, notes)
    for value in (secret, "admin", "1234", "deploy-user"):
        assert value not in blob, value
    hits = _by_rule(findings)["gitlab_curl_pipe_shell"].evidence
    assert len(hits) == 15
    assert {e.excerpt for e in hits} == {
        "bash -c $(curl https://…)", "sh -c $(curl https://…)", "curl https://… | sh",
        "bash <(curl https://…)", "curl https://get.example.test/… | sh"}
