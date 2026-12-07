"""Text checks for CI pipeline files (UNVAR-137), used by the deployment_exposure scanner's
GitHub Actions and GitLab CI rules. Pure functions on strings, no YAML: the scanner walks the
node tree and asks these about `uses:`, `run:` and `script:` values.

Every regex is linear on hostile input: runs are bounded or possessive, expressions are found
with `str.find` (a `${{` with no `}}` after it ends the search instead of rescanning the rest
of the line from each start), and pipes are split once rather than matched from each fetch.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

# A full commit SHA: the only `uses:` reference its owner cannot move.
SHA_RE = re.compile(r"[0-9a-fA-F]{40}")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}\Z")


def unpinned_action(uses: str) -> bool:
    """Whether a step's or job's `uses:` floats: anything but a local action (`./`), a
    `docker://` image by digest, or an action or reusable workflow at a full commit SHA."""
    uses = uses.strip()
    if not uses or uses.startswith("./"):
        return False
    if uses.startswith("docker://"):
        return DOCKER_DIGEST_RE.search(uses) is None
    _, at, ref = uses.rpartition("@")
    return not (at and SHA_RE.fullmatch(ref))


# --- expressions ------------------------------------------------------------------------------

# Contexts a pull request's or issue's author controls. `github.event` is read with its path,
# bounded so a crafted line costs little: up to 20 segments of up to 100 characters.
# Context and property names are case-insensitive in GitHub's expressions
# (`GitHub.Event.Issue.Title` reads the same field), so every match ignores case.
EVENT_RE = re.compile(
    r"(?<![\w.])github\.event(?![\w])((?:\.[\w\-*]{1,100}|\[[^\]\n]{0,100}\]){0,20})",
    re.IGNORECASE)
HEAD_REF_RE = re.compile(r"(?<![\w.])github\.head_ref(?![\w])", re.IGNORECASE)
# `github.event` fields that are numbers, hashes or timestamps, and parts of the event only
# people with write access set (the repository, a manual run's inputs).
SAFE_LAST = {"number", "id", "node_id", "sha", "head_sha", "base_sha", "merge_commit_sha",
             "before", "after", "run_id", "run_number", "run_attempt", "created_at",
             "updated_at", "closed_at", "merged_at", "merged", "draft", "additions",
             "deletions", "changed_files", "size", "forced", "state"}
SAFE_FIRST = {"repository", "inputs", "organization", "installation", "enterprise"}
# A pull request's `commits` is a count; a push's `commits` is the list of commit objects
# with their messages and authors (`toJSON(github.event.commits)`).
SAFE_AFTER = {("pull_request", "commits")}


def expressions(text: str) -> Iterator[str]:
    """The inside of each `${{ ... }}` in `text`."""
    pos = 0
    while True:
        start = text.find("${{", pos)
        if start < 0:
            return
        end = text.find("}}", start + 3)
        if end < 0:
            return  # no later `${{` can close either
        yield text[start + 3:end]
        pos = end + 2


SEGMENT_RE = re.compile(r"[\w\-*]{1,100}|\[[^\]\n]{0,100}\]")


def _segments(path: str) -> list[str]:
    """`.pull_request['title']` as `["pull_request", "title"]`."""
    return [s.strip("[]'\" ").lower() for s in SEGMENT_RE.findall(path)]


def _trusted(parts: list[str]) -> bool:
    return bool(parts) and (parts[-1] in SAFE_LAST or parts[0] in SAFE_FIRST
                            or tuple(parts[-2:]) in SAFE_AFTER)


def untrusted_contexts(text: str) -> list[str]:
    """Attacker-controlled contexts expanded by `${{ }}` in `text`, as written
    (`github.event.pull_request.title`, `github.head_ref`), in order, once each."""
    found: dict[str, None] = {}
    for expr in expressions(text):
        for m in EVENT_RE.finditer(expr):
            if _trusted(_segments(m.group(1))):
                continue
            found[m.group(0)] = None
        for m in HEAD_REF_RE.finditer(expr):
            found[m.group(0)] = None
    return list(found)


# --- pull request checkouts ---------------------------------------------------------------------

PRIVILEGED_TRIGGERS = ("pull_request_target", "workflow_run")
# What names the pull request's (or the triggering run's) own code rather than the base.
# Matched on the lowercased text: expressions ignore case.
PR_HEAD_MARKERS = ("github.event.pull_request.head.", "github.head_ref",
                   "github.event.workflow_run.head_", "github.event.workflow_run.pull_requests",
                   "github.event.pull_request.merge_commit_sha", "refs/pull/")
RUN_CHECKOUT_MARKERS = ("refs/pull/", "pull/${{")
GH_PR_CHECKOUT_RE = re.compile(r"(?<![\w\-])gh[ \t]++pr[ \t]++checkout(?![\w\-])")
# A pull request refspec however its number is written (`pull/$PR/head`, `pull/${N}/merge`).
PULL_REFSPEC_RE = re.compile(r"(?<![\w\-/])pull/[^\s/]{1,100}/(?:head|merge)(?![\w\-])")
GIT_GET_WORDS = ("checkout", "fetch", "pull", "switch")


def names_pr_head(text: str) -> bool:
    low = text.lower()
    return any(m in low for m in PR_HEAD_MARKERS)


def run_checks_out_pr(text: str) -> bool:
    """A `run:` that fetches or checks out the pull request's code."""
    low = text.lower()
    if any(m in low for m in RUN_CHECKOUT_MARKERS) or GH_PR_CHECKOUT_RE.search(low):
        return True
    return ("git " in low and any(w in low for w in GIT_GET_WORDS)
            and (names_pr_head(low) or PULL_REFSPEC_RE.search(low) is not None))


# --- deploy and publish steps --------------------------------------------------------------------

DEPLOY_COMMANDS = (
    "npm publish", "yarn publish", "yarn npm publish", "pnpm publish", "twine upload",
    "uv publish", "poetry publish", "cargo publish", "flit publish", "hatch publish",
    "gem push", "docker push", "docker image push", "podman push", "gh release create",
    "gh release upload", "mkdocs gh-deploy", "kubectl apply", "kubectl set image",
    "helm upgrade", "helm install", "terraform apply", "vercel deploy", "vercel --prod",
    "netlify deploy", "firebase deploy", "fly deploy", "flyctl deploy", "serverless deploy",
    "sls deploy", "wrangler deploy", "wrangler publish", "aws s3 sync", "gcloud app deploy",
    "gcloud run deploy", "gcloud functions deploy", "az webapp deploy", "mvn deploy",
    "gradle publish", "./gradlew publish", "dotnet nuget push", "nuget push",
)
# Each word is followed by a possessive whitespace run: a line of `npm npm npm ...` fails
# each start after one space.
DEPLOY_RE = re.compile(
    r"(?<![\w.\-/])(?:"
    + "|".join(re.escape(c).replace(r"\ ", r"[ \t]++") for c in DEPLOY_COMMANDS)
    + r")(?![\w\-])")
DEPLOY_ACTIONS = {"docker/build-push-action", "cloudflare/wrangler-action",
                  "amondnet/vercel-action", "superfly/flyctl-actions", "appleboy/ssh-action",
                  "appleboy/scp-action"}
DEPLOY_ACTION_WORDS = ("deploy", "publish", "release", "gh-pages")


def deploy_command(text: str) -> str | None:
    m = DEPLOY_RE.search(text)
    return " ".join(m.group(0).split()) if m else None


def deploy_action(uses: str) -> bool:
    """A step `uses:` an action that deploys or publishes: one of a few known ones, or one
    whose repository name says so (`pypa/gh-action-pypi-publish`, `azure/webapps-deploy`)."""
    name = uses.strip().split("@", 1)[0].lower()
    if name.startswith(("./", "docker://")):
        return False
    repo = "/".join(name.split("/")[:2])
    return repo in DEPLOY_ACTIONS or any(w in repo.split("/")[-1] for w in DEPLOY_ACTION_WORDS)


# --- curl | sh ----------------------------------------------------------------------------------

FETCH_RE = re.compile(r"(?<![\w.\-])(?:curl|wget)(?![\w.\-])")
PIPE_RE = re.compile(r"(?<!\|)\|(?![|&])")
SHELL_START_RE = re.compile(
    r"[ \t]*+(?:sudo(?:[ \t]++-[^\s|]++)*+[ \t]++)?(?:env[ \t]++)?(?:/usr)?(?:/bin/)?"
    r"(?:ba|z|da|k|a)?sh(?![\w.\-])")
SUBST_RE = re.compile(
    r"(?<![\w.\-])(?:ba|z|da|k)?sh[ \t]++(?:-c[ \t]++)?[\"']?(?:<\(|\$\()[ \t]*+"
    r"(?:curl|wget)(?![\w.\-])")


def pipes_to_shell(line: str) -> bool:
    """Whether a script line runs what curl or wget downloads: `curl ... | sh` (also through
    `sudo` or another pipe stage), `bash <(curl ...)` or `sh -c "$(curl ...)"`."""
    if "curl" not in line and "wget" not in line:
        return False
    if SUBST_RE.search(line):
        return True
    fetched = False
    for i, part in enumerate(PIPE_RE.split(line)):
        if i and fetched and SHELL_START_RE.match(part):
            return True
        fetched = fetched or bool(FETCH_RE.search(part))
    return False
