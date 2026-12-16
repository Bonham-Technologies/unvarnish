"""Text checks for CI pipeline files (UNVAR-137), used by the deployment_exposure scanner's
GitHub Actions and GitLab CI rules. Pure functions on strings, no YAML: the scanner walks the
node tree and asks these about `uses:`, `run:` and `script:` values.

Every regex is linear on hostile input: runs are bounded or possessive, expressions are found
with `str.find` (a `${{` with no `}}` after it ends the search instead of rescanning the rest
of the line from each start), and pipes are split once rather than matched from each fetch.

A script line can hold credentials no secrets rule recognises (`curl -u admin:pw`, an
`Authorization` header, a `?sig=` query, `X=value curl ...`), so the run-line rules never
show the line: each `*_fragment` function (and `shell_pipe`, `deploy_command`) returns what
matched, rebuilt from the scanner's own words, a context name and at most a URL's host.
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
# The index form (`github['event']['issue']['title']`) reads the same fields.
_INDEX = r"\[[ \t]{{0,10}}['\"]{0}['\"][ \t]{{0,10}}\]"
EVENT_RE = re.compile(
    r"(?<![\w.])github(?:\.event(?![\w])|" + _INDEX.format("event") + ")"
    r"((?:\.[\w\-*]{1,100}|\[[^\]\n]{0,100}\]){0,20})",
    re.IGNORECASE)
HEAD_REF_RE = re.compile(
    r"(?<![\w.])github(?:\.head_ref(?![\w])|" + _INDEX.format("head_ref") + ")",
    re.IGNORECASE)
# `toJSON(github)` dumps the whole context, the event with every title and body in it.
WHOLE_RE = re.compile(r"(?<![\w.])tojson\([ \t]{0,10}github[ \t]{0,10}\)", re.IGNORECASE)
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
        for m in WHOLE_RE.finditer(expr):
            found[m.group(0)] = None
    return list(found)


def injection_fragment(text: str) -> str | None:
    """What a report shows for an injection: each untrusted context as `${{ context }}`
    (up to three), never the rest of the line."""
    found = untrusted_contexts(text)
    return " … ".join("${{ " + c + " }}" for c in found[:3]) if found else None


# --- pull request checkouts ---------------------------------------------------------------------

PRIVILEGED_TRIGGERS = ("pull_request_target", "workflow_run")
# What names the pull request's (or the triggering run's) own code rather than the base.
# Matched on the lowercased text: expressions ignore case.
PR_HEAD_MARKERS = ("github.event.pull_request.head.", "github.head_ref",
                   "github.event.workflow_run.head_", "github.event.workflow_run.pull_requests",
                   "github.event.pull_request.merge_commit_sha", "refs/pull/")
GH_PR_CHECKOUT_RE = re.compile(r"(?<![\w\-])gh[ \t]++pr[ \t]++checkout(?![\w\-])")
# A pull request refspec however its number is written (`pull/$PR/head`, `pull/${N}/merge`).
PULL_REFSPEC_RE = re.compile(r"(?<![\w\-/])pull/[^\s/]{1,100}/(?:head|merge)(?![\w\-])")
GIT_GET_WORDS = ("checkout", "fetch", "pull", "switch")


def names_pr_head(text: str) -> bool:
    low = text.lower()
    return any(m in low for m in PR_HEAD_MARKERS)


GIT_VERB_RE = re.compile(r"(?<![\w\-/])(" + "|".join(GIT_GET_WORDS) + r")(?![\w\-/])")


def pr_checkout_fragment(text: str) -> str | None:
    """Whether a `run:` fetches or checks out the pull request's code, as what a report shows
    for it (`gh pr checkout …`, `git fetch … refs/pull/…`); None when it does not."""
    low = text.lower()
    if GH_PR_CHECKOUT_RE.search(low):
        return "gh pr checkout …"
    verb = GIT_VERB_RE.search(low) if "git " in low else None
    git = f"git {verb.group(1)} … " if verb else ("git … " if "git " in low else "… ")
    if "refs/pull/" in low:
        return git + "refs/pull/…"
    if "pull/${{" in low:
        return git + "pull/${{ … }}/…"
    if "git " not in low or not any(w in low for w in GIT_GET_WORDS):
        return None
    marker = next((m for m in PR_HEAD_MARKERS if m in low), None)
    if marker:
        return git + marker.rstrip("._") + "…"
    refspec = PULL_REFSPEC_RE.search(low)
    if refspec:
        return git + "pull/…/" + refspec.group(0).rsplit("/", 1)[1]
    return None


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
    r"[ \t]*+(sudo(?:[ \t]++-[^\s|]++)*+[ \t]++)?(?:env[ \t]++)?(?:/usr)?(?:/bin/)?"
    r"((?:ba|z|da|k|a)?sh)(?![\w.\-])")
SUBST_RE = re.compile(
    r"(?<![\w.\-])((?:ba|z|da|k)?sh)[ \t]++(-c[ \t]++)?[\"']?(<\(|\$\()[ \t]*+"
    r"(curl|wget)(?![\w.\-])")
# A download URL's scheme and authority, up to the first character that cannot be part of a
# plain host. Only a plain host (and port) is shown: an authority with userinfo, a variable or
# anything else is not, nor any other scheme's (`x://value` in a header is not a host).
URL_RE = re.compile(r"(?<![\w+.\-])(https?|ftps?)://([^\s/?#\"'()<>|;&`]{0,300})",
                    re.IGNORECASE)
HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.\-]{0,252})(?::[0-9]{1,5})?", re.IGNORECASE)
QUOTES = "\"'"
# What the shell splits words on (UNVAR-168). A no-break space or other Unicode space is part of
# the word, so a password holding one stays in the URL's word with its `@`.
SHELL_SPACE = " \t\n"


def _shell_word(text: str, pos: int) -> tuple[int, int, str | None, bool]:
    """The span of the whitespace-delimited word holding `pos`, quotes joining it as the shell
    does (`"a b"` is one word; `|`, `;`, `&` and parentheses do not split it), the quote open
    at `pos`, and whether the word reaches the end of `text` inside a quote or on a trailing
    backslash (so the shell's word runs on past it). One pass over `text`."""
    start, quote, i, n = 0, None, 0, len(text)
    seen, at_pos = False, None
    while i < n:
        if not seen and i >= pos:
            seen, at_pos = True, quote
        c = text[i]
        if quote is None:
            if c in SHELL_SPACE:
                if i >= pos:
                    return start, i, at_pos, False
                start = i + 1
            elif c == "\\":
                i += 2
                continue
            elif c in QUOTES:
                quote = c
        elif c == quote:
            quote = None
        elif quote == '"' and c == "\\":
            i += 2
            continue
        i += 1
    # a quote still open, or a trailing backslash that continues the line
    return start, n, at_pos if seen else quote, quote is not None or i > n


def _url_host(text: str, pos: int = 0, endpos: int | None = None) -> str:
    """The first URL in `text[pos:endpos]` as `scheme://host/…`, its host `…` unless it is a
    plain host and port, then a bare `…` when there is no URL. Never a path, query, user or
    password.

    The host is shown only when its authority ends at `/`, `?`, `#`, an unquoted space or tab,
    the quote the URL was opened in, or the end of a line no quote is still open on, and no `@`
    appears anywhere in the URL's whole word, which must not reach the end of the line inside a
    quote (the shell's word runs on to the next line, where an `@` may follow), read before any
    pipe split. Any other end (`;`, `&`, `|`, a parenthesis, a backtick, another quote, a
    no-break or other Unicode space) may cut a password short (`"https://u:pw;rest@host"`), and
    an `@` after it would leave its first part passing for a host. Nor is a host shown when an
    `@` follows anywhere on the rest of the line: a space in an unquoted password (`https://u:12
    34@host`), or a space or quote after a `/`, `?` or `#` in one (`https://u:12/x 34@host`),
    ends the shell's word, and the first part would pass for a host and port (UNVAR-168)."""
    m = URL_RE.search(text, pos, len(text) if endpos is None else endpos)
    if m is None:
        return "…"
    hidden = f"{m.group(1).lower()}://…"
    word_start, word_end, quote, runs_on = _shell_word(text, m.start())
    if runs_on or "@" in text[word_start:word_end] or not HOST_RE.fullmatch(m.group(2)):
        return hidden
    stop = m.end()
    nxt = text[stop] if stop < len(text) else ""
    if "@" in text[stop:]:
        return hidden
    if nxt in ("/", "?", "#"):
        return f"{m.group(1).lower()}://{m.group(2)}/…"
    if (nxt == "" or nxt in SHELL_SPACE) and quote is None or (quote and nxt == quote):
        return f"{m.group(1).lower()}://{m.group(2)}"
    return hidden


def shell_pipe(line: str) -> str | None:
    """Whether a script line runs what curl or wget downloads (`curl ... | sh`, also through
    `sudo` or another pipe stage, `bash <(curl ...)` or `sh -c "$(curl ...)"`), as what a
    report shows for it (`curl https://host/… | sh`); None when it does not. Options,
    headers, variables, users, paths and queries are never shown."""
    if "curl" not in line and "wget" not in line:
        return None
    m = SUBST_RE.search(line)
    if m:
        url = _url_host(line, m.end())
        c = "-c " if m.group(2) else ""
        return f"{m.group(1)} {c}{m.group(3)}{m.group(4)} {url})"
    # Each pipe stage as a span of the line, so the URL is judged against the whole line.
    pipes = list(PIPE_RE.finditer(line))
    stages = zip([0] + [p.end() for p in pipes], [p.start() for p in pipes] + [len(line)],
                 strict=True)
    fetched: re.Match[str] | None = None
    fetch_end = 0
    for i, (start, end) in enumerate(stages):
        if i and fetched:
            shell = SHELL_START_RE.match(line, start, end)
            if shell:
                sudo = "sudo " if shell.group(1) else ""
                return (f"{fetched.group(0)} {_url_host(line, fetched.end(), fetch_end)} | "
                        f"{sudo}{shell.group(2)}")
        if fetched is None:
            fetched = FETCH_RE.search(line, start, end)
            fetch_end = end
    return None
