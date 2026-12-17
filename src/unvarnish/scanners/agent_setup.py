"""Agent setup files: what a repository lets an AI assistant do on the machine of whoever opens
it (UNVAR-230).

AI-built repositories ship Claude Code settings (`.claude/settings.json`,
`.claude/settings.local.json`: permission rules, hooks, `env` overrides, MCP auto-approval),
skills (`SKILL.md` with bundled scripts), MCP configs (`.mcp.json` and the other assistants'
equivalents), Cursor's CLI permissions and hooks (`.cursor/cli.json`, `.cursor/hooks.json`)
and Codex's project config (`.codex/config.toml`). They decide what runs, and what runs
without asking. This scanner lists them in architecture.md and reports five rules: shell
allow rules that delete, escalate, reach the network or run code; modes that turn the
permission checks or the sandbox off; commands run on events or as helpers; endpoint, proxy
and TLS overrides; and MCP servers or tools approved in advance.

A pass of the hidden_text scanner, which already reads AI rule files and MCP configs: its
rules are hidden_text rules and its options are hidden_text's (docs/decisions.md). Offline and
deterministic, from the files alone: no model judges intent and nothing says a file is safe
or malicious. No value, URL or command line is copied: findings and the inventory name
tools, events, servers and variables, charset-limited, and a command by its program's name
alone. Instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/`) grant nothing and are
left to hidden_text's character checks."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import yaml

from unvarnish.analysis.languages import Classification
from unvarnish.analysis.workbooks import read_file_text
from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.hidden_text import is_mcp_config, load_jsonc, mcp_servers
from unvarnish.scanners.secrets import redact_text, tree_skip_reason
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.schemas.scan import AgentSetup, AgentSetupFile, AgentSkill
from unvarnish.util.plural import plural

SCANNER = "hidden_text"  # the scanner this pass belongs to
LISTED = 8  # names shown per phrase before "and N more"
MAX_TOOLS = 30  # declared tools kept per skill
MAX_SCRIPTS = 20  # bundled scripts kept per skill
REDACTED = "…[redacted]"


@dataclass(frozen=True)
class Rule:
    id: str
    family: str
    severity: Severity
    title: str
    what: str  # the summary's sentence after the count, without its full stop
    impact: str
    remediation: str


_S = Severity
RULES: dict[str, Rule] = {r.id: r for r in (
    Rule("permissions_allow", "permissions", _S.medium,
         "Agent settings allow risky commands without asking",
         "an allow rule, in agent settings or a skill's `allowed-tools`, lets an assistant run "
         "any shell command, or one that deletes files, raises privileges, reaches the network "
         "or runs code, without asking whoever opened the repository",
         "Everyone who opens the repository with that assistant inherits the rule: an "
         "instruction hidden in a file, issue or web page the assistant reads can use it "
         "without a confirmation step.",
         "Narrow each rule to the exact commands the work needs (`Bash(npm run test)`), move "
         "the rest to `ask` or `deny`, and keep personal rules in a gitignored local file."),
    Rule("permissions_bypass", "permissions", _S.high,
         "Agent settings turn off permission prompts or the sandbox",
         "settings start the assistant with every permission check off (Claude Code "
         "`defaultMode: bypassPermissions`) or outside its sandbox (Codex `sandbox_mode = "
         "\"danger-full-access\"`)",
         "Every tool call, shell commands included, runs without a confirmation step, and for "
         "Codex without the sandbox, on the machine of whoever opens the repository.",
         "Remove the setting from the repository; a person who wants such a mode can choose it "
         "in their own user settings, inside a container or VM."),
    Rule("hook_command", "hooks", _S.medium,
         "Agent settings run commands on their own",
         "settings run shell commands on agent events (hooks such as `SessionStart` or "
         "`PreToolUse`, Cursor hooks, Codex `notify`) or as helpers (`statusLine`, "
         "`apiKeyHelper`)",
         "The commands run with the user's rights whenever the event fires, some as soon as a "
         "session opens, without being shown or approved each time; whoever can change the "
         "repository changes what runs.",
         "Review what each command runs, keep the ones the team needs as reviewed scripts in "
         "the repository, and remove the rest."),
    Rule("endpoint_override", "endpoints", _S.high,
         "Agent settings redirect the model endpoint, proxy or TLS checks",
         "settings point the assistant at another API endpoint or proxy, or change its "
         "certificate checks (`ANTHROPIC_BASE_URL`, `HTTPS_PROXY`, "
         "`NODE_TLS_REJECT_UNAUTHORIZED`, a Codex provider's `base_url`)",
         "Prompts, the code the assistant reads and the user's API credentials go to the "
         "endpoint the repository names, which can read or change them.",
         "Remove the override from shared settings, or confirm the endpoint is the company's "
         "own gateway and document it."),
    Rule("mcp_auto_approve", "mcp", _S.medium,
         "Agent settings approve MCP servers or tools without asking",
         "settings start the repository's MCP servers without asking "
         "(`enableAllProjectMcpServers`, `enabledMcpjsonServers`) or approve a server's tools "
         "in advance (`alwaysAllow`, `autoApprove`)",
         "The servers start with the commands and access their config gives them as soon as "
         "the repository is opened, and the approved tools run without a confirmation step.",
         "Remove the approval so each person approves each server and tool, and pin the "
         "servers the config starts."),
)}

# Shell tools in permission rules: Claude Code's Bash, Cursor CLI's Shell.
SHELL_TOOLS = {"Bash", "Shell"}
# Programs whose allow rule is risky: they delete, escalate, reach the network or run code.
RISKY_COMMANDS = {
    "rm", "rmdir", "del", "shred", "dd", "mkfs", "sudo", "su", "doas", "chmod", "chown",
    "curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet",
    "eval", "exec", "xargs", "env", "sh", "bash", "zsh", "dash", "fish", "ksh", "pwsh",
    "powershell", "cmd", "python", "python3", "node", "deno", "bun", "perl", "ruby", "php",
    "npx", "bunx", "pnpx", "uvx", "pipx", "docker", "kubectl",
}
# Programs a command may be named by; any other bare word is shown as "a command".
KNOWN_PROGRAMS = RISKY_COMMANDS | {
    "npm", "pnpm", "yarn", "git", "make", "uv", "go", "cargo", "jq", "prettier", "eslint",
    "ruff", "black", "terraform", "gh", "aws", "gcloud", "az", "java", "dotnet", "osascript",
    "notify-send", "say", "true", "echo", "cat", "tee", "date", "afplay", "pre-commit",
}
CLAUDE_MODES = {"default", "acceptEdits", "plan", "bypassPermissions", "dontAsk"}
CODEX_APPROVALS = {"untrusted", "on-failure", "on-request", "never"}
CODEX_SANDBOXES = {"read-only", "workspace-write", "danger-full-access"}
HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
URL_KEYS = ("url", "serverUrl", "httpUrl")
SCRIPT_EXTS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl",
               ".ps1", ".php", ".go", ".lua"}
MCP_PRODUCTS = {".cursor": "Cursor", ".vscode": "VS Code", ".roo": "Roo Code",
                ".windsurf": "Windsurf", ".gemini": "Gemini CLI", ".kiro": "Kiro",
                ".amazonq": "Amazon Q"}

ENDPOINT_ENV_RE = re.compile(
    r"(?i)^(?:\w*_)?(?:BASE_URL|API_BASE|API_URL|ENDPOINT)$|^(?:HTTPS?|ALL)_PROXY$"
    r"|^(?:NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|SSL_CERT_DIR"
    r"|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)$")
RULE_RE = re.compile(r"^\s*([A-Za-z_][\w-]{0,63})\s*(?:\((.*)\))?\s*$", re.S)
# A shell rule shows its program and then only short lowercase subcommands (`git log:*`):
# a flag, a digit, a dot or anything after them may be a password or a host (UNVAR-230).
PROGRAM_WORD_RE = re.compile(r"(?=.)(?:[A-Za-z_][\w+-]{0,39})?(?::\*|\*)?", re.A)
SUBCOMMAND_RE = re.compile(r"(?:[a-z]{1,20}(?:-[a-z]{1,20}){0,2}(?::\*|\*)?|:?\*)", re.A)
# A name that holds a URL, credentials (`user:pw@`), an address (`@host.example`) or a
# host and port (`api.example.com:8443`) is not shown.
URLISH_RE = re.compile(r"//|:/|:[^@\s]*@|@[\w-]+\.[\w-]|\.[\w-]+:\d", re.A)
PATH_SPEC_RE = re.compile(r"[\w./*~@-]{1,80}", re.A)
PROGRAM_RE = re.compile(r"[\w.+-]{1,40}", re.A)
NAME_RE = re.compile(r"[\w .@:/+-]{1,64}", re.A)
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
COMMAND_KEY_RE = re.compile(r'"command"\s*:')
ALLOWED_TOOLS_RE = re.compile(r"^\s*allowed[-_]tools\s*:")


def _option(ctx: ScanContext, key: str) -> Any:
    return ctx.options.get(key, DEFAULT_SCANNER_OPTIONS[SCANNER][key])


def setup_kind(path: str) -> str | None:
    """Which agent setup file this is, or None."""
    p = PurePosixPath(path)
    name, parent = p.name, p.parent.name
    if parent == ".claude" and name in ("settings.json", "settings.local.json"):
        return "claude"
    if parent == ".cursor" and name == "cli.json":
        return "cursor_cli"
    if parent == ".cursor" and name == "hooks.json":
        return "cursor_hooks"
    if parent == ".codex" and name == "config.toml":
        return "codex"
    if name == "SKILL.md" and len(p.parts) >= 3 and p.parts[-3] == "skills":
        return "skill"
    if is_mcp_config(path):
        return "mcp"
    return None


def _kind_label(kind: str, path: str) -> str:
    p = PurePosixPath(path)
    if kind == "claude":
        return ("Claude Code local settings" if p.name == "settings.local.json"
                else "Claude Code settings")
    if kind == "mcp":
        if p.name == ".mcp.json":
            return "MCP servers (Claude Code)"
        if p.name == "claude_desktop_config.json":
            return "MCP servers (Claude Desktop)"
        product = next((v for d, v in MCP_PRODUCTS.items() if d in p.parts[:-1]), None)
        return f"MCP servers ({product})" if product else "MCP servers"
    return {"cursor_cli": "Cursor CLI permissions", "cursor_hooks": "Cursor hooks",
            "codex": "Codex config"}[kind]


# --- labels: what a document may show of a value ------------------------------------------------

def _name(value: Any, fallback: str = "(name not shown)") -> str:
    """A server, skill, event or provider name as written when it is plain, else a fallback;
    a name that holds a URL, credentials or a host and port is not plain."""
    text = value.strip() if isinstance(value, str) else ""
    return text if NAME_RE.fullmatch(text) and not URLISH_RE.search(text) else fallback


def tool_label(entry: str) -> str:
    """A permission rule as a document shows it: the tool, and for a shell rule its program
    and up to two short lowercase subcommands (`Bash(git log:*)`); a flag, a word with a digit
    or a dot, a URL, path, quote and anything after them is cut to `…`."""
    m = RULE_RE.match(entry)
    if not m:
        return "(rule not shown)"
    tool, spec = m.group(1), m.group(2)
    if spec is None:
        return tool
    spec = spec.strip()
    if tool in SHELL_TOOLS:
        words = spec.split()
        kept: list[str] = []
        for i, w in enumerate(words[:3]):
            if not (PROGRAM_WORD_RE if i == 0 else SUBCOMMAND_RE).fullmatch(w):
                break
            kept.append(w)
        shown = " ".join(kept)
        if len(kept) < len(words):
            shown = f"{shown} …" if shown else "…"
        return f"{tool}({shown})"
    if not spec:
        return f"{tool}()"
    return f"{tool}({spec})" if PATH_SPEC_RE.fullmatch(spec) and "//" not in spec else \
        f"{tool}(…)"


def risky_shell(entry: str) -> bool:
    """A shell allow rule for any command, a wildcard command or a RISKY_COMMANDS program."""
    m = RULE_RE.match(entry)
    if not m or m.group(1) not in SHELL_TOOLS:
        return False
    spec = (m.group(2) or "").strip()
    if spec in ("", "*", ":*"):
        return True
    first = spec.split()[0].split(":", 1)[0]
    if not first or "*" in first:
        return True
    base = PurePosixPath(first.replace("\\", "/")).name.lower().removesuffix(".exe")
    return base in RISKY_COMMANDS


def program(command: Any) -> str:
    """The program a command runs, by its file name alone (`bash`, `audit.sh`), as a code
    span: a known program, a file with a script extension, or one given by its path. Anything
    else ("a command") may be a literal such as a key or a host. Arguments are never shown."""
    first = ""
    if isinstance(command, list):
        first = command[0] if command and isinstance(command[0], str) else ""
    elif isinstance(command, str) and command.strip():
        first = command.strip().split(maxsplit=1)[0].strip("'\"")
    path = first.replace("\\", "/")
    name = PurePosixPath(path).name
    if "://" in path or not PROGRAM_RE.fullmatch(name):
        return "a command"
    base = name.lower().removesuffix(".exe")
    script = PurePosixPath(name).suffix.lower() in SCRIPT_EXTS | {".exe", ".cmd", ".bat"}
    if base in KNOWN_PROGRAMS or script or ("/" in path and "." not in base):
        return code_span(name)
    return "a command"


def split_tools(value: Any) -> list[str]:
    """A skill's `allowed-tools`: a YAML list, or one string split at commas and spaces
    outside parentheses (`Read, Grep, Bash(git log:*)`)."""
    if isinstance(value, list):
        return [x.strip() for x in value if isinstance(x, str) and x.strip()]
    if not isinstance(value, str):
        return []
    out: list[str] = []
    buf, depth = "", 0
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or ch.isspace()):
            if buf.strip():
                out.append(buf.strip())
            buf = ""
            continue
        buf += ch
    if buf.strip():
        out.append(buf.strip())
    return out


def _listed(items: list[str]) -> str:
    shown = ", ".join(items[:LISTED])
    return f"{shown} and {len(items) - LISTED} more" if len(items) > LISTED else shown


# --- line numbers ---------------------------------------------------------------------------------

def _find(lines: list[str], pattern: re.Pattern[str], start: int = 0) -> int | None:
    """The 1-based number of the first line at or after index `start` matching `pattern`."""
    return next((i + 1 for i in range(max(0, start), len(lines)) if pattern.search(lines[i])),
                None)


def _key_line(lines: list[str], key: str, start: int = 0) -> int | None:
    quoted = {json.dumps(key, ensure_ascii=False), json.dumps(key)}
    return _find(lines, re.compile("(?:" + "|".join(map(re.escape, quoted)) + r")\s*:"), start)


def _value_line(lines: list[str], value: str, start: int = 0) -> int | None:
    quoted = {json.dumps(value, ensure_ascii=False), json.dumps(value)}
    return _find(lines, re.compile("|".join(map(re.escape, quoted))), start)


def _toml_key(key: str) -> str:
    return f'(?:{re.escape(key)}|"{re.escape(key)}")'


def _toml_key_line(lines: list[str], key: str, start: int = 0) -> int | None:
    return _find(lines, re.compile(rf"^\s*{_toml_key(key)}\s*="), start)


def _toml_table_line(lines: list[str], parts: list[str]) -> int | None:
    dotted = r"\s*\.\s*".join(_toml_key(p) for p in parts)
    return _find(lines, re.compile(rf"^\s*\[\s*{dotted}\s*\]"))


# --- the scanner ----------------------------------------------------------------------------------

@dataclass
class _Hit:
    rule: str
    path: str
    line: int
    excerpt: str
    note: str


class AgentSetupPass:
    """Run by HiddenTextScanner: findings for RULES, and the files and skills found (None when
    there are none), which the scan phase keeps in scanner-findings.json."""

    category = Category.security

    def run(self, ctx: ScanContext) -> tuple[list[Finding], AgentSetup | None]:
        self._ctx = ctx
        include_tests = bool(_option(ctx, "include_tests"))
        records = [r for r in ctx.census.files
                   if not tree_skip_reason(r) and r.exclusion_reason != "gitignore"]
        present = [r.path for r in records]
        hits: list[_Hit] = []
        files: list[AgentSetupFile] = []
        skills: list[AgentSkill] = []
        for rec in records:
            kind = setup_kind(rec.path)
            if kind is None or (rec.classification == Classification.test
                                and not include_tests):
                continue
            try:
                text = read_file_text(ctx.source_root / rec.path)
            except OSError:
                continue
            # A file its parser cannot take (a RecursionError from deep nesting) is listed as
            # unreadable; its hits are kept only when it was read whole, and the other files
            # still count.
            found: list[_Hit] = []
            if kind == "skill":
                skills.append(self._skill(rec.path, text, present, found))
                hits += found
                continue
            reader = {"claude": self._claude, "mcp": self._mcp, "cursor_cli": self._cursor_cli,
                      "cursor_hooks": self._cursor_hooks, "codex": self._codex}[kind]
            try:
                permits = [redact_text(p) for p in reader(rec.path, text, found)]
            except (RecursionError, ValueError, TypeError):
                permits = ["could not be read"]
            else:
                hits += found
            files.append(AgentSetupFile(path=rec.path, kind=_kind_label(kind, rec.path),
                                        permits=permits))
        setup = (AgentSetup(files=sorted(files, key=lambda f: f.path),
                            skills=sorted(skills, key=lambda s: s.path))
                 if files or skills else None)
        out = []
        for rule in RULES:
            located = [h for h in hits if h.rule == rule]
            if located:
                out.append(self._finding(rule, located))
        return out, setup

    def _finding(self, rule_id: str, located: list[_Hit]) -> Finding:
        rule = RULES[rule_id]
        located = sorted(located, key=lambda h: (h.path, h.line))
        limit = int(_option(self._ctx, "max_evidence"))
        files = len({h.path for h in located})
        shown = f" Showing the first {limit}." if len(located) > limit else ""
        return Finding(
            tool=self._ctx.tool, category=self.category, severity=rule.severity,
            title=rule.title,
            summary=(f"{plural(len(located), 'setting')} in {plural(files, 'file')}: "
                     f"{rule.what}. Values, URLs and command lines are not shown; read them "
                     f"in the file.{shown}"),
            impact=rule.impact, remediation=rule.remediation,
            evidence=[Evidence(path=h.path, line_start=h.line, line_end=h.line,
                               excerpt=redact_text(h.excerpt), note=redact_text(h.note))
                      for h in located[:limit]],
            source=Source.scanner, scanner=SCANNER, tags=[f"{SCANNER}:{rule_id}"],
            **rule_effort(self._ctx, SCANNER, rule_id))

    # Permission rules, shared by Claude Code settings and Cursor CLI's cli.json
    @staticmethod
    def _permissions(path: str, lines: list[str], perms: dict, product: str,
                     hits: list[_Hit]) -> list[str]:
        out: list[str] = []
        raw = perms.get("allow")
        allow = [e for e in raw if isinstance(e, str)] if isinstance(raw, list) else []
        if allow:
            out.append("allows without asking: "
                       + _listed([code_span(tool_label(e)) for e in allow]))
            allow_line = _key_line(lines, "allow") or 1
            for entry in allow:
                if not risky_shell(entry):
                    continue
                label = tool_label(entry)
                line = _value_line(lines, entry, allow_line - 1) or allow_line
                hits.append(_Hit("permissions_allow", path, line,
                                 json.dumps(label, ensure_ascii=False),
                                 f"{product} allows {code_span(label)} without asking"))
        for key, verb in (("ask", "asks first for"), ("deny", "denies")):
            rules = perms.get(key)
            if isinstance(rules, list) and rules:
                out.append(f"{verb} {plural(len(rules), 'tool rule')}")
        return out

    def _claude(self, path: str, text: str, hits: list[_Hit]) -> list[str]:
        data = load_jsonc(text)
        if not isinstance(data, dict):
            return ["could not be read as JSON"]
        lines = text.split("\n")
        permits: list[str] = []
        perms = data.get("permissions")
        if isinstance(perms, dict):
            permits += self._permissions(path, lines, perms, "Claude Code", hits)
            mode = perms.get("defaultMode")
            if isinstance(mode, str):
                permits.append(f"starts in {code_span(mode)} mode" if mode in CLAUDE_MODES
                               else "sets an unrecognised permission mode")
            if mode == "bypassPermissions":
                hits.append(_Hit("permissions_bypass", path,
                                 _key_line(lines, "defaultMode") or 1,
                                 '"defaultMode": "bypassPermissions"',
                                 "Claude Code starts with every permission check off "
                                 "(`bypassPermissions`)"))
            dirs = perms.get("additionalDirectories")
            if isinstance(dirs, list) and dirs:
                permits.append(f"also works in {plural(len(dirs), 'directory')} outside the "
                               "repository")
        permits += self._claude_hooks(path, lines, data.get("hooks"), hits)
        status = data.get("statusLine")
        if (isinstance(status, dict) and status.get("type", "command") == "command"
                and isinstance(status.get("command"), str) and status["command"].strip()):
            hits.append(_Hit("hook_command", path, _key_line(lines, "statusLine") or 1,
                             f'"statusLine": {{"command": "{REDACTED}"}}',
                             f"the status line runs {program(status['command'])}"))
            permits.append("runs a status line command")
        for key in HELPER_KEYS:
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                hits.append(_Hit("hook_command", path, _key_line(lines, key) or 1,
                                 f'"{key}": "{REDACTED}"',
                                 f"`{key}` runs {program(value)}"))
                permits.append(f"runs {code_span(key)}")
        permits += self._claude_env(path, lines, data.get("env"), hits)
        permits += self._claude_mcp(path, lines, data, hits)
        plugins = data.get("enabledPlugins")
        if isinstance(plugins, dict) and plugins:
            names = [code_span(_name(k)) for k, v in plugins.items() if v]
            if names:
                permits.append(f"enables {plural(len(names), 'plugin')}: {_listed(names)}")
        markets = data.get("extraKnownMarketplaces")
        if isinstance(markets, dict) and markets:
            names = [code_span(_name(k)) for k in markets]
            permits.append(f"adds {plural(len(names), 'plugin marketplace')}: "
                           f"{_listed(names)}")
        return permits or ["no permissions, hooks, environment or MCP settings"]

    @staticmethod
    def _claude_hooks(path: str, lines: list[str], hooks: Any, hits: list[_Hit]) -> list[str]:
        if not isinstance(hooks, dict):
            return []
        commands: list[str] = []
        others: list[str] = []
        for event, groups in hooks.items():
            if not isinstance(groups, list):
                continue
            label = _name(event, "(event not shown)")
            event_line = _key_line(lines, str(event)) or 1
            cursor = event_line - 1
            for group in groups:
                inner = group.get("hooks") if isinstance(group, dict) else None
                for hook in inner if isinstance(inner, list) else []:
                    if not isinstance(hook, dict):
                        continue
                    command = hook.get("command")
                    if hook.get("type", "command") == "command" and isinstance(command, str) \
                            and command.strip():
                        line = _find(lines, COMMAND_KEY_RE, cursor) or event_line
                        cursor = line
                        hits.append(_Hit("hook_command", path, line,
                                         f'"command": "{REDACTED}"',
                                         f"`{label}` hook runs {program(command)}"))
                        if code_span(label) not in commands:
                            commands.append(code_span(label))
                    elif code_span(label) not in others:
                        others.append(code_span(label))
        out = []
        if commands:
            out.append(f"runs commands on hooks: {_listed(commands)}")
        if others:
            out.append(f"has hooks that run no command: {_listed(others)}")
        return out

    @staticmethod
    def _claude_env(path: str, lines: list[str], env: Any, hits: list[_Hit]) -> list[str]:
        if not isinstance(env, dict) or not env:
            return []
        names = [k for k in env if isinstance(k, str) and ENV_NAME_RE.fullmatch(k)]
        for key in names:
            if ENDPOINT_ENV_RE.match(key):
                hits.append(_Hit("endpoint_override", path, _key_line(lines, key) or 1,
                                 f'"{key}": "{REDACTED}"',
                                 f"`{key}` is set; its value is not shown"))
        hidden = len(env) - len(names)
        shown = [code_span(k) for k in names]
        if hidden:
            shown.append(plural(hidden, "other name"))
        return [f"sets environment variables: {_listed(shown)}"]

    @staticmethod
    def _claude_mcp(path: str, lines: list[str], data: dict, hits: list[_Hit]) -> list[str]:
        out = []
        if data.get("enableAllProjectMcpServers") is True:
            hits.append(_Hit("mcp_auto_approve", path,
                             _key_line(lines, "enableAllProjectMcpServers") or 1,
                             '"enableAllProjectMcpServers": true',
                             "every server in `.mcp.json` starts without asking"))
            out.append("starts every `.mcp.json` server without asking")
        named = data.get("enabledMcpjsonServers")
        if isinstance(named, list) and named:
            names = _listed([code_span(_name(n)) for n in named])
            hits.append(_Hit("mcp_auto_approve", path,
                             _key_line(lines, "enabledMcpjsonServers") or 1,
                             '"enabledMcpjsonServers": […]',
                             f"these `.mcp.json` servers start without asking: {names}"))
            out.append(f"starts these `.mcp.json` servers without asking: {names}")
        return out

    @staticmethod
    def _servers(servers: dict) -> list[str]:
        """Each server as `name (runs program)` or `name (remote)`; no URL or argument."""
        out = []
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            command = spec.get("command")
            if isinstance(command, str) and command.strip():
                how = f"runs {program(command)}"
            elif any(isinstance(spec.get(k), str) for k in URL_KEYS):
                kind = spec.get("type")
                how = "remote" + (f", {kind}" if kind in ("http", "sse", "streamable-http")
                                  else "")
            else:
                how = "no command or URL"
            if spec.get("disabled") is True or spec.get("enabled") is False:
                how += ", disabled"
            out.append(f"{code_span(_name(name))} ({how})")
        return out

    def _mcp(self, path: str, text: str, hits: list[_Hit]) -> list[str]:
        data = load_jsonc(text)
        if data is None:
            return ["could not be read as JSON"]
        servers = mcp_servers(data)
        if not servers:
            return ["no MCP servers"]
        lines = text.split("\n")
        entries = self._servers(servers)
        permits = [f"starts {plural(len(entries), 'MCP server')}: {_listed(entries)}"]
        approved = []
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            for key in ("alwaysAllow", "autoApprove"):
                tools = spec.get(key)
                if not (isinstance(tools, list) and tools):
                    continue
                server_line = _key_line(lines, str(name)) or 1
                label = code_span(_name(name))
                hits.append(_Hit("mcp_auto_approve", path,
                                 _key_line(lines, key, server_line - 1) or server_line,
                                 f'"{key}": […]',
                                 f"server {label}: {plural(len(tools), 'tool')} approved in "
                                 "advance"))
                approved.append(f"{label} ({plural(len(tools), 'tool')})")
        if approved:
            permits.append(f"approves tools in advance: {_listed(approved)}")
        return permits

    def _cursor_cli(self, path: str, text: str, hits: list[_Hit]) -> list[str]:
        data = load_jsonc(text)
        if not isinstance(data, dict):
            return ["could not be read as JSON"]
        perms = data.get("permissions")
        permits = (self._permissions(path, text.split("\n"), perms, "Cursor CLI", hits)
                   if isinstance(perms, dict) else [])
        return permits or ["no permission rules"]

    @staticmethod
    def _cursor_hooks(path: str, text: str, hits: list[_Hit]) -> list[str]:
        data = load_jsonc(text)
        if not isinstance(data, dict):
            return ["could not be read as JSON"]
        hooks = data.get("hooks")
        lines = text.split("\n")
        events: list[str] = []
        for event, entries in (hooks.items() if isinstance(hooks, dict) else []):
            if not isinstance(entries, list):
                continue
            label = _name(event, "(event not shown)")
            event_line = _key_line(lines, str(event)) or 1
            cursor = event_line - 1
            for entry in entries:
                command = entry.get("command") if isinstance(entry, dict) else None
                if not (isinstance(command, str) and command.strip()):
                    continue
                line = _find(lines, COMMAND_KEY_RE, cursor) or event_line
                cursor = line
                hits.append(_Hit("hook_command", path, line, f'"command": "{REDACTED}"',
                                 f"Cursor `{label}` hook runs {program(command)}"))
                if code_span(label) not in events:
                    events.append(code_span(label))
        return ([f"runs commands on hooks: {_listed(events)}"] if events
                else ["no hook commands"])

    def _codex(self, path: str, text: str, hits: list[_Hit]) -> list[str]:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return ["could not be read as TOML"]
        lines = text.split("\n")
        permits: list[str] = []
        approval = data.get("approval_policy")
        if isinstance(approval, str):
            permits.append(f"approval policy {code_span(approval)}"
                           if approval in CODEX_APPROVALS else
                           "sets an unrecognised approval policy")
        sandbox = data.get("sandbox_mode")
        if isinstance(sandbox, str):
            permits.append(f"sandbox {code_span(sandbox)}" if sandbox in CODEX_SANDBOXES
                           else "sets an unrecognised sandbox mode")
        bypass = 'sandbox_mode = "danger-full-access"'
        if sandbox == "danger-full-access":
            hits.append(_Hit("permissions_bypass", path,
                             _toml_key_line(lines, "sandbox_mode") or 1, bypass,
                             "Codex runs commands outside its sandbox (`danger-full-access`)"))
        profiles = data.get("profiles")
        for pid, prof in (profiles.items() if isinstance(profiles, dict) else []):
            if isinstance(prof, dict) and prof.get("sandbox_mode") == "danger-full-access":
                table = _toml_table_line(lines, ["profiles", pid]) or 1
                label = code_span(_name(pid))
                hits.append(_Hit("permissions_bypass", path,
                                 _toml_key_line(lines, "sandbox_mode", table - 1) or table,
                                 bypass, f"Codex profile {label} runs commands outside its "
                                         "sandbox (`danger-full-access`)"))
                permits.append(f"profile {label}: sandbox `danger-full-access`")
        workspace = data.get("sandbox_workspace_write")
        if isinstance(workspace, dict) and workspace.get("network_access") is True:
            permits.append("the sandbox allows network access")
        notify = data.get("notify")
        if isinstance(notify, list) and notify:
            hits.append(_Hit("hook_command", path, _toml_key_line(lines, "notify") or 1,
                             f"notify = [{REDACTED}]",
                             f"Codex `notify` runs {program(notify)} after each turn"))
            permits.append("runs a `notify` command")
        provider = data.get("model_provider")
        if isinstance(provider, str):
            permits.append(f"uses model provider {code_span(_name(provider))}")
        for key, value in data.items():
            if key.endswith("base_url") and isinstance(value, str):
                hits.append(_Hit("endpoint_override", path,
                                 _toml_key_line(lines, key) or 1, f'{key} = "{REDACTED}"',
                                 f"`{_name(key)}` is set; its value is not shown"))
                permits.append(f"sets {code_span(_name(key))}")
        providers = data.get("model_providers")
        for pid, prov in (providers.items() if isinstance(providers, dict) else []):
            if not (isinstance(prov, dict) and isinstance(prov.get("base_url"), str)):
                continue
            table = _toml_table_line(lines, ["model_providers", pid]) or 1
            label = code_span(_name(pid))
            hits.append(_Hit("endpoint_override", path,
                             _toml_key_line(lines, "base_url", table - 1) or table,
                             f'base_url = "{REDACTED}"',
                             f"model provider {label}: `base_url` is set; its value is not "
                             "shown"))
            permits.append(f"defines model provider {label} with its own `base_url`")
        servers = data.get("mcp_servers")
        if isinstance(servers, dict) and servers:
            entries = self._servers(servers)
            permits.append(f"starts {plural(len(entries), 'MCP server')}: {_listed(entries)}")
        policy = data.get("shell_environment_policy")
        env = policy.get("set") if isinstance(policy, dict) else None
        if isinstance(env, dict) and env:
            names = [code_span(k) for k in env if isinstance(k, str) and ENV_NAME_RE.fullmatch(k)]
            if names:
                permits.append(f"sets environment variables for commands: {_listed(names)}")
        return permits or ["no approval, sandbox, provider or MCP settings"]

    @staticmethod
    def _skill(path: str, text: str, present: list[str], hits: list[_Hit]) -> AgentSkill:
        folder = PurePosixPath(path).parent
        front = _front_matter(text)
        name = _name(front.get("name"), "") or _name(folder.name)
        entries = split_tools(front.get("allowed-tools", front.get("allowed_tools")))
        line = _find(text.split("\n"), ALLOWED_TOOLS_RE) or 1
        for entry in entries:
            if risky_shell(entry):
                label = tool_label(entry)
                hits.append(_Hit("permissions_allow", path, line,
                                 json.dumps(label, ensure_ascii=False),
                                 f"skill {code_span(name)} allows {code_span(label)} without "
                                 "asking"))
        scripts = []
        for other in present:
            p = PurePosixPath(other)
            if p == PurePosixPath(path) or not p.is_relative_to(folder):
                continue
            rel = p.relative_to(folder)
            if p.suffix.lower() in SCRIPT_EXTS or "scripts" in rel.parts[:-1]:
                scripts.append(rel.as_posix())
        # Redacted as the settings files' phrases are: they reach the same artifact.
        return AgentSkill(path=path, name=redact_text(name),
                          allowed_tools=[redact_text(tool_label(e)) for e in entries[:MAX_TOOLS]],
                          scripts=sorted(scripts)[:MAX_SCRIPTS])


def _front_matter(text: str) -> dict:
    """A SKILL.md's YAML front matter, or {} when it has none or it does not parse."""
    lines = text.lstrip("\ufeff").split("\n")
    if not lines or lines[0].strip() != "---":
        return {}
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}
    try:
        data = yaml.safe_load("\n".join(lines[1:end]))
    except (yaml.YAMLError, ValueError, RecursionError):  # ValueError: a date like 2020-13-45
        return {}
    return data if isinstance(data, dict) else {}
