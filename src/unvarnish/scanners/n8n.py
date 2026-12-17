"""n8n workflow exports, node by node (UNVAR-232).

Five rules over each export the inventory read as a workflow: webhooks that accept requests
without authentication, nodes that run shell commands, literal secrets in node parameters,
requests to external hosts, and AI agents that can call tools. Every finding cites the file
and the node by name. A literal secret is described by its node, parameter path and header,
never by its value. Disabled nodes are skipped, except for literal secrets, which an export
holds whether the node runs or not. Offline and deterministic."""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

from unvarnish.analysis.workflows import (
    LANGUAGE,
    Node,
    Workflow,
    WorkflowSecret,
    load_workflow,
)
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.hardcoded_infra import TLD_RE, safe_url
from unvarnish.scanners.secrets import fingerprint
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source, node_label
from unvarnish.util.plural import plural

NAME = "n8n"
WEBHOOK = "n8n-nodes-base.webhook"
COMMAND_NODES = {"n8n-nodes-base.executeCommand": "command", "n8n-nodes-base.ssh": "command"}
HTTP_NODES = {"n8n-nodes-base.httpRequest", "@n8n/n8n-nodes-langchain.toolHttpRequest"}
AGENT = "@n8n/n8n-nodes-langchain.agent"
AI_TOOL = "ai_tool"
INDEX_RE = re.compile(r"\[\d+\]")
NO_SCHEME = "scheme://"  # put before a URL without one, so its host and path are read


def _key_line(n: Node, key: str, after: str | None = None) -> int | None:
    """The line of a node's view block where `"key":` first appears, after the line holding
    `after` when given; None when it does not."""
    lines = n.source.splitlines()
    start = 0
    if after is not None:
        start = next((i + 1 for i, line in enumerate(lines) if after in line), 0)
    needle = f'"{key}":'
    return next((i + 1 for i in range(start, len(lines)) if needle in lines[i].lstrip()), None)


def _evidence(path: str, n: Node, key: str | None = None, *, after: str | None = None,
              fp: str | None = None, note: str | None = None, excerpt: bool = True
              ) -> Evidence:
    line = _key_line(n, key, after) if key else None
    if line is None:
        return Evidence(path=path, workflow_node=n.name, line_start=1, line_end=n.lines,
                        fingerprint=fp, note=note)
    return Evidence(path=path, workflow_node=n.name, line_start=line, line_end=line,
                    excerpt=n.source.splitlines()[line - 1].strip() if excerpt else None,
                    fingerprint=fp, note=note)


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _internal(host: str) -> bool:
    """Whether a host is on the organisation's own network: a private, loopback or
    link-local address, localhost, or an internal top-level domain. No host is external."""
    host = host.strip("[]").lower()
    if not host:
        return False
    if host == "localhost" or any(m.end() == len(host) for m in TLD_RE.finditer(host)):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _shown_parameter(n: Node, key: str) -> object:
    """A top-level parameter of a node as its view block shows it, redacted."""
    if n.is_code:
        return None
    try:
        params = json.loads(n.source).get("parameters")
    except ValueError:
        return None
    return params.get(key) if isinstance(params, dict) else None


def _authenticated(n: Node) -> bool:
    auth = n.parameters.get("authentication")
    return isinstance(auth, str) and auth not in ("", "none")


class N8nScanner:
    name = NAME
    category = Category.security

    def run(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for rec in ctx.census.files:
            if rec.excluded or rec.language != LANGUAGE:
                continue
            wf = load_workflow(ctx.source_root / rec.path)
            if wf is None:
                continue
            out += self._workflow(ctx, rec.path, wf)
        return out

    def _finding(self, ctx: ScanContext, rule: str, severity: Severity, title: str,
                 summary: str, impact: str, remediation: str, evidence: list[Evidence],
                 category: Category | None = None) -> Finding:
        return Finding(tool=ctx.tool, category=category or self.category, severity=severity,
                       title=title, summary=summary, impact=impact, remediation=remediation,
                       evidence=evidence, source=Source.scanner, scanner=self.name,
                       tags=[rule, "n8n"], **rule_effort(ctx, self.name, rule))

    def _workflow(self, ctx: ScanContext, path: str, wf: Workflow) -> list[Finding]:
        out: list[Finding] = []
        for n in wf.nodes:
            if not n.disabled:
                if n.type == WEBHOOK and not _authenticated(n):
                    out.append(self._webhook(ctx, path, n))
                elif n.type in COMMAND_NODES:
                    out.append(self._command(ctx, path, n))
                elif n.type in HTTP_NODES and (f := self._http(ctx, path, n)) is not None:
                    out.append(f)
                elif n.type == AGENT and (f := self._agent(ctx, path, wf, n)) is not None:
                    out.append(f)
        for s in wf.secrets:
            n = wf.node(s.node)
            if s.plausible and n is not None:
                out.append(self._secret(ctx, path, n, s))
        return out

    def _webhook(self, ctx: ScanContext, path: str, n: Node) -> Finding:
        return self._finding(
            ctx, "webhook_no_auth", Severity.high,
            "n8n webhook accepts requests without authentication",
            f"Webhook node {node_label(n.name)} in {code_span(path)} sets no authentication, "
            "so anyone who learns its URL can start the workflow.",
            "Anyone who finds or guesses the webhook path can run the workflow with data of "
            "their choosing, and every node after it acts on that data.",
            "Set the node's Authentication to header, basic or JWT auth with a credential, or "
            "check a signature in the first node before anything else runs.",
            [_evidence(path, n, "type")])

    def _command(self, ctx: ScanContext, path: str, n: Node) -> Finding:
        command = n.parameters.get("command")
        dynamic = isinstance(command, str) and command.startswith("=") and "{{" in command
        how = ("builds the command from workflow data at run time" if dynamic
               else "runs a fixed command")
        return self._finding(
            ctx, "command_execution", Severity.high if dynamic else Severity.medium,
            "n8n workflow runs shell commands",
            f"Node {node_label(n.name)} in {code_span(path)} ({code_span(n.type)}) {how} on "
            f"{'a remote host over SSH' if n.type.endswith('.ssh') else 'the n8n host'}.",
            "A command built from data that a webhook, a form or another system controls can "
            "be turned into any command, with the privileges of the n8n process or the SSH "
            "account.",
            "Replace the command with a node that does the one thing needed, or pass workflow "
            "data only as checked arguments; run n8n with the least privilege it needs.",
            [_evidence(path, n, "command")])

    def _http(self, ctx: ScanContext, path: str, n: Node) -> Finding | None:
        url = _shown_parameter(n, "url")  # as the view shows it: what it masks stays masked
        if not isinstance(url, str) or not url.strip():
            return None
        if url.startswith("=") and "{{" in url:
            where = "a URL set at run time"
            static = url[1:].split("{{", 1)[0].strip()
            if static.startswith(("http://", "https://")):
                if _internal(_host(static)):
                    return None
                where = f"{code_span(safe_url(static))}, completed at run time"
        else:
            target = url.removeprefix("=").strip()
            if "://" not in target:  # no scheme: read and shown as if it had one
                if _internal(_host(f"{NO_SCHEME}{target}")):
                    return None
                where = code_span(safe_url(f"{NO_SCHEME}{target}").removeprefix(NO_SCHEME))
            else:
                if _internal(_host(target)):
                    return None
                where = code_span(safe_url(target))
        creds = (f" It uses {plural(len(n.credentials), 'credential')}: "
                 + ", ".join(code_span(c) for c in n.credentials) + "."
                 if n.credentials else "")
        return self._finding(
            ctx, "external_http", Severity.low,
            "n8n workflow sends requests to external hosts",
            f"Node {node_label(n.name)} in {code_span(path)} sends requests to {where}."
            + creds,
            "Workflow data leaves the organisation through this node: check what it sends and "
            "that the receiving service is approved for that data.",
            "List each external service the workflow calls with the data it sends, and keep "
            "its address and credential in n8n credentials or variables.",
            [_evidence(path, n, "url")], category=Category.data_handling)

    def _agent(self, ctx: ScanContext, path: str, wf: Workflow, n: Node) -> Finding | None:
        tools = wf.incoming(n.name, AI_TOOL)
        if not tools:
            return None
        names = ", ".join(node_label(t.name) for t in tools)
        return self._finding(
            ctx, "agent_tools", Severity.medium,
            "n8n AI agent can call tools",
            f"AI agent node {node_label(n.name)} in {code_span(path)} can call "
            f"{plural(len(tools), 'tool')}: {names}. This is a heuristic for review: check "
            "what each tool can do (OWASP LLM06, excessive agency).",
            "A model steered by prompt injection can call these tools with the workflow's "
            "credentials and without a person approving each call.",
            "Give the agent only the tools it needs, keep tools that write, send or delete "
            "behind a person's approval, and log every tool call.",
            [_evidence(path, n, "type"), *(_evidence(path, t, "type") for t in tools)])

    def _secret(self, ctx: ScanContext, path: str, n: Node, s: WorkflowSecret) -> Finding:
        key = INDEX_RE.sub("", s.parameter.rsplit(".", 1)[-1]) if s.parameter else None
        after = f'"name": "{s.header}"' if s.header else None
        what = f"parameter {code_span(s.parameter)}" if s.parameter else "a parameter"
        if s.header:
            what += f" (header {code_span(s.header)})"
        note = f"Literal value in {what}; the value is masked in every output."
        return self._finding(
            ctx, "literal_secret", Severity.critical,
            "Literal secret in n8n node parameters",
            f"Node {node_label(n.name)} in {code_span(path)} holds a literal secret in {what}, "
            "outside n8n's credential store. The value is not shown.",
            "Anyone who can read the export, its repository or its backups can use the "
            "secret, and it travels with every copy of the workflow.",
            "Rotate the secret, move it into an n8n credential and select that credential in "
            "the node.",
            [_evidence(path, n, key, after=after,
                       fp=fingerprint(s.values[-1]) if s.values else None, note=note,
                       excerpt=False)])
