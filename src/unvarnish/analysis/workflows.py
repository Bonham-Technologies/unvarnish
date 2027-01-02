"""n8n workflow exports read node by node (UNVAR-232), with the standard library only.

An n8n export is JSON: a `nodes` list (each with a `type`, a unique `name`, its `parameters`
and the names of the `credentials` it uses) and a `connections` object, beside run data
(`pinData`, `staticData`) and editor metadata. Read as text, a node's Code is a JSON string
on one line and every parameter value, literal secrets included, reaches the units.

`load_workflow` reads one into a `Workflow`. Its *view* is one block per node, in file
order, each ending in a newline: a Code node's code verbatim (so line N is the line N n8n's
editor shows), any other node as indented JSON of its type, credentials (by name), redacted
parameters and the nodes it connects to. Run data, credential ids and webhook ids never enter
it. Split, metrics, extract, verify, ask and every text scanner read the view instead of the
file (`workbooks.read_file_bytes` and `read_file_text` return it), so a unit's byte and line
numbers are offsets into the view, and a place in the view maps to a node and a line in it,
which evidence records (`Evidence.workflow_node`).

Redaction is fail-closed. Under a secret-named parameter (its own key matches the secrets
scanner's secret names or is an auth header, or it is the `value` of a `{name, value}` pair
whose name does) every non-empty literal is masked: a plain string whole, and an `=`
expression whole unless it is a pure reference (`={{ $json.token }}`). In any other string,
what the built-in secret rules match, secret-named query values, and values under a
secret-named key or auth header inside it (a JSON pair, a JavaScript object's pair, a header
line) are masked; so is every node's webhook id, wherever it appears. A Code
node's code is not redacted: it is source, which the secrets scanner reads and the prompts
mask like any other file's.

Only a candidate is parsed: a `.json` file, not a manifest or lockfile, whose bytes hold
`"nodes"`, `"connections"` and `n8n-nodes-`. A candidate that is not valid JSON, is a list
of workflows, or has the shape of an export (a `nodes` list and a `connections` object with
an n8n node type) but fails a check is unreadable: it is read as before and listed under
"Not analysed". Any other JSON, a candidate of another shape included, is read exactly as
before. Nothing is executed and nothing is fetched."""

from __future__ import annotations

import bisect
import json
import re
import threading
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from unvarnish.analysis.languages import NUGET_LOCK_RE
from unvarnish.schemas.finding import Evidence, node_label

SUFFIX = ".json"
LANGUAGE = "n8n"
MAX_WORKFLOW_BYTES = 64_000_000  # the file on disk, as for notebooks and workbooks
MAX_NODES = 10_000
MAX_NODE_BYTES = 1_000_000  # one node's JSON, as exported
MAX_DEPTH = 64  # nesting of one node's parameters
MAX_NAME_CHARS = 128
MIN_HIDDEN_CHARS = 6  # a webhook id shorter than this is not hidden: it would mask words
NODE_TYPE_PREFIXES = ("n8n-nodes-", "@n8n/")
CANDIDATE_MARKERS = (b'"nodes"', b'"connections"', b"n8n-nodes-")
READ_CHUNK = 1 << 20
# Manifests and lockfiles are never workflows (package.json may name an n8n package).
NOT_WORKFLOW_NAMES = {"package.json", "package-lock.json", "npm-shrinkwrap.json",
                      "composer.json", "composer.lock", "packages.lock.json",
                      "tsconfig.json", "pipfile.lock", "deno.json", "bower.json"}
STICKY_NOTE = "n8n-nodes-base.stickyNote"
# Code nodes, by type: the parameters that hold their code, JavaScript first.
CODE_NODES = {
    "n8n-nodes-base.code": ("jsCode", "pythonCode"),
    "n8n-nodes-base.function": ("functionCode",),
    "n8n-nodes-base.functionItem": ("functionCode",),
    "@n8n/n8n-nodes-langchain.toolCode": ("jsCode", "pythonCode"),
    "@n8n/n8n-nodes-langchain.code": ("jsCode", "pythonCode"),
}
# Header names whose `{name, value}` pair is secret-named, beside the secret names.
SECRET_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "cookie"}
# A scheme word before a token, which the rest of the value still counts as a literal.
AUTH_PREFIX_RE = re.compile(r"^\s*(?:Bearer|Basic|Token)\s+", re.IGNORECASE)
QUERY_RE = re.compile(r"(^|[?&])([^=&#\s\"'?]{1,128})=([^&#\s\"']+)")
# Inside any string: a JSON pair (`"Authorization": "Bearer ..."`, as `jsonHeaders` and
# `jsonBody` hold), whose value is masked when its key is secret-named or an auth header, and
# an auth header written as a header line (`-H 'Authorization: Bearer ...'` in a command).
JSON_PAIR_RE = re.compile(r'"([^"\\\n]{1,128})"[ \t\r\n]*:[ \t\r\n]*"((?:[^"\\\n]|\\.)*)"')
# An unquoted header line's value: a quoted one is a JavaScript pair's, below.
HEADER_LINE_RE = re.compile(
    r"(?i)(?<![\w-])(?:(cookie)[ \t]*:[ \t]*([^\r\n\"'`\\]+)"
    r"|(authorization|proxy-authorization|x-api-key)[ \t]*:[ \t]*"
    r"((?:(?:bearer|basic|token|digest)[ \t]+)?[^\s\"'`\\]+))")
# A JavaScript object's pair inside an expression (`{ Authorization: 'Bearer ...' }`): the key
# bare or in any quote, the value in any quote, up to its closing quote or, when it never
# closes, the end of the string.
JS_PAIR_RE = re.compile(
    r"(?<![\w$-])([\"'`]?)([A-Za-z_$][\w$-]{0,127})\1[ \t\r\n]*:[ \t\r\n]*"
    r"([\"'`])((?:\\.|(?!\3)[^\\])*)(?:\3|\Z)", re.DOTALL)
# Characters a node name may not hold: controls, format (bidi, zero width), separators,
# private use and unassigned.
BAD_NAME_CATEGORIES = {"Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn"}
NODE_REF_RE = re.compile(r"\$\(\s*$|\$node\s*\[\s*$")


class WorkflowError(ValueError):
    """Why an n8n export is not read node by node."""


@dataclass(frozen=True)
class WorkflowSecret:
    """A literal under a secret-named parameter, held in memory only and never written."""

    node: str
    parameter: str  # its path in the node's parameters, `headers.parameters[0].value`
    header: str | None  # the `{name, value}` pair's name, when it is one
    values: tuple[str, ...]  # the literals, an auth scheme word left out
    plausible: bool  # whether a finding is raised: never a placeholder


@dataclass(frozen=True)
class Node:
    name: str
    type: str
    source: str  # its view block, ending with a newline
    language: str | None = None  # javascript or python for a Code node
    parameters: dict = field(default_factory=dict, repr=False)  # raw: memory only
    credentials: tuple[str, ...] = ()  # the credentials' names, as the view shows them
    disabled: bool = False
    connects_to: tuple[tuple[str, str], ...] = ()  # (node, connection type)
    first_line: int = 0  # the view line of its first line
    byte_start: int = 0
    byte_end: int = 0

    @property
    def lines(self) -> int:
        return self.source.count("\n")

    @property
    def is_code(self) -> bool:
        return self.language is not None


@dataclass(frozen=True)
class Workflow:
    nodes: tuple[Node, ...]
    view: str
    secrets: tuple[WorkflowSecret, ...] = ()
    _starts: tuple[int, ...] = field(default=(), repr=False)

    @property
    def view_bytes(self) -> bytes:
        return self.view.encode("utf-8")

    @property
    def unit_nodes(self) -> list[Node]:
        """The nodes split into units: every node but a sticky note."""
        return [n for n in self.nodes if n.type != STICKY_NOTE]

    @property
    def code_nodes(self) -> list[Node]:
        return [n for n in self.nodes if n.is_code]

    def node(self, name: str) -> Node | None:
        return next((n for n in self.nodes if n.name == name), None)

    def incoming(self, name: str, kind: str) -> list[Node]:
        """The nodes connected into `name` by connections of type `kind`."""
        return [n for n in self.nodes if (name, kind) in n.connects_to]

    def locate(self, view_line: int) -> tuple[str, int] | None:
        """(node name, line in the node) of a view line, or None outside the view."""
        i = bisect.bisect_right(self._starts, view_line) - 1
        if i < 0:
            return None
        n = self.nodes[i]
        if view_line >= n.first_line + n.lines:
            return None
        return n.name, view_line - n.first_line + 1

    def view_line(self, name: str, line: int) -> int | None:
        n = self.node(name)
        if n is None or not 1 <= line <= n.lines:
            return None
        return n.first_line + line - 1

    def evidence(self, path: str, line_start: int, line_end: int | None = None,
                 **fields: object) -> Evidence | None:
        """Evidence for view lines, as a node and lines within it; None outside the view.
        A range that runs past its first node stops at that node's last line."""
        where = self.locate(line_start)
        if where is None:
            return None
        name, first = where
        last = first
        if line_end is not None and line_end > line_start:
            n = self.node(name)
            last = min(first + line_end - line_start, n.lines if n else first)
        return Evidence(path=path, workflow_node=name, line_start=first, line_end=last,
                        **fields)  # type: ignore[arg-type]


def header_name(name: str) -> str:
    """A header's name as compared with SECRET_HEADERS: n8n trims it, and a name written as
    an expression (`=Authorization`) is sent as its text."""
    return name.strip().removeprefix("=").strip().lower()


def is_workflow_name(path: str | PurePosixPath | Path) -> bool:
    """Whether a path could hold an n8n export: a `.json` file, in any case, that is no
    manifest or lockfile."""
    name = PurePosixPath(str(path)).name.lower()
    return (name.endswith(SUFFIX) and name not in NOT_WORKFLOW_NAMES
            and NUGET_LOCK_RE.fullmatch(name) is None)


# --- expressions --------------------------------------------------------------------------

def _scan_inside(s: str, i: int, literals: list[tuple[str, bool]]) -> int | None:
    """Read `{{ ... }}` contents from `s[i]`: quoted strings (any of ' " `) and number
    literals into `literals` as (text, a node reference's argument), a number that is a
    bracket index left out. The index just past the closing `}}`, or None when it never
    closes or a string never ends."""
    n = len(s)
    while i < n:
        c = s[i]
        if s.startswith("}}", i):
            return i + 2
        if c in "'\"`":
            j = i + 1
            while j < n and s[j] != c:
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                return None
            ref = bool(NODE_REF_RE.search(s[max(0, i - 16):i]))
            literals.append((s[i + 1:j], ref))
            i = j + 1
            continue
        if c == "/":
            return None  # a comment or a regex literal cannot be read here: masked
        if c.isalpha() or c in "_$":
            j = i + 1
            while j < n and (s[j].isalnum() or s[j] in "_$"):
                j += 1
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and s[i + 1].isdigit()):
            j = i
            while j < n and (s[j].isalnum() or s[j] in "._"):
                j += 1
            before = s[:i].rstrip()
            after = s[j:].lstrip()
            # an index follows a name, a call, another index or `?.`; `[42]` alone is an array
            prev = before[:-1].rstrip()[-1:]
            index = (before.endswith("[") and after.startswith("]")
                     and (prev.isalnum() or (prev != "" and prev in "_$.])")))
            if not index:
                literals.append((s[i:j], False))
            i = j
            continue
        i += 1
    return None


def expression_literals(value: str) -> tuple[bool, list[tuple[str, bool]]]:
    """Whether an n8n value holds a literal, and the literals found, each with whether it
    is a node reference's argument (`$('Node')`). A value not starting with `=` is a literal
    whole. In an `=` expression a literal is any text outside `{{ ... }}` but whitespace, or
    a quoted string or number inside it; what cannot be read (a `{{` that never closes, a
    string that never ends) counts as one, so it is masked."""
    if not value.startswith("="):
        return bool(value), [(value, False)] if value else []
    s, i, n = value[1:], 0, len(value) - 1
    literals: list[tuple[str, bool]] = []
    outside: list[str] = []
    while i < n:
        if s.startswith("{{", i):
            end = _scan_inside(s, i + 2, literals)
            if end is None:
                literals.append((s[i:], False))
                return True, literals
            i = end
            continue
        outside.append(s[i])
        i += 1
    text = "".join(outside)
    if text.strip():
        literals.append((text, False))
    return bool(literals), literals


# --- redaction ----------------------------------------------------------------------------

@dataclass
class _Redactor:
    node: str
    secrets: list[WorkflowSecret]
    tools: Any  # the lazily imported secret helpers
    hidden: tuple[str, ...] = ()  # the workflow's webhook ids: masked, never a secret

    def secret_name(self, key: str) -> bool:
        return bool(self.tools.SECRET_NAME_RE.fullmatch(key))

    def secret_key(self, key: str) -> bool:
        """Whether a key or a pair's name is secret-named or an auth header, read as n8n
        sends it: surrounding spaces and an expression's `=` left out."""
        bare = key.strip().removeprefix("=").strip()
        return self.secret_name(bare) or header_name(bare) in SECRET_HEADERS

    def mask(self, value: str) -> str:
        return self.tools.mask_marker(len(value))

    def _literals(self, value: str) -> tuple[bool, list[str], bool]:
        """Whether a value under a secret name holds a literal, its literals (an auth scheme
        word left out too) and whether one is plausible."""
        has, found = expression_literals(value)
        values: list[str] = []
        plausible = False
        for text, ref in found:
            for part in (text, AUTH_PREFIX_RE.sub("", text)):
                part = part.strip()
                if part and part not in values:
                    values.append(part)
            core = AUTH_PREFIX_RE.sub("", text).strip()
            if core and not ref and self.tools.plausible(core):
                plausible = True
        return has, values, plausible

    def literal(self, value: str, path: str, header: str | None) -> str:
        """A string under a secret name: masked whole unless empty or a pure reference."""
        has, values, plausible = self._literals(value)
        if not has:
            return value
        self.secrets.append(WorkflowSecret(node=self.node, parameter=path, header=header,
                                           values=tuple(values), plausible=plausible))
        return self.mask(value)

    def _inner(self, value: str, path: str, ruled: list[tuple[int, int]]
               ) -> list[tuple[int, int]]:
        """Spans of values under a secret-named key or an auth header inside a string, each
        masked whole unless a pure reference, as a parameter's would be; each not already
        inside a rule's match is recorded as a literal secret."""
        spans: list[tuple[int, int]] = []
        found: dict[tuple[int, int], tuple[str, str]] = {}  # one record per value
        for m in JSON_PAIR_RE.finditer(value):
            if self.secret_key(m.group(1)):
                found[m.start(2), m.end(2)] = (m.group(1), m.group(2))
        for m in JS_PAIR_RE.finditer(value):
            if self.secret_key(m.group(2)):
                found.setdefault((m.start(4), m.end(4)), (m.group(2), m.group(4)))
        for m in HEADER_LINE_RE.finditer(value):
            g = 2 if m.group(1) else 4
            v = m.group(g).rstrip()
            found.setdefault((m.start(g), m.start(g) + len(v)), (m.group(g - 1), v))
        for (s, e), (key, v) in sorted(found.items()):
            has, values, plausible = self._literals(f"={v}" if "{{" in v else v)
            if not has:
                continue
            spans.append((s, e))
            if not any(rs < e and s < re_ for rs, re_ in ruled):
                header = key if header_name(key) in SECRET_HEADERS else None
                self.secrets.append(WorkflowSecret(
                    node=self.node, parameter=path, header=header, values=tuple(values),
                    plausible=plausible))
        return spans

    def _hidden(self, value: str) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        for h in self.hidden:
            start = value.find(h)
            while start >= 0:
                spans.append((start, start + len(h)))
                start = value.find(h, start + 1)
        return spans

    def text(self, value: str, path: str = "") -> str:
        """Any other string: each built-in rule match, secret-named query value and value
        under a secret-named key or auth header masked, and recorded as a literal secret (the
        secrets scanner reads the masked view); a webhook id masked. A value the generic rule
        reads as text is masked too, but not recorded (UNVAR-243)."""
        spans: list[tuple[int, int]] = []
        found: list[str] = []
        for m in QUERY_RE.finditer(value):
            if self.secret_name(m.group(2)):
                spans.append((m.start(3), m.end(3)))
                found.append(m.group(3))
        matches = self.tools.scan_text("parameter.txt", value, mask=True)
        # A value the generic rule reads as text in a mapping entry is masked but not
        # recorded, so it raises no finding (UNVAR-243); None when every match is recorded.
        reported = ({m.raw for m in self.tools.scan_text("parameter.txt", value)}
                    if any(m.rule == "generic_assignment" for m in matches) else None)
        for m in matches:
            if m.rule == "private_key":
                at = value.find(m.raw)
                spans.append((at + len(m.raw) if at >= 0 else 0, len(value)))
                found.append(value[at + len(m.raw) if at >= 0 else 0:].strip())
                continue
            if reported is None or m.raw in reported:
                found.append(m.raw)
            start = value.find(m.raw)
            while start >= 0 and m.raw:
                spans.append((start, start + len(m.raw)))
                start = value.find(m.raw, start + 1)
        if found:
            values = tuple(dict.fromkeys(v for v in found if v))
            self.secrets.append(WorkflowSecret(
                node=self.node, parameter=path, header=None, values=values,
                plausible=any(self.tools.plausible(v) for v in values)))
        spans += self._inner(value, path, spans) + self._hidden(value)
        if not spans:
            return value
        out, pos = [], 0
        for s, e in sorted(spans):
            if e <= pos:
                continue
            s = max(s, pos)
            out.append(value[pos:s])
            out.append(self.mask(value[s:e]))
            pos = e
        out.append(value[pos:])
        return "".join(out)

    def walk(self, value: Any, path: str, secret: bool, header: str | None = None) -> Any:
        if isinstance(value, dict):
            name = value.get("name")
            pair = isinstance(name, str) and "value" in value and self.secret_key(name)
            out = {}
            for k, v in value.items():
                child = f"{path}.{k}" if path else str(k)
                # an auth header as a key (`headers: {Authorization: ...}`) names its value
                as_header = header_name(str(k)) in SECRET_HEADERS
                inner = (secret or self.secret_name(str(k)) or as_header
                         or (pair and k == "value"))
                out[k] = self.walk(v, child, inner,
                                   name if pair and k == "value"
                                   else str(k) if as_header else header)
            return out
        if isinstance(value, list):
            return [self.walk(v, f"{path}[{i}]", secret, header) for i, v in enumerate(value)]
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, int | float):
            if not secret:
                return value
            return self.literal(str(value), path, header)
        if isinstance(value, str):
            return self.literal(value, path, header) if secret else self.text(value, path)
        return value


class _SecretTools:
    """The secrets scanner's helpers, imported when a workflow is built: importing them at
    module level would close the cycle workbooks -> workflows -> secrets -> workbooks."""

    def __init__(self) -> None:
        from unvarnish.scanners.secret_mask import mask_marker
        from unvarnish.scanners.secrets import (
            SECRET_NAME_RE,
            _plausible_generic_value,
            scan_text,
        )

        self.SECRET_NAME_RE = SECRET_NAME_RE  # noqa: N815 - the scanner's own name
        self.plausible = _plausible_generic_value
        self.scan_text = scan_text
        self.mask_marker = mask_marker


# --- parsing ------------------------------------------------------------------------------

def _depth(value: Any, limit: int) -> int:
    """The nesting depth of `value`, stopping once it passes `limit`."""
    stack = [(value, 1)]
    deepest = 0
    while stack:
        v, d = stack.pop()
        deepest = max(deepest, d)
        if deepest > limit:
            return deepest
        if isinstance(v, dict):
            stack.extend((c, d + 1) for c in v.values())
        elif isinstance(v, list):
            stack.extend((c, d + 1) for c in v)
    return deepest


def _check_name(name: object) -> str:
    if (not isinstance(name, str) or not 1 <= len(name) <= MAX_NAME_CHARS or not name.strip()
            or any(unicodedata.category(c) in BAD_NAME_CATEGORIES for c in name)):
        raise WorkflowError("a node name that is empty, too long or holds control characters")
    return name


def _connections(raw: dict) -> dict[str, tuple[tuple[str, str], ...]]:
    """Each source node's (target node, connection type) pairs, malformed parts skipped."""
    out: dict[str, list[tuple[str, str]]] = {}
    for source, kinds in raw.items():
        if not isinstance(kinds, dict):
            continue
        for kind, outputs in kinds.items():
            if not isinstance(outputs, list):
                continue
            for output in outputs:
                for item in output if isinstance(output, list) else []:
                    if isinstance(item, dict) and isinstance(item.get("node"), str):
                        as_ = item.get("type") if isinstance(item.get("type"), str) else kind
                        pair = (item["node"], str(as_))
                        if pair not in out.setdefault(str(source), []):
                            out[str(source)].append(pair)
    return {k: tuple(v) for k, v in out.items()}


def _code(type_: str, params: dict) -> tuple[str, str] | None:
    """(language, code) of a Code node with code, or None."""
    keys = CODE_NODES.get(type_)
    if keys is None:
        return None
    language = params.get("language")
    python = isinstance(language, str) and language.lower().startswith("python")
    key = "pythonCode" if python and "pythonCode" in keys else keys[0]
    code = params.get(key)
    if not isinstance(code, str) or not code.strip():
        return None
    return ("python" if python else "javascript"), code


def parse_workflow(data: bytes) -> Workflow | None:
    """The workflow in `data`, or None when it is valid JSON without an export's shape.
    Raises WorkflowError when it is unreadable."""
    try:
        return _parse(data)
    except (UnicodeEncodeError, RecursionError) as exc:
        # JSON allows a lone surrogate escape, which has no UTF-8 encoding
        raise WorkflowError(f"text that is not valid Unicode ({type(exc).__name__})") from exc


def _parse(data: bytes) -> Workflow | None:
    try:
        doc = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise WorkflowError(f"not valid JSON ({type(exc).__name__})") from exc
    if isinstance(doc, list):
        raise WorkflowError("a list of workflows, as `n8n export:workflow --all` writes; "
                            "export each workflow on its own with --separate")
    if not isinstance(doc, dict):
        return None
    raw_nodes, raw_conns = doc.get("nodes"), doc.get("connections")
    if not isinstance(raw_nodes, list) or not isinstance(raw_conns, dict):
        return None
    if not any(isinstance(n, dict) and isinstance(n.get("type"), str)
               and n["type"].startswith(NODE_TYPE_PREFIXES) for n in raw_nodes):
        return None  # a graph of some other tool: read as before
    if len(raw_nodes) > MAX_NODES:
        raise WorkflowError(f"more than {MAX_NODES:,} nodes")
    connections = _connections(raw_conns)
    tools = _SecretTools()
    # Webhook ids are the URL a webhook answers on (its path by default): never shown.
    hidden = tuple(sorted({n["webhookId"] for n in raw_nodes
                           if isinstance(n, dict) and isinstance(n.get("webhookId"), str)
                           and len(n["webhookId"].strip()) >= MIN_HIDDEN_CHARS},
                          key=len, reverse=True))
    secrets: list[WorkflowSecret] = []
    nodes: list[Node] = []
    seen: set[str] = set()
    view: list[str] = []
    line, offset = 1, 0
    starts: list[int] = []
    for raw in raw_nodes:
        if not isinstance(raw, dict) or not isinstance(raw.get("type"), str):
            raise WorkflowError("a node without a type")
        name = _check_name(raw.get("name"))
        if name in seen:
            raise WorkflowError(f"two nodes named {json.dumps(name, ensure_ascii=False)}")
        seen.add(name)
        if len(json.dumps(raw, ensure_ascii=False).encode("utf-8")) > MAX_NODE_BYTES:
            raise WorkflowError(f"a node over {MAX_NODE_BYTES:,} bytes")
        params = raw.get("parameters", {})
        if not isinstance(params, dict):
            raise WorkflowError("a node whose parameters are not an object")
        if _depth(params, MAX_DEPTH) > MAX_DEPTH:
            raise WorkflowError(f"parameters nested more than {MAX_DEPTH} deep")
        creds = raw.get("credentials", {})
        if not isinstance(creds, dict) or not all(
                isinstance(v, dict) and isinstance(v.get("name"), str) for v in creds.values()):
            raise WorkflowError("credentials that are not a type and a name")
        type_ = raw["type"]
        disabled = raw.get("disabled") is True
        links = connections.get(name, ())
        redactor = _Redactor(node=name, secrets=secrets, tools=tools, hidden=hidden)
        # The credentials' names as the view shows them: masked where a secret rule matches.
        shown = {str(k): redactor.text(v["name"], f"credentials.{k}") for k, v in creds.items()}
        code = _code(type_, params)
        if code is not None:
            language, source = code
            source = source.replace("\r\n", "\n").replace("\r", "\n")
            if not source.endswith("\n"):
                source += "\n"
        else:
            language = None
            block: dict[str, Any] = {"type": type_}
            if isinstance(raw.get("typeVersion"), int | float) and not isinstance(
                    raw.get("typeVersion"), bool):
                block["typeVersion"] = raw["typeVersion"]
            if disabled:
                block["disabled"] = True
            if creds:
                block["credentials"] = shown
            block["parameters"] = redactor.walk(params, "", False)
            if links:
                block["connects_to"] = [{"node": t, "as": k} for t, k in links]
            source = json.dumps(block, indent=2, ensure_ascii=False) + "\n"
        size = len(source.encode("utf-8"))
        nodes.append(Node(name=name, type=type_, source=source, language=language,
                          parameters=params,
                          credentials=tuple(shown.values()),
                          disabled=disabled, connects_to=links, first_line=line,
                          byte_start=offset, byte_end=offset + size))
        starts.append(line)
        view.append(source)
        line += source.count("\n")
        offset += size
    return Workflow(nodes=tuple(nodes), view="".join(view), secrets=tuple(secrets),
                    _starts=tuple(starts))


# --- reading, with a cache ------------------------------------------------------------------

def _read(path: Path, limit: int) -> tuple[bool, bytes | None]:
    """(whether the file holds every candidate marker, its bytes or None past `limit`). The
    one raw read of a census file here: a file past the limit is searched in chunks."""
    found = [False] * len(CANDIDATE_MARKERS)
    keep = max(len(m) for m in CANDIDATE_MARKERS)
    data = bytearray()
    tail = b""
    with path.open("rb") as fh:
        while chunk := fh.read(READ_CHUNK):
            window = tail + chunk
            for i, marker in enumerate(CANDIDATE_MARKERS):
                found[i] = found[i] or marker in window
            tail = window[-keep:]
            if data is not None:
                data += chunk
                if len(data) > limit:
                    data = None  # type: ignore[assignment]
    return all(found), (bytes(data) if data is not None else None)


Result = Workflow | WorkflowError | None
# Parsed workflows by (path, size, mtime): inventory, scan, split, extract and verify each read
# the same export in one process; files that are no candidate are remembered apart, so the
# inventory's hash check reads none of them twice.
_cache: OrderedDict[tuple[str, int, int], Result] = OrderedDict()
_not_candidates: OrderedDict[tuple[str, int, int], None] = OrderedDict()
_cache_lock = threading.Lock()
CACHE_SIZE = 16
NOT_CANDIDATE_CACHE = 4096


def _key(path: Path) -> tuple[str, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return str(path), st.st_size, st.st_mtime_ns


def _remember_not_candidate(key: tuple[str, int, int]) -> None:
    with _cache_lock:
        _not_candidates[key] = None
        while len(_not_candidates) > NOT_CANDIDATE_CACHE:
            _not_candidates.popitem(last=False)


def _load(path: Path) -> Result:
    if not is_workflow_name(path):
        return None
    key = _key(path)
    if key is None:
        return None
    with _cache_lock:
        if key in _not_candidates:
            _not_candidates.move_to_end(key)
            return None
        if key in _cache:
            _cache.move_to_end(key)
            return _cache[key]
    try:
        candidate, data = _read(path, MAX_WORKFLOW_BYTES)
    except OSError:
        return None
    result: Result
    if not candidate:
        _remember_not_candidate(key)
        return None
    if data is None:
        result = WorkflowError(f"larger than {MAX_WORKFLOW_BYTES:,} bytes")
    else:
        try:
            result = parse_workflow(data)
        except WorkflowError as exc:
            result = exc
    with _cache_lock:
        _cache[key] = result
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)
    return result


def is_workflow_candidate(path: Path) -> bool:
    """Whether the file is a candidate n8n export (read, or listed as unreadable)."""
    if not is_workflow_name(path):
        return False
    key = _key(path)
    if key is None:
        return False
    with _cache_lock:
        if key in _not_candidates:
            return False
        if key in _cache:
            return True  # only candidates are parsed and cached, a None result included
    try:
        candidate = _read(path, -1)[0]  # the markers only: no bytes are kept
    except OSError:
        return False
    if not candidate:
        _remember_not_candidate(key)
    return candidate


def load_workflow(path: Path) -> Workflow | None:
    """The n8n export at `path` with its nodes, or None when it is not one, or is one that
    cannot be read (`workflow_problem` says why)."""
    result = _load(path)
    return result if isinstance(result, Workflow) else None


def workflow_problem(path: Path) -> str | None:
    """Why an n8n export is not read node by node; None when it is, or is not an export."""
    result = _load(path)
    return str(result) if isinstance(result, WorkflowError) else None


def raw_text(path: Path) -> str:
    """An export's own text, as gitleaks read it: only to map its lines to the view."""
    data = _read(path, MAX_WORKFLOW_BYTES)[1]
    return (data or b"").decode("utf-8", errors="replace")


__all__ = ["LANGUAGE", "Node", "Workflow", "WorkflowError", "WorkflowSecret",
           "expression_literals", "is_workflow_candidate", "is_workflow_name", "load_workflow",
           "node_label", "parse_workflow", "raw_text", "workflow_problem"]
