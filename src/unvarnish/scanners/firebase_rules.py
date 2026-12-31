"""Firebase Security Rules: what the three rules files let anyone, or any account, do (UNVAR-281).

`firestore.rules` and `storage.rules` are read statement by statement, `database.rules.json`
key by key, each under the path it applies to. A condition is judged only when it is written
out: `true`, a missing one, a signed-in check, or a date. Everything else (a helper function,
a comparison with the document, `request.auth.uid == userId`) is taken as a real check, so a
function that always returns true is missed. Nothing here is executed, and each file is read
in one pass: it comes from an untrusted repository."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any

FIRESTORE, STORAGE, DATABASE = "firestore", "storage", "database"
SERVICES = {"cloud.firestore": FIRESTORE, "firebase.storage": STORAGE}
RULES_NAMES = {"firestore.rules": FIRESTORE, "storage.rules": STORAGE,
               "database.rules.json": DATABASE}
CONFIG_NAME = "firebase.json"
MAX_RULES_BYTES = 1_000_000  # Firebase itself refuses a ruleset over 256 KB
MAX_CONDITION = 2_000  # a longer condition, without its spaces, is no literal one
MAX_PATH = 1_000  # far over any real path; a longer one is cut
MAX_DEPTH = 20
# What each method lets a caller do. `create` alone only adds: a form that anyone may send.
READS = frozenset({"read", "get", "list"})
CHANGES = frozenset({"write", "update", "delete"})


@dataclass(frozen=True)
class Access:
    """How far a condition opens a path: `open`, `dated` (open until `until`), `signed_in`,
    `closed` or `checked` (anything this reader does not judge)."""
    kind: str
    until: datetime | None = None


OPEN, SIGNED_IN = Access("open"), Access("signed_in")
CLOSED, CHECKED = Access("closed"), Access("checked")


@dataclass(frozen=True)
class Grant:
    service: str
    path: str  # below the database or bucket: `/{document=**}`, `/posts/$id`, `/`
    methods: tuple[str, ...]
    line: int
    access: Access

    @property
    def everything(self) -> bool:
        """Whether the rule covers a whole database, bucket or, in Firestore, any subtree."""
        if self.service == DATABASE:
            return self.path == "/"
        if self.service == STORAGE:
            return bool(re.fullmatch(r"/\{\w+=\*\*\}", self.path))
        return "=**}" in self.path

    @property
    def wildcard(self) -> bool:
        return self.path == "/" or "{" in self.path or "$" in self.path

    @property
    def changes(self) -> bool:
        return not CHANGES.isdisjoint(self.methods)


# --- text ---------------------------------------------------------------------------------------

_SKIP_RE = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:[^\"\\\n]|\\.)*\"?|'(?:[^'\\\n]|\\.)*'?",
                      re.DOTALL)


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def _without_comments(text: str, *, strings: bool) -> str:
    """The text with comments blanked out, and strings too when `strings` is False. Every
    character keeps its place."""
    def repl(m: re.Match[str]) -> str:
        found = m.group(0)
        if found[0] == "/":
            return _blank(found)
        return found if strings else found[0] + _blank(found[1:-1]) + found[-1:] * (
            len(found) > 1)
    return _SKIP_RE.sub(repl, text)


def printable(text: str) -> str:
    """A name out of a file, cut, with control characters and lone surrogates replaced: a
    surrogate cannot be stored as UTF-8."""
    return "".join(c if c.isprintable() else "\ufffd" for c in text[:MAX_PATH])


def _below(parent: str, step: str) -> str:
    """The path of a block inside `parent`, cut at MAX_PATH so that deep nesting stays cheap."""
    return parent if len(parent) >= MAX_PATH else (parent + printable(step))[:MAX_PATH]


# --- conditions ---------------------------------------------------------------------------------

_SIGNED_IN_RE = re.compile(
    r"(?:request\.)?auth(?:\.uid)?!==?null|null!==?(?:request\.)?auth(?:\.uid)?")
_DATE = r"timestamp\.(?:date\((\d{4}),(\d{1,2}),(\d{1,2})\)|value\((\d{1,15})\))"
_BEFORE_RE = re.compile(rf"request\.time<=?{_DATE}")
_AFTER_RE = re.compile(rf"{_DATE}>=?request\.time")
_NOW_RE = re.compile(r"now<=?(\d{1,15})|(\d{1,15})>=?now")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _moment(year: str | None, month: str | None, day: str | None,
            millis: str | None) -> datetime | None:
    try:
        if millis is not None:
            return _EPOCH + timedelta(milliseconds=int(millis))
        return datetime(int(year or 0), int(month or 0), int(day or 0), tzinfo=UTC)
    except (ValueError, OverflowError):
        return None


def _split(text: str, operator: str) -> list[str] | None:
    """`text` at each `operator` outside brackets; None when its brackets do not match."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(text):
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
            if depth < 0:
                return None
        elif not depth and text.startswith(operator, i):
            parts.append(text[start:i])
            start = i = i + len(operator)
            continue
        i += 1
    return None if depth else [*parts, text[start:]]


def _expired(access: Access, today: date) -> bool:
    return access.until is not None and access.until <= datetime(
        today.year, today.month, today.day, tzinfo=UTC)


def _judge(text: str, today: date, depth: int) -> Access:
    if depth > MAX_DEPTH:
        return CHECKED
    any_of = _split(text, "||")
    if any_of is None:
        return CHECKED
    if len(any_of) > 1:  # as open as its most open part
        parts = [_judge(p, today, depth + 1) for p in any_of]
        dated = max((p for p in parts if p.until), key=lambda p: p.until or _EPOCH, default=CLOSED)
        if OPEN in parts or (dated.until and not _expired(dated, today)):
            return OPEN if OPEN in parts else dated
        return next((k for k in (SIGNED_IN, CHECKED) if k in parts), dated)
    all_of = _split(text, "&&") or [text]
    if len(all_of) > 1:  # as closed as its most closed part
        parts = [_judge(p, today, depth + 1) for p in all_of]
        dated = [p for p in parts if p.until is not None]
        for kind in (CLOSED, CHECKED):
            if kind in parts:
                return kind
        if SIGNED_IN in parts and not any(_expired(p, today) for p in dated):
            return SIGNED_IN
        return min(dated, key=lambda p: p.until or _EPOCH) if dated else OPEN
    if text.startswith("(") and text.endswith(")"):
        return _judge(text[1:-1], today, depth + 1)
    if text in ("true", "false"):
        return OPEN if text == "true" else CLOSED
    if _SIGNED_IN_RE.fullmatch(text):
        return SIGNED_IN
    until = None
    if m := _BEFORE_RE.fullmatch(text) or _AFTER_RE.fullmatch(text):
        until = _moment(*m.groups())
    elif m := _NOW_RE.fullmatch(text):
        until = _moment(None, None, None, m.group(1) or m.group(2))
    return Access("dated", until) if until else CHECKED


def judge(condition: str, today: date) -> Access:
    """What a condition, with its comments removed, lets through."""
    text = "".join(condition.split())
    return CHECKED if not text or len(text) > MAX_CONDITION else _judge(text, today, 0)


# --- firestore.rules and storage.rules ------------------------------------------------------------

_WILDCARD = r"\{\s{0,9}\w{1,200}\s{0,9}(?:=\s{0,9}\*\*\s{0,9})?\}"
# A blanked comment is a long run of spaces, so the spaces of a statement have no limit; the
# possessive `\s*+` keeps each run read once.
_TOKEN_RE = re.compile(
    r"\bservice\s++(?P<service>[\w.]{1,99})\s*+\{"
    rf"|\bmatch\s++(?P<match>/(?:[^\s{{}}]|{_WILDCARD}){{0,2000}})\s*+\{{"
    r"|\ballow\s++(?P<allow>[a-z]{1,20}(?:\s*+,\s*+[a-z]{1,20}){0,20})"
    r"|(?P<brace>[{}])")
_IF_RE = re.compile(r"\s*+:\s*+if\b")
_NO_CONDITION_RE = re.compile(r"\s*+:?\s*+(?:;|\}|\Z|(?=allow\b|match\b|function\b))")
_END_RE = re.compile(r"[;{}]|\n[^\S\n]*+(?=(?:allow|match|function)\b)")
_BASE_RE = re.compile(r"^(?:/databases/[^/]+/documents|/b/[^/]+/o)(?=/|$)")


def _condition_end(code: str, start: int) -> int:
    """Where a condition stops: at its `;`, the end of its block or the next statement. The
    braces of a map inside it are its own."""
    depth = 0
    for m in _END_RE.finditer(code, start):
        if m.group(0) == "{":
            depth += 1
        elif depth and m.group(0) == "}":
            depth -= 1
        elif not depth:
            return m.start()
    return len(code)


def _rules_grants(text: str, service: str | None, today: date) -> list[Grant]:
    code = _without_comments(text, strings=False)
    grants: list[Grant] = []
    scopes: list[str] = []  # the path each open brace is in
    at = line_at = 0
    line = 1
    while m := _TOKEN_RE.search(code, at):
        at = m.end()
        inside = scopes[-1] if scopes else ""
        if m["service"]:
            service = SERVICES.get(m["service"], service)
            scopes.append(inside)
        elif m["match"]:
            scopes.append(_below(inside, re.sub(r"\s", "", m["match"]).rstrip("/")))
        elif m["brace"] == "{":
            scopes.append(inside)
        elif m["brace"] == "}":
            if scopes:
                scopes.pop()
        elif service:
            line += code.count("\n", line_at, m.start())
            line_at = m.start()
            if condition := _IF_RE.match(code, at):
                at = _condition_end(code, condition.end())
                access = judge(code[condition.end():at], today)
            elif _NO_CONDITION_RE.match(code, at):
                access = OPEN
            else:
                access = CHECKED
            path = _BASE_RE.sub("", inside) or "/"
            methods = tuple(dict.fromkeys(re.findall(r"[a-z]+", m["allow"])))
            grants.append(Grant(service, path, methods, line, access))
    return grants


# --- database.rules.json --------------------------------------------------------------------------

_JSON_RE = re.compile(r"\"(?:[^\"\\]|\\.)*+(?:\"|\\?\Z)|[{}\[\],:]|[^\s{}\[\],:\"]+", re.DOTALL)


def _json_string(token: str) -> str:
    try:
        value = json.loads(token, strict=False)
    except ValueError:
        return token[1:-1]
    return value if isinstance(value, str) else str(value)


def _database_grants(text: str, today: date) -> list[Grant]:
    """`.read` and `.write` of a Realtime Database ruleset, with the line of each. Read token
    by token, because `json` keeps no lines."""
    code = _without_comments(text, strings=True)
    grants: list[Grant] = []
    paths: list[str] = []  # the path of each open object or list, below `rules`
    in_rules = False  # whether the second open object is the value of `rules`
    key: str | None = None
    value = False  # whether the next token is a value
    line, line_at, key_line = 1, 0, 1
    for m in _JSON_RE.finditer(code):
        token = m.group(0)
        if token in "{[":
            name = (key or "") if value else ""
            if len(paths) == 1:
                in_rules = name == "rules"
            paths.append(_below(paths[-1], f"/{name}") if len(paths) > 1 else "")
            key, value = None, False
        elif token in "}]":
            if paths:
                paths.pop()
            key, value = None, False
        elif token == ",":
            key, value = None, False
        elif token == ":":
            value = key is not None
        elif value:
            if key in (".read", ".write") and in_rules and len(paths) > 1:
                condition = _json_string(token) if token[0] == '"' else token
                grants.append(Grant(DATABASE, paths[-1] or "/", (key[1:],), key_line,
                                    judge(condition, today)))
            value = False
        else:
            key = _json_string(token) if token[0] == '"' else token
            line += code.count("\n", line_at, m.start())
            line_at, key_line = m.start(), line
    return grants


def read_grants(text: str, service: str | None, today: date) -> list[Grant]:
    """Every access rule of a rules file. `service` is what its name or `firebase.json` says it
    is for; the `service` line inside a rules file decides over it."""
    if service == DATABASE:
        return _database_grants(text, today)
    return _rules_grants(text, service, today)


# --- which files ----------------------------------------------------------------------------------

def configured_rules(text: str, path: str) -> dict[str, str]:
    """The rules files a `firebase.json` names, as paths of the source, with their service."""
    try:
        plain = _without_comments(text.removeprefix("\ufeff"), strings=True)
        data = json.loads(plain, strict=False)
    except (ValueError, RecursionError):
        return {}
    out: dict[str, str] = {}
    for service in (FIRESTORE, STORAGE, DATABASE):
        entry: Any = data.get(service) if isinstance(data, dict) else None
        for item in entry if isinstance(entry, list) else [entry]:
            named = item.get("rules") if isinstance(item, dict) else None
            if isinstance(named, str) and named:
                folder = PurePosixPath(path).parent.as_posix()
                out[posixpath.normpath(posixpath.join(folder, named))] = service
    return out


def rules_service(path: str, configured: dict[str, str]) -> str | None:
    """Which product a file holds the rules of, by `firebase.json` or by its usual name."""
    return configured.get(path) or RULES_NAMES.get(PurePosixPath(path).name.lower())


def is_client_config(text: str) -> bool:
    """Whether a file sets up a Firebase client, wherever its key comes from."""
    return all(word in text for word in ("apiKey", "authDomain", "projectId"))


# --- findings -------------------------------------------------------------------------------------

def rule_of(grant: Grant, today: date) -> str | None:
    """The `client_exposure` rule a grant breaks, or None."""
    access = grant.access
    if access.kind == "signed_in":
        return "firebase_rules_signed_in" if grant.wildcard else None
    if access.kind not in ("open", "dated"):
        return None
    if _expired(access, today):
        return "firebase_rules_expired"
    if not (grant.everything or grant.changes):
        return "firebase_rules_public_path"
    return "firebase_rules_dated" if access.until else f"{grant.service}_rules_open"


def rule_places(grants: Iterable[Grant], today: date) -> dict[str, list[Grant]]:
    out: dict[str, list[Grant]] = {}
    for grant in grants:
        if rule := rule_of(grant, today):
            out.setdefault(rule, []).append(grant)
    return out
