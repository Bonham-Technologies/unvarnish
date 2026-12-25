"""A source line fit for an excerpt (UNVAR-264): the commands on it masked, the code left alone.

A line that names a host or a URL is often a command, and a command often carries its
credential: `docker login -u ci -p <value> registry.corp.internal`. The secret rules know what
a credential looks like, not where a program takes one, so such a value is hidden only by
`mask_command`, which reads commands and would hide most of an ordinary line of code.
`mask_line_commands` finds what of a line is a command and gives it that part:

- the line itself, past its indent, comment mark, Dockerfile instruction, YAML key or Make
  variable, when its unquoted text has a flag (`-p`, `--token`) or starts with a program that
  takes credentials;
- each quoted string that reads the same way: a package.json script, a hook, an argument of
  `subprocess.run`;
- a list of quoted words with a flag among them, as one command (`["wget", "--password", ..]`).

A command that starts with a flag has no program to judge it by (a continued line): only its
flag names are shown. What cannot be read as a command is hidden whole. `safe_excerpt` adds
the secret rules, bearer tokens and secret-named values, for a stored excerpt."""

from __future__ import annotations

import re
from collections.abc import Callable

from unvarnish.scanners.command_mask import (
    CREDENTIAL_PROGRAMS,
    LOGIN_PROGRAMS,
    LOGIN_WORDS,
    MARKER_RE,
    MASK,
    mask_command,
)
from unvarnish.scanners.deployment_exposure import raw_survives, replace_raws
from unvarnish.scanners.secrets import mask_named_values, redact_text, scan_text

MAX_LINE = 20_000  # a longer line is a bundle's: judged by its start, and never shown past it

_ALTERNATIVES = "|".join(sorted(map(re.escape, CREDENTIAL_PROGRAMS), key=len, reverse=True))
_LOGINS = "|".join(sorted(map(re.escape, LOGIN_PROGRAMS), key=len, reverse=True))
_WORDS = "|".join(sorted(LOGIN_WORDS))
# A flag as a word of its own, or an item of a list: `-p`, `--token`, `[-p, x]`.
FLAG_WORD_RE = re.compile(r"(?:^|(?<=[\s\[,]))--?[A-Za-z]")
LISTED_FLAG_RE = re.compile(r"[\[,]\s*--?[A-Za-z]")
# A program that takes credentials, where a command starts, with an argument after it. What
# follows is no `=` or `:`, which would make the word a name: `http = ...`, `vault : ...`.
_STARTS = (r"(?:^|[;&|(!]|\b(?:sudo|exec|then|do|else|if|while|until|time|env|xargs)\s)\s*"
           r"[@+-]{0,3}(?:[\w./-]{0,200}/)?")
PROGRAM_START_RE = re.compile(
    rf"(?i){_STARTS}(?:(?:{_ALTERNATIVES})(?:\.exe)?\s+(?![=:])\S"
    rf"|(?:{_LOGINS})(?:\.exe)?\s+(?:\S+\s+){{0,6}}?(?:{_WORDS})(?!\S))")
# `NAME=value program`, `NAME=value OTHER=value`: an environment, whatever the names.
ASSIGNED_RE = re.compile(r"\s*[A-Z_][A-Z0-9_]*=\S*\s+[^\s#]")
# What stands before the command on its line and is shown as it is.
PREFIX_RE = re.compile(
    r"[\ufeff\u200b]?\s*(?:(?:\#+|//+|/?\*+|--|<!--|;+|[$>%]|-)\s+)*"  # comments, list items
    r"(?:(?:RUN|CMD|ENTRYPOINT|SHELL|ENV|ARG|export)\s+)?"
    r"(?:[\"']?[\w.-]{1,80}[\"']?\s*(?::|[:?+]?=)\s+"  # a YAML key, a Make variable
    # `ExecStart=/usr/bin/curl ...`, `<command>curl ...`: nothing between the name and a program
    r"|(?:[\w.-]{1,80}[:?+]?=|<[\w:.-]{1,80}>)(?=[@+-]{0,3}(?:[\w./-]{0,200}/)?(?:"
    + _ALTERNATIVES + "|" + _LOGINS + r")(?:\.exe)?\s))?"
    r"(?:-\s+)?(?:@\s*|-(?=(?:" + _ALTERNATIVES + "|" + _LOGINS + r")\s))?")
# `("http", "https")`: a list of these is no HTTPie or ftp command.
SCHEMES = frozenset({"http", "https", "ftp", "ftps", "sftp", "ws", "wss", "file"})
# After a closing quote: the end of a value, never more of a word or another argument.
CLOSED_RE = re.compile(r"\s*(?:$|[,\])};:+])")
ESCAPED_QUOTE_RE = re.compile(r"\\([\"'`])")
# Between two words of one list: a comma, or a builder's next call (`.arg("-p").arg("x")`), then
# a string prefix (`f"..."`, `@"..."`).
LIST_COMMA_RE = re.compile(r"(?:\s*,\s*|\s*\)\s*\.\s*arg\(\s*)(?:[frbuFRBU]{1,2}|[$@]{1,2})?")
# Between two quoted strings with only space between them: the words of a shell command
# (`"curl" "-u" "a:x"`), or strings a language joins.
ADJACENT_RE = {q: re.compile(rf"{q}\s+{q}") for q in "\"'`"}
KEY_END_RE = re.compile(r"\s*:")
# A bearer token (`# HACK Authorization: Bearer ...`), which no secrets rule knows by its shape
# (UNVAR-202). A letters-only word under 20 characters after "bearer", less any full stops
# after it, is prose ("bearer authentication."), not a token, and is kept.
BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
BEARER_WORD_CHARS = 20
BEARER_MASK = "…[redacted]"


def _mask_bearer(m: re.Match[str]) -> str:
    word = m.group(2).rstrip(".")  # a full stop ends a sentence ("Bearer authentication.")
    if word.isalpha() and len(word) < BEARER_WORD_CHARS:
        return m.group(0)
    return m.group(1) + BEARER_MASK


def mask_bearer_tokens(text: str) -> str:
    """`text` with each bearer token shown as `…[redacted]`, prose after "bearer" kept
    (UNVAR-202); also used for imported SARIF text (UNVAR-236)."""
    return BEARER_RE.sub(_mask_bearer, text)


class _Quoted:
    """One quoted string of a line: `line[start:end]` with its quotes, and its content."""

    __slots__ = ("start", "end", "text", "quote", "closed")

    def __init__(self, line: str, start: int, end: int, closed: bool) -> None:
        self.start, self.end, self.closed = start, end, closed
        self.quote = line[start]
        self.text = line[start + 1:end - 1 if closed else end]


def _strings(line: str) -> list[_Quoted]:
    """The line's quoted strings. A quote closes only where a value can end: any other goes
    on, to the end of the line if need be, so a string is read too long and never too short."""
    out: list[_Quoted] = []
    i, n = 0, len(line)
    while i < n:
        if line[i] not in "\"'`" or (i and line[i] != "`" and line[i - 1].isalnum()
                                     and not re.search(r"(?<!\w)(?i:[frbu]{1,2})\Z",
                                                       line[max(0, i - 3):i])):
            i += 2 if line[i] == "\\" else 1
            continue
        j = i + 1
        while j < n and not (line[j] == line[i] and CLOSED_RE.match(line, j + 1)):
            j += 2 if line[j] == "\\" else 1
        closed = j < n
        out.append(_Quoted(line, i, min(j + 1, n), closed))
        i = out[-1].end
    return out


def reads_as_command(text: str) -> bool:
    return (FLAG_WORD_RE.search(text) or PROGRAM_START_RE.search(text)
            or ASSIGNED_RE.match(text)) is not None


def _mask(command: str | list[str]) -> str:
    """`mask_command`, but a command that starts with a flag shows its flag names alone: the
    program that says what `-a` means is on another line."""
    words = command.split() if isinstance(command, str) else command
    if len(words) < 2 or not words[0].startswith("-"):
        return mask_command(command)
    with_program = f"curl {command}" if isinstance(command, str) else ["curl", *command]
    return mask_command(with_program).removeprefix("curl ")


def _mask_whole(line: str) -> str:
    """A line that is a command: what precedes the command, then the command masked."""
    m = PREFIX_RE.match(line)
    at = m.end() if m is not None else 0
    prefix, rest = line[:at], line[at:]
    if LISTED_FLAG_RE.search(rest):  # `args: [--token, x]`, unquoted
        body = rest.strip()
        if body.count("[") != 1 or body[0] != "[" or body[-1] != "]":
            return prefix + MASK
        words = [w.strip().strip("\"'") for w in body[1:-1].split(",")]
        return f"{prefix}[{_mask(words)}]"
    return prefix + _mask(rest)


def mask_line_commands(line: str) -> str:
    """`line` with every command on it as `mask_command` shows it."""
    if len(line) > MAX_LINE:
        line = line[:MAX_LINE] + MASK
    strings = _strings(line)
    outside: list[str] = []
    at = 0
    for s in strings:
        outside += [line[at:s.start], s.quote * 2]
        at = s.end
    bare = "".join([*outside, line[at:]])
    m = PREFIX_RE.match(bare)
    if reads_as_command(bare[m.end():] if m is not None else bare):
        return _mask_whole(line)
    out: list[str] = []
    at = i = 0
    while i < len(strings):
        # The words of a list: strings with nothing but a separator between them. One with a `:`
        # after it is the next key of a JSON object.
        j = i + 1
        while (j < len(strings)
               and LIST_COMMA_RE.fullmatch(line, strings[j - 1].end, strings[j].start)
               and not KEY_END_RE.match(line, strings[j].end)):
            j += 1
        run = strings[i:j]
        texts = [ESCAPED_QUOTE_RE.sub(r"\1", s.text) for s in run]
        spaced = any(re.search(r"\s", t) for t in texts)
        if (any(map(_is_flag, texts)) and (len(run) > 1 or not spaced)
                or len(run) > 1 and not spaced and not SCHEMES.issuperset(texts)
                and PROGRAM_START_RE.search(" ".join(texts))):
            first, last = run[0], run[-1]
            close = last.quote if last.closed else ""
            out += [line[at:first.start], first.quote, _mask(texts), close]
            at = last.end
        else:
            for s, text in zip(run, texts, strict=True):
                parts = [p.strip() for p in ADJACENT_RE[s.quote].split(text)]
                if reads_as_command(" ".join(parts)):
                    close = s.quote if s.closed else ""
                    shown = _mask(parts if len(parts) > 1 else text)
                    out += [line[at:s.start], s.quote, shown, close]
                    at = s.end
        i = j
    return "".join([*out, line[at:]])


def _is_flag(word: str) -> bool:
    return re.match(r"--?[A-Za-z]", word) is not None


def safe_excerpt(text: str, redact: Callable[[str], str] = redact_text) -> str:
    """Repository text as a stored excerpt may show it: commands masked, then what the secret
    rules, a bearer token or a secret-named key or flag marks. `redact` is the caller's own
    pass over free text (`scrub_text` makes URLs safe too)."""
    lines = text.split("\n")
    masked = [mask_line_commands(ln) for ln in lines]
    raws = [m.raw for m in scan_text("", text, mask=True)]
    out = mask_bearer_tokens(redact("\n".join(masked)))
    out = "\n".join(mask_named_values(ln) for ln in out.split("\n"))
    if masked != lines:  # one mark for a masked part, whichever rule hid it
        out = MARKER_RE.sub(MASK, out)
    out = replace_raws(out, raws)
    return MASK if raw_survives(out, raws) else out
