"""Passwords a line gives by their place alone (UNVAR-280).

Windows administration scripts log in with commands and calls that name no password: the word
after a share in `net use`, the value after `/rp`, the last argument of `MapNetworkDrive`. No
secret rule and no flag marks such a value, so each form is listed here:

- `net use [device] \\\\host\\share <password> /user:<name>` and `net user <name> <password>`:
  every word that is no device, share, switch, name or variable is hidden;
- a `/pass`, `/password`, `/pwd` or `/rp` switch, and `/p` of the programs that log in with it;
- a call that takes the user and the password as its own arguments, when the password is a
  string literal. It is hidden to the last such quote on the line, so an escaped quote inside
  it shows nothing of it.

Reading has a limit for each line, since a line may be a whole bundle or be written to be slow:
past it the rest of the line is hidden."""

from __future__ import annotations

import re

from unvarnish.scanners.command_mask import MASK

# A word of a cmd.exe command: a quoted part may hold spaces.
_WORD_RE = re.compile(r'(?:"[^"]*"?|[^\s"])+')
# Prose says "net use" too: what follows is a device, a share, a switch or a variable.
_NET_USE_RE = re.compile(
    r"(?i)\bnet1?(?:\.exe)?\"?\s+use\s+(?=(?:[a-z]|lpt\d):(?:\s|$)|\*|\"?\\\\|/|%|!|\$)")
_NET_USER_RE = re.compile(
    r"(?i)(?:^\s*@?|[&|(\"'`]\s*|/[ck]\s+|\b(?:do|else|call|start|runas)\s+)"
    r"(?:[\w%:\\]{1,80}\\)?net1?(?:\.exe)?\s+user\s+")
_VARIABLE = r"(?:%[^%\s]{1,80}%|%%?~?\w|![^!\s]{1,80}!|\$\{?[\w:]{1,80}\}?)"
_SHOWN_RE = re.compile(
    rf"(?i)(?:(?:[a-z]|lpt\d):|\*|\"?\\\\.*|\"?/[a-z].*|"
    rf"\"?{_VARIABLE}(?:\\.*)?\"?|[&|]{{1,2}})",
    re.DOTALL)
_END_RE = re.compile(r"&&?|\|\|?|\)")
_REDIRECT_RE = re.compile(r"\d?>>?(.*)", re.DOTALL)
_SWITCH_RE = re.compile(
    r"(?i)((?<=[\s\"'])/(?:rp|pass|password|pwd)(?:\s*[:=]\s*|\s+))(?![/\s%!$])"
    r"(\"[^\"]*\"?|[^\s\"]+)")
_P_SWITCH_RE = re.compile(r"(?i)((?<=\s)[/-]p(?:\s*:\s*|\s+))(?![/\s%!$])(\"[^\"]*\"?|[^\s\"]+)")
_P_PROGRAM_RE = re.compile(
    r"(?i)\b(?:schtasks|taskkill|tasklist|systeminfo|getmac|driverquery|openfiles|gpresult"
    r"|eventcreate|waitfor|winrs)\b")
# The call, and which of its arguments (from 0) is a password when it is a string:
# `conn.Open dsn, user, password`, `http.open(method, url, async, user, password)`.
_CALLS: dict[str, tuple[int, ...]] = {
    "mapnetworkdrive": (4,), "networkcredential": (1,), "setcredentials": (1,),
    "connectserver": (3,), "opendsobject": (2,), "open": (2, 4), "connect": (2,)}
_CALL_RE = re.compile(
    rf"(?i)(?<![\w$])(?<!window\.)(?:{'|'.join(_CALLS)})(?=\s*\(|\s+[\"\w])[ \t]*\(?")
_CLOSES_RE = re.compile(r"\s*(?:[,);]|$)")
_QUOTES = "\"'"
# A second argument that is a file mode makes the call an ordinary one: Perl's
# `open($f, '<', 'path')`, `codecs.open(path, "r", "utf-8")`.
_MODE_RE = re.compile(r"[<>+|-]{1,3}[^\"']*|[rwabxt+]{1,3}")
MAX_LINE = 20_000  # nothing past it is ever shown (`line_mask.MAX_LINE`)
MAX_CALL = 2_000  # how far a call's arguments are read
# How much of a line's calls is read in all: calls that never close would each be followed for
# MAX_CALL. Past it the rest of the line is hidden, since nothing there was judged.
MAX_CALLS = 5 * MAX_LINE
# The same for `net` commands that nothing ends: each would be followed to the line's end.
MAX_COMMANDS = 2 * MAX_LINE


def _hide(word: str) -> str:
    """The mask, with the quotes the word has: a string that ends here still ends."""
    start = '"' if word.startswith('"') else ""
    return start + MASK + ('"' if len(word) > 1 and word.endswith('"') else "")


def _mask_words(line: str, command: re.Pattern[str], names: int) -> str:
    """Each `net` command of the line, with every word hidden that is neither one of its first
    `names` words, switches aside, nor known to be harmless."""
    out, at, spent = [], 0, 0
    for start in command.finditer(line):
        begin = read = max(at, start.end())
        if spent > MAX_COMMANDS:
            return "".join([*out, line[at:start.end()], MASK])
        left, file_next = names, False
        for m in _WORD_RE.finditer(line, begin):
            word, read = m.group(0), m.end()
            if _END_RE.fullmatch(word):
                break
            if file_next:  # `2> nul`
                file_next = False
                continue
            if redirect := _REDIRECT_RE.fullmatch(word):
                file_next = not redirect.group(1)
                continue
            if left and not word.lstrip('"').startswith("/"):
                left -= 1  # the name, which may be a variable (`net user %1 <password>`)
                continue
            if _SHOWN_RE.fullmatch(word):
                continue
            out += [line[at:m.start()], _hide(word)]
            at = m.end()
        spent += read - begin
    return "".join([*out, line[at:]])


def _string_end(line: str, start: int, stop: int) -> int:
    """Just past the string literal that opens at `start`, or `stop` when it goes on past it.
    A backslash escapes a quote only when the string goes on after it: Visual Basic paths end
    in one (`"C:\\share\\"`)."""
    quote, i = line[start], start + 1
    while i < stop:
        if line[i] == "\\" and i + 1 < len(line):
            if line[i + 1] != quote or not _CLOSES_RE.match(line, i + 2):
                i += 2
                continue
            return i + 2
        if line[i] == quote:
            if line[i + 1:i + 2] != quote:
                return i + 1
            i += 1  # a doubled quote is one quote of the text
        i += 1
    return stop


def _call_password(line: str, start: int,
                   places: tuple[int, ...]) -> tuple[tuple[int, int] | None, int]:
    """Where the text of a call's password literal is, from its first argument at `start`, and
    how far the line was read to tell."""
    argument, depth, i = 0, 0, start
    blank = True  # nothing of this argument read yet
    stop = min(len(line), start + MAX_CALL)
    while i < stop:
        c = line[i]
        if c in _QUOTES:
            if blank and argument in places:
                end = line.rfind(c, i + 1)
                return (i + 1, end if end > i else len(line)), i
            end = _string_end(line, i, stop)
            if blank and argument == 1 and _MODE_RE.fullmatch(line, i + 1, end - 1):
                return None, i
            i, blank = end, False
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return None, i
        elif c == "," and not depth:
            argument, blank = argument + 1, True
            if argument > places[-1]:
                return None, i
        elif c == ";" and not depth:
            return None, i
        if c != "," and not c.isspace():
            blank = False
        i += 1
    return None, i


def mask_positional(line: str) -> str:
    """A line of code or of a script, with each password it gives by position hidden."""
    line, rest = line[:MAX_LINE], line[MAX_LINE:]
    line = _mask_words(_mask_words(line, _NET_USE_RE, 0), _NET_USER_RE, 1)
    if "/" in line:
        line = _SWITCH_RE.sub(lambda m: m.group(1) + _hide(m.group(2)), line)
        if _P_PROGRAM_RE.search(line):
            line = _P_SWITCH_RE.sub(lambda m: m.group(1) + _hide(m.group(2)), line)
    at = spent = 0
    while m := _CALL_RE.search(line, at):
        at = m.end()
        name = re.sub(r"\W", "", m.group(0)).lower()
        found, read = _call_password(line, at, _CALLS[name])
        spent += read - at
        if spent > MAX_CALLS:
            return line[:at] + MASK
        if found and found[1] > found[0]:
            line = f"{line[:found[0]]}{MASK}{line[found[1]:]}"
            at = found[0]
    return line + rest


def mask_positional_text(text: str) -> str:
    """Text of several lines, such as an excerpt a model quoted, with each line masked."""
    return "\n".join(mask_positional(line) for line in text.split("\n"))
