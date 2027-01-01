"""Passwords in keyword connection strings, and in `<add key="..." value="...">` (UNVAR-286).

A URL names its password by place (`scheme://user:pass@host`, a regex in `secrets`). A keyword
connection string names it by key, among others that say what the string is:

- `Server=db1;Database=erp;User Id=sa;Password=...` (.NET, ODBC, OLE DB, pyodbc), and a JDBC
  URL's `;user=sa;password=...`: pairs parted by `;`;
- `jdbc:postgresql://db1/erp?user=app&password=...`: a URL's query;
- `host=db1 dbname=erp user=app password=...` (libpq): pairs parted by blanks.

One line is read at a time. The password's value ends at its separator or where the string it
is in closes, so the line's quoted strings are found first. Only a key named as a password, in
a string that also holds a key or URL of a database, is read. Every step is one pass over the
line, or a lookup in what such a pass found, so a long hostile line costs its length."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

Span = tuple[int, int]

# The password's key. `Password`, `Pwd`, and Access's `Jet OLEDB:Database Password`; not a
# longer name (`trustStorePassword`), nor a flag (`--password`).
PASSWORD_KEY_RE = re.compile(
    r"(?i)(?<![\w.$-])(?:(?:jet[ \t]oledb:)?database[ \t]|user[ \t])?(?:password|pwd)"
    r"[ \t]{0,8}=(?![=>~])[ \t]{0,8}")
# The keys that say a string is a database's.
CONTEXT_RE = re.compile(
    r"(?i)(?<![\w.$-])(?:server|data[ \t]source|network[ \t]address|host(?:addr)?|dbname|driver"
    r"|provider|database(?:name)?|initial[ \t]catalog|user[ \t]?id|uid|dsn)[ \t]{0,8}="
    r"(?![=>~])")
URL_RE = re.compile(
    r"(?i)(?<![\w.$-])(?:jdbc:|(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqp"
    r"|mssql|sqlserver)://)")
# A key no programming language can assign to (it holds a blank), so that text outside quotes
# in source code is a connection string, however it is written (see `_reads_as_code`).
WORDY_KEY_RE = re.compile(
    r"(?i)(?<![\w.$-])(?:data[ \t]source|network[ \t]address|initial[ \t]catalog|user[ \t]id)"
    r"[ \t]{0,8}=")

# An opening quote: not an apostrophe inside a word, unless the word is a string's prefix
# (`f'...'`, `N'...'`).
QUOTE_RE = re.compile(
    r"\\[\"']|[\"`]|(?:(?<!\w)|(?<=(?<!\w)[bBfFnNrRuU])|(?<=(?<!\w)[bBfFrR]{2}))'|&quot;|&apos;")
# What is left of a string after each opening quote. A backslash escapes a character and a
# doubled quote with text after it stays inside, as the quoted-value rules in `secrets` read it.
_REST = {
    '"': re.compile(r'(?:[^"\\]|\\.?|""(?=[^\s"]))*+'),
    "'": re.compile(r"(?:[^'\\]|\\.?|''(?=[^\s']))*+"),
    "`": re.compile(r"(?:[^`\\]|\\.?)*+"),
    '\\"': re.compile(r'(?:[^"\\]|\\(?!"))*+'),
    "\\'": re.compile(r"(?:[^'\\]|\\(?!'))*+"),
    "&quot;": re.compile(r'(?:[^"<&]|&(?!quot;))*+'),
    "&apos;": re.compile(r"(?:[^'<&]|&(?!apos;))*+"),
}
# What opens a connection string inside another string (`docker run -e 'Server=...'`, an
# Entity Framework `provider connection string=&quot;data source=...`): a quote that follows
# what a closing quote never does.
NESTED_RE = re.compile(
    r"(?<=[\s=(\[{,:;>])(?:\\[\"']|[\"'`]|&quot;|&apos;)"
    r"(?=[ \t]{0,8}(?:jdbc:|[A-Za-z][\w .:-]{0,63}=))")
# Where text outside quotes stops being the string: a closing tag or comment.
END_RE = re.compile(r"</|[ \t]-->|[ \t]\*/")

_ENTITY = r"&(?:amp|lt|gt|quot|apos|#\d{1,7}|#[xX][0-9A-Fa-f]{1,6});"
_PAIRS_VALUE_RE = re.compile(rf"(?:{_ENTITY}|[^;])*+")
# A blank ends it, unless another `&name=` shows that the query goes on after it.
_QUERY_VALUE_RE = re.compile(
    r"[^&;\s]*+(?:(?:[ \t][^&;\s=]*+){1,8}+(?=&(?:amp;)?[\w.]{1,64}=))?+")
_WORD_VALUE_RE = re.compile(r"\S*+")
# A value in quotes of its own, each with the closing quote a doubled one is not. Bounded, as is
# the braced one, so that a line of opening marks that never close is not read once for each.
_OWN = r"{0,1024}+)"
_OWN_QUOTES = {
    '"': re.compile(rf'"((?:[^"]|""){_OWN}"'),
    "'": re.compile(rf"'((?:[^'\\]|\\.|''){_OWN}'"),
    '""': re.compile(rf'""((?:[^"]|"(?!")){_OWN}""'),
    "''": re.compile(rf"''((?:[^']|'(?!')){_OWN}''"),
    '\\"': re.compile(rf'\\"((?:[^"\\]|\\(?!")){_OWN}\\"'),
    "\\'": re.compile(rf"\\'((?:[^'\\]|\\(?!')){_OWN}\\'"),
    "&quot;": re.compile(rf"&quot;((?:[^&]|&(?!quot;)){_OWN}&quot;"),
    "&apos;": re.compile(rf"&apos;((?:[^&]|&(?!apos;)){_OWN}&apos;"),
}
_BRACED_RE = re.compile(r"\{((?:[^}]|\}\}){0,256}+)\}")  # ODBC: `PWD={a;b}}c}`
_VALUE_END_RE = re.compile(r"[;&\s\\\"'`]|$")
_ANOTHER_PAIR_RE = re.compile(r"(?<![ \t])[ \t]++[A-Za-z_]\w{0,63}+[ \t]{0,8}=")

# A value filled in later: a format or template field (`{pw}`, `{0}`, `{cfg['pw']}`, `#{Pw}#`),
# `%PASSWORD%`, `%s`, `__PASSWORD__`, `[password]`, `&lt;password&gt;`, `DB_PASSWORD`, a SQL
# parameter (`@Password`), a Swift `\(pw)`, a batch file's `!PW!`, a shell's `cat file` in
# backticks, or a Key Vault reference.
_PART = r"(?:\??\.\w++|\[[^\[\]]*+\]|(?:<[\w.]{1,64}>)?\([^()]*+\))"  # `.pw`, `[0]`, `<T>()`
_FIELD_RE = re.compile(
    r"[#$@%]?\{++[ \t]*+(?:await[ \t]++|\([Ss]tring\))?+"
    r"(?:\d*+(?:,-?\d{1,3})?|'.' ?\* ?[^{}]*+"  # `{0,10}`, `{'*' * len(pw)}`
    rf"|[A-Za-z_]\w*+(?:\.\w++)++!|[A-Za-z_]\w*+{_PART}*+"  # `{cfg.Password!}`
    r"(?:[ \t]++(?:or|if|\?\??|\|\|)[ \t][^{}]*+)?+)[ \t]*+"  # `{pw or ''}`, `{pw ?? ""}`
    r"(?:![rsa])?(?::(?:#?\?|[\w.,<>^+%-]{0,16}))?\}++#?")
# A field cut at the string's own quote: `{cfg["pw"]}`, `{cfg.get("pw")}`.
_CUT_FIELD_RE = re.compile(
    rf"[#$@%]?\{{++[ \t]*+[A-Za-z_]\w*+{_PART}*+(?:\[|(?:<[\w.]{{1,64}}>)?\()")
# Part of a regular expression that reads or hides a connection string: `Password=([^;]+)`,
# `[a-z]{8,}`, `\d+`.
_PATTERN_RE = re.compile(
    r"\)?\(?(?:\?(?:[:=!]|P?<\w{1,64}>))?(?:\[(?:\^|\\{1,2}[SsWwDd]).*|\.[*+].*"
    r"|\[\w-\w[^\[\]]{0,64}\](?:[+*]|\{\d).*|\\{1,2}[SsWwDd][*+{].*)")
_TOKEN_RE = re.compile(
    r"%[\w .-]{1,64}%|%(?:\d\$|\[\d\]|\(\w{1,64}\))?[+#-]?(?:\*|\d{1,3})?(?:\.(?:\*|\d{1,3}))?"
    r"l{0,2}[sdvqr]|\\\(.{0,256}\)|\.{3}"
    r"|[@:](?:\w{1,64}_|[Dd]b|[Uu]ser)?(?i:password|passwd|pwd|pw)"
    r"|[#$]\{[^}]{0,256}+\}#?|__\w{1,64}__|\[[\w -]{1,64}\]"
    r"|&lt;.{0,64}&gt;|#\w{1,64}#|![A-Z][A-Z\d_]{0,63}!|`.*|@Microsoft\.KeyVault\(.*"
    r"|(?-i:[A-Z_]{0,64}(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN)[A-Z_]{0,64})")
# What may follow a field in a message or a `repr`, where the value has no end of its own:
# `%s\n`, `{password}, `, `{self.password})`, `%s]`, `{1}.`, `... is required`, `{pw[:2]}***`.
# Text right after one is a value's. One may stand in brackets: `[{}]`, `({})`.
_AFTER_FIELD = r"(?:[.\]}>:!?/|'\"*]|%n)*+(?:[\s,)\\].*)?"
_FIELD_IN_TEXT_RE = re.compile(
    rf"[\[(]?(?:{_FIELD_RE.pattern}|{_TOKEN_RE.pattern}){_AFTER_FIELD}")
# The stand-ins of connection string documentation and of log messages, and a value this code
# has redacted. Nothing may follow the words: `MyPass!99` is a password.
_STAND_IN_RE = re.compile(r"(?i)(?:my|your)[ _-]?(?:secure[ _-]?)?(?:password|pass|pwd|pw)"
                          r"(?:[ _-]?here)?|p|pw|pwd|pass|passwd|yes|no|required"
                          r"|redacted|hidden|masked|removed|\((?:redacted|hidden|masked|removed)\)"
                          r"|\S{0,4}…\[redacted.*")
# A string that is one pair and its `;`, as where each pair has a line of its own
# (`"UID=sa;"`, `"PWD=...;"`): that `;` says a connection string is being put together.
_ONE_PAIR_RE = re.compile(r";[^;=]*+=[^;]*+;?|[^;=]*+=[^;]*+;")
# A name in code, not a value: `host = cfg.host; password = cfg.password`, `row[1]`, or the
# start of a call cut at a quote (`doc.getElementById(`).
_CODE_NAME_RE = re.compile(r"[A-Za-z_]\w*+(?:(?:\.[A-Za-z_]\w*+)++(?:\(.*)?|\[\w*+\])")
# A call in code, where nothing quotes the text: `host = h; password = get_password()`.
_CALL_RE = re.compile(r"[A-Za-z_][\w.]*+\(.*\)")


def is_filled_in_later(value: str) -> bool:
    """Whether a password's value is a field, a token or a stand-in, not a password."""
    v = value.strip()
    return any(r.fullmatch(v) for r in (_FIELD_IN_TEXT_RE, _CUT_FIELD_RE, _PATTERN_RE,
                                        _STAND_IN_RE))


@dataclass(frozen=True)
class _Region:
    start: int
    end: int
    quoted: bool
    code: bool = False  # in backticks: a comment's or Markdown's code, as often as a string


def _quoted_regions(line: str) -> list[_Region]:
    """What is inside each of the line's quoted strings, left to right, none overlapping."""
    out: list[_Region] = []
    pos = 0
    while (m := QUOTE_RE.search(line, pos)) is not None:
        rest = _REST[m.group(0)].match(line, m.end())
        end = rest.end() if rest is not None else len(line)
        out.append(_Region(m.end(), end, True, m.group(0) == "`"))
        pos = end + 1  # past the closing quote: it opens nothing
        if line.startswith(m.group(0), end):
            pos = end + len(m.group(0))
    return out


def _nested_regions(line: str, outer: list[_Region]) -> list[_Region]:
    """The connection strings quoted inside a longer string, by start. One whose quote an
    earlier one of the same kind already holds is part of that one, so each kind of quote
    reads the line once."""
    starts = [r.start for r in outer]
    held: dict[str, int] = {}
    out: list[_Region] = []
    for m in NESTED_RE.finditer(line):
        i = bisect_right(starts, m.start()) - 1
        if i < 0 or m.end() > outer[i].end or m.start() < held.get(m.group(0), 0):
            continue
        rest = _REST[m.group(0)].match(line, m.end(), outer[i].end)
        end = rest.end() if rest is not None else outer[i].end
        held[m.group(0)] = end
        out.append(_Region(m.end(), end, True))
    return out


class _Line:
    """One line's strings and keys, each found in one pass and looked up by position."""

    def __init__(self, line: str, loose: bool, free: bool) -> None:
        self.line, self.loose, self.free = line, loose, free
        self.outer = _quoted_regions(line)
        self.outer_starts = [r.start for r in self.outer]
        self.nested = _nested_regions(line, self.outer)
        self.nested_starts = [r.start for r in self.nested]
        self.context = [m.start() for m in CONTEXT_RE.finditer(line)]
        self.urls = [m.start() for m in URL_RE.finditer(line)]
        self.wordy = [m.start() for m in WORDY_KEY_RE.finditer(line)]
        self.ends = [m.start() for m in END_RE.finditer(line)]

    def region(self, at: int) -> _Region:
        """The string that holds the key at `at`, or the text around it outside quotes: in
        source code between two strings, elsewhere to the end of the line, where a quote may
        be part of a value."""
        i = bisect_right(self.nested_starts, at) - 1
        # a nested string may hold another that closed before `at`: look a few back
        for r in reversed(self.nested[max(0, i - 3):i + 1]):
            if at < r.end:
                return r
        i = bisect_right(self.outer_starts, at) - 1
        if i >= 0 and at < self.outer[i].end:
            return self.outer[i]
        start = self.outer[i].end if i >= 0 else 0
        end = len(self.line)
        if not self.loose and i + 1 < len(self.outer):
            end = self.outer[i + 1].start
        j = bisect_left(self.ends, at)
        if j < len(self.ends):
            end = min(end, self.ends[j])
        return _Region(start, end, False)

    @staticmethod
    def _any(found: list[int], start: int, end: int) -> bool:
        i = bisect_left(found, start)
        return i < len(found) and found[i] < end

    def separator(self, region: _Region, at: int) -> str | None:
        """What parts the pairs around a password key: `;`, `&`, a blank, "" for the first
        pair of its string, or None where the key belongs to no connection string."""
        line, i = self.line, at
        while i > region.start and line[i - 1] in " \t":
            i -= 1
        if i == region.start:
            return ""
        if line.endswith("&amp;", region.start, i) or line[i - 1] in "?&":
            return "&"
        if line[i - 1] == ";":
            return ";"
        if line[i - 1] == ":" and i == at and self._any(self.urls, region.start, at):
            return ";"  # DB2's `jdbc:db2://db1:50000/erp:password=...;`
        if i == at:
            return None
        if self.free or region.quoted and not region.code or self._after_a_pair(region.start, i):
            return " "
        return None

    def _after_a_pair(self, start: int, end: int) -> bool:
        """Whether the word that ends at `end` is a libpq pair (`host=db1`, or the end of
        `options='a b'`), not prose, an argument of a call (`connect(host=h, ...`) or a
        statement (`host=h;string password=p`). It reads that one word, which no other key
        shares."""
        at = end
        while at > start and self.line[at - 1] not in " \t":
            at -= 1
        word = self.line[at:end]
        return (not word.endswith(",") and ";" not in word
                and ("=" in word or word.endswith("'")))

    def holds_database(self, region: _Region, at: int, separator: str) -> bool:
        if separator == "&":  # any web address may have a `host` in its query
            return self._any(self.urls, region.start, at)
        if region.quoted or self.loose:
            return (self._any(self.context, region.start, region.end)
                    or self._any(self.urls, region.start, at)
                    or region.quoted and not region.code and at <= region.start + 1
                    and _ONE_PAIR_RE.fullmatch(self.line, region.start, region.end) is not None)
        return (self.names_a_database(region, at)
                or self._any(self.context, region.start, region.end))

    def names_a_database(self, region: _Region, at: int) -> bool:
        """Whether text outside quotes holds what no code does: a key with a blank, or a URL."""
        return (self._any(self.wordy, region.start, region.end)
                or self._any(self.urls, region.start, at))

    def value(self, region: _Region, at: int, separator: str) -> tuple[Span, int]:
        """The span of the value at `at`, without quotes of its own, and where it ends."""
        line, end = self.line, region.end
        for quote in ("&quot;", "&apos;", '\\"', "\\'", '""', "''", '"', "'"):
            if line.startswith(quote, at):
                if len(quote) == 2 and _VALUE_END_RE.match(line, at + 2, end):
                    return (at, at), at + 2  # `Password='';`, or `\"` and nothing after it
                own = _OWN_QUOTES[quote].match(line, at, end)
                if own is not None and _VALUE_END_RE.match(line, own.end(), end):
                    return own.span(1), own.end()
                break
        if line.startswith("{", at) and not line.startswith("{{", at):
            own = _BRACED_RE.match(line, at, end)
            if own is not None and _VALUE_END_RE.match(line, own.end(), end):
                if not _FIELD_RE.fullmatch(own.group(0)):
                    return own.span(1), own.end()
                if separator == " ":  # `password={pw or ''} port=1`: a field with blanks
                    return own.span(), own.end()
        rule = {"&": _QUERY_VALUE_RE, " ": _WORD_VALUE_RE}.get(separator, _PAIRS_VALUE_RE)
        m = rule.match(line, at, end)
        stop = m.end() if m is not None else at
        if separator == "" and (pair := _ANOTHER_PAIR_RE.search(line, at, stop)) is not None:
            stop = pair.start()  # `password=... host=db1`
        trimmed = at + len(line[at:stop].rstrip())
        return (at, trimmed), stop


def connection_passwords(line: str, *, loose: bool, free: bool = False) -> Iterator[Span]:
    """The span of each password in a keyword connection string on `line`. `loose` for text
    whose connection strings need no quotes: configuration, documentation, free text. In
    source code, text outside quotes must not read as assignments (`host = a; password = b`).
    `free` for text that is masked, never reported: prose around the pairs (`host=db1 and
    password=...`) and a call's arguments are then read too, to err on the side of hiding."""
    read: _Line | None = None
    pos = 0
    while (key := PASSWORD_KEY_RE.search(line, pos)) is not None:
        pos = key.end()
        read = read or _Line(line, loose, free)
        region = read.region(key.start())
        separator = read.separator(region, key.start())
        if separator is None or not read.holds_database(region, key.start(), separator):
            continue
        if not region.quoted and separator in ("", " ") and not key.group(0)[0].islower():
            continue  # `HOST=db1 PASSWORD=...` is an environment, not libpq's lower-case keys
        if not region.quoted and separator in ("", " ") and line.startswith('"', key.end()):
            continue  # an XML attribute beside others: libpq quotes a value with `'`
        (start, end), stop = read.value(region, min(key.end(), region.end), separator)
        pos = max(pos, stop)
        if (region.code or not region.quoted) and not free and (_CALL_RE.fullmatch(line, start, end)
                                  or separator == "" and line.endswith(",", start, end)):
            continue  # code: a call, or the arguments of one (`password=pw, host=h,`)
        if (region.code or not region.quoted) and not free and _reads_as_code(
                line[start:end], spaced=" =" in key.group(0) or key.group(0)[-1] != "=",
                wordy=loose or read.names_a_database(region, key.start())):
            continue
        if end > start and not is_filled_in_later(line[start:end]):
            yield start, end


def _reads_as_code(value: str, *, spaced: bool, wordy: bool) -> bool:
    """Whether a pair outside quotes is as likely an assignment (`host=t;password=u;`), from
    how it is written. `wordy`: something on the line says it is a connection string."""
    named = _CODE_NAME_RE.fullmatch(value) is not None
    return spaced and named or not wordy and (spaced or named or len(value) < 4)


ADD_RE = re.compile(r"(?i)<add(?=\s)")
ATTRIBUTE_RE = re.compile(r"\s++([\w:.-]{1,64}+)\s*+=\s*+(?:\"([^\"<]*+)\"|'([^'<]*+)')")


def add_settings(line: str) -> Iterator[tuple[str, Span]]:
    """(key, span of the value) of each `<add key="..." value="..."/>` on `line`, as .NET
    configuration writes a setting, its attributes in any order."""
    pos = 0
    while (tag := ADD_RE.search(line, pos)) is not None:
        pos = tag.end()
        found: dict[str, Span] = {}
        while (m := ATTRIBUTE_RE.match(line, pos)) is not None:
            found[m.group(1).lower()] = m.span(2) if m.group(2) is not None else m.span(3)
            pos = m.end()
        if "key" in found and "value" in found:
            yield line[slice(*found["key"])], found["value"]
