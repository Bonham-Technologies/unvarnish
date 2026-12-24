"""The environment variables a tool's code reads, and where they are documented (UNVAR-253).

Names only: a read's default is looked at to say that there is one, and never kept. Read from
the source text with one pattern per way of asking, outside comments and docstrings, for
Python, JavaScript and TypeScript, Go, Ruby, PHP, C# and Rust. A name built at run time
(`os.environ[key]`) is counted, not listed. A pattern can match inside a string of the
program (docs/known-issues.md)."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from unvarnish.scanners.command_mask import LONG_TOKEN, readable
from unvarnish.scanners.secrets import DocSpans, redact_text

MAX_LINE_CHARS = 4000  # longer lines are minified bundles
TAIL_CHARS = 400  # how far after a name its default is looked for

JS_LANGUAGES = {"javascript", "typescript", "tsx", "vue", "svelte"}
FAMILIES = {"python": "python", "go": "go", "ruby": "ruby", "php": "php", "c_sharp": "c_sharp",
            "rust": "rust", **dict.fromkeys(JS_LANGUAGES, "js")}

# Set by the operating system, the shell, the runtime or a CI service on every machine: listed
# when read, never counted undocumented. A closed list, kept short on purpose.
SYSTEM_NAMES = frozenset("""
    HOME PATH USER USERNAME LOGNAME SHELL PWD OLDPWD TMPDIR TMP TEMP LANG LANGUAGE TZ TERM
    COLUMNS LINES HOSTNAME DISPLAY EDITOR PAGER VIRTUAL_ENV PYTHONPATH NODE_ENV CI
    USERPROFILE APPDATA LOCALAPPDATA PROGRAMDATA PROGRAMFILES SYSTEMROOT WINDIR COMSPEC
    HOMEDRIVE HOMEPATH OUT_DIR
""".split())
SYSTEM_PREFIXES = ("LC_", "XDG_", "npm_", "CARGO_PKG_")
VITE_NAMES = frozenset({"MODE", "DEV", "PROD", "SSR", "BASE_URL"})  # Vite's own constants

_NAME = r"[A-Za-z_]\w{0,127}+"
_S = r"\s{0,80}+"
NAME_RE = re.compile(_NAME)
# A quoted name and the character after it: anything but the end of the argument makes the
# name an expression (`"APP_" + key`).
LITERAL_RE = re.compile(rf"{_S}(?:default{_S}={_S})?[rubRUB@]{{0,2}}([\"'`])({_NAME})\1{_S}")
EMPTY_CALL_RE = re.compile(rf"{_S}\)")
CLOSING_RE = re.compile(r"(?:,[^()\n]{0,200}+)?+[)\]]?")  # to the end of a read's arguments
QUOTED_RE = re.compile(rf"{_S}[rubRUB@]{{0,2}}([\"'`])[^\"'`$\\\n]{{0,200}}+\1{_S}[)\],]")

# What opens a read; the name follows, quoted.
CALLS: dict[str, re.Pattern[str]] = {
    "python": re.compile(rf"(?<![\w.])(?:_?os{_S}\.{_S})?(?:environb?{_S}(?:\["
                         rf"|\.{_S}(?:get|setdefault){_S}\()|getenvb?{_S}\()"),
    "js": re.compile(rf"\b(?:process{_S}\.{_S}env|import\.meta\.env|Bun\.env){_S}(?:\?\.)?+\["
                     rf"|\bDeno\.env\.get{_S}\("),
    "go": re.compile(rf"\b(?:os|syscall)\.(?:Getenv|LookupEnv){_S}\("),
    "ruby": re.compile(rf"(?<![\w:.])ENV{_S}(?:\[|\.{_S}fetch{_S}\(?+)"),
    "php": re.compile(rf"(?<![\w>:$])(?:getenv|env){_S}\(|\$_ENV{_S}\["),
    "c_sharp": re.compile(rf"\bEnvironment{_S}\.{_S}GetEnvironmentVariable{_S}\("),
    "rust": re.compile(rf"\b(?:env|dotenvy?)::var(?:_os)?{_S}\(|\b(?:option_)?env!{_S}\("),
}
# Reads by attribute, `process.env.NAME`, and `"NAME" in os.environ`.
ATTRIBUTE_RE = re.compile(rf"\b(process{_S}\.{_S}env|import\.meta\.env|Bun\.env){_S}\??\.{_S}"
                          rf"({_NAME})")
MEMBER_RE = re.compile(rf"([\"'])({_NAME})\1\s{{1,20}}+(?:not\s{{1,20}}+)?in\s{{1,20}}+_?os\."
                       r"environ\b")
# `const { A, B: b = "x" } = process.env`
DESTRUCTURE_RE = re.compile(rf"\b(?:const|let|var){_S}\{{([^{{}}]{{1,2000}}+)\}}{_S}={_S}"
                            rf"(?:process{_S}\.{_S}env|import\.meta\.env|Bun\.env)\b(?!{_S}[.\[])")
PART_RE = re.compile(rf"{_S}({_NAME}){_S}(?::{_S}{_NAME}{_S})?+(=)?")
# `environ` and `getenv` alone are the os module's only where the file imports them from it.
OS_IMPORT_RE = re.compile(r"(?m)^[ \t]{0,80}+from[ \t]{1,20}+os[ \t]{1,20}+import\b"
                          r"[^#\n(]{0,400}+(?:\([^)]{0,400}\))?")
# A cheap first look, so a file that asks for nothing costs one search.
HINT_RE = re.compile(r"environ|getenv|GetEnv|Getenv|LookupEnv|\.env\b|\bENV\b|\benv\b")

_NOTHING = r"(?!None\b|null\b|undefined\b|nil\b|!|throw\b)"
SECOND_ARG_RE = re.compile(rf"{_S},{_S}(?:default{_S}={_S})?{_NOTHING}[^\s)]")
FALLBACKS: dict[str, re.Pattern[str]] = {  # after the read's closing bracket
    "python": re.compile(rf"{_S}\)?{_S}or\b{_S}{_NOTHING}\S"),
    "js": re.compile(rf"{_S}!?\)?{_S}(?:\|\||\?\?)=?{_S}{_NOTHING}\S"),
    "ruby": re.compile(rf"{_S}(?:\|\||\bor\b|\{{|\bdo\b)=?{_S}{_NOTHING}\S"),
    "php": re.compile(rf"{_S}(?:\?:|\?\?|\|\|){_S}{_NOTHING}\S"),
    "c_sharp": re.compile(rf"{_S}\?\?{_S}{_NOTHING}\S"),
    "rust": re.compile(rf"(?:{_S}\.{_S}(?:ok|as_deref|as_ref)\(\)){{0,3}}+{_S}\.{_S}"
                       r"(?:unwrap_or(?:_else|_default)?|map_or(?:_else)?)\((?![^\n]{0,60}"
                       r"(?:panic!|exit\())"),
}
# Calls whose second argument is the default; PHP's getenv takes a flag there.
DEFAULT_ARG_RE = re.compile(rf"get{_S}\(\Z|setdefault{_S}\(\Z|getenvb?{_S}\(\Z|fetch{_S}\(?\Z"
                            rf"|\benv{_S}\(\Z")
NEGATED_RE = re.compile(r"(?:!|\bnot\s{1,20})\Z")  # `if (!process.env.A || ...)` is a check
WRITE_RE = re.compile(rf"{_S}(?:[+.]?=(?![=>~]))")
DELETE_RE = re.compile(r"\bdel(?:ete)?\s{1,20}\Z")


@dataclass(frozen=True)
class EnvRead:
    name: str | None  # None: computed at run time
    line: int
    has_default: bool = False


def is_system_name(name: str) -> bool:
    return name.upper() in SYSTEM_NAMES or name.startswith(SYSTEM_PREFIXES)


def code_text(text: str, language: str) -> str:
    """`text` with its comments, docstrings and overlong lines blanked, every other column and
    line number kept."""
    lines = text.split("\n")
    spans = DocSpans(language, lines)
    out: list[str] = []
    for i, line in enumerate(lines):
        found = spans.spans(i)
        if len(line) > MAX_LINE_CHARS:
            out.append("")
            continue
        for start, end in found:
            line = line[:start] + " " * (end - start) + line[end:]
        out.append(line)
    return "\n".join(out)


def line_finder(text: str) -> Callable[[int], int]:
    """The line number of an offset in `text`, found once for every offset asked about."""
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    return lambda offset: bisect.bisect_right(starts, offset)


def _is_name(name: str) -> bool:
    """Whether a name can be shown: a key pasted where its variable's name belongs
    (`os.getenv("AKIA...")`) is not one."""
    if len(name) >= LONG_TOKEN and re.search(r"\d", name) and not readable(name):
        return False
    return redact_text(name) == name


def _bracketed(family: str, code: str, opened: re.Match[str]) -> tuple[str | None, bool] | None:
    """(name, has a default) of the read `opened` starts; None when it reads no variable."""
    call = opened.group(0)
    literal = LITERAL_RE.match(code, opened.end())
    if literal is None or not (code.startswith((")", "]", ","), literal.end())
                               or family == "ruby" and call.endswith("fetch ")):
        if QUOTED_RE.match(code, opened.end()) or EMPTY_CALL_RE.match(code, opened.end()):
            return None  # a name no shell sets, or PHP's `getenv()`: every variable
        return None, False
    name = literal.group(2)
    if "setdefault" in call or (DEFAULT_ARG_RE.search(call) and not
                                (family == "php" and "getenv" in call)
                                and SECOND_ARG_RE.match(code, literal.end())):
        return name, True
    after = CLOSING_RE.match(code, literal.end()).end()
    before = code[max(0, opened.start() - 24):opened.start()]
    if call.endswith("[") and (WRITE_RE.match(code, after) or DELETE_RE.search(before)):
        return None
    return name, _falls_back(family, code, opened.start(), after)


def _falls_back(family: str, code: str, start: int, after: int) -> bool:
    pattern = FALLBACKS.get(family)
    return (pattern is not None and not NEGATED_RE.search(code[max(0, start - 24):start])
            and pattern.match(code[after:after + TAIL_CHARS]) is not None)


def _attributes(code: str) -> Iterator[tuple[int, str, bool]]:
    for m in ATTRIBUTE_RE.finditer(code):
        before = code[max(0, m.start() - 24):m.start()]
        if (WRITE_RE.match(code, m.end()) or DELETE_RE.search(before)
                or m.group(1).startswith("import") and m.group(2) in VITE_NAMES):
            continue
        yield m.start(), m.group(2), _falls_back("js", code, m.start(), m.end())
    for m in DESTRUCTURE_RE.finditer(code):
        at = m.start(1)
        for part in m.group(1).split(","):
            named = PART_RE.match(part)
            if named is not None:
                yield at + named.start(1), named.group(1), named.group(2) is not None
            at += len(part) + 1


def env_reads(text: str, language: str) -> list[EnvRead]:
    """Every environment variable read in `text`, in order."""
    family = FAMILIES.get(language)
    if family is None or not HINT_RE.search(text):
        return []
    code = code_text(text, language)
    found: list[tuple[int, str | None, bool]] = []
    bare = family != "python" or any(
        re.search(r"\b(?:environb?|getenvb?)\b|\*", m.group(0))
        for m in OS_IMPORT_RE.finditer(code))
    for opened in CALLS[family].finditer(code):
        if not bare and not opened.group(0).lstrip("_").startswith("os"):
            continue
        read = _bracketed(family, code, opened)
        if read is not None:
            found.append((opened.start(), *read))
    if family == "js":
        found += _attributes(code)
    elif family == "python":
        found += [(m.start(), m.group(2), False) for m in MEMBER_RE.finditer(code)]
    if not found:
        return []
    line_at = line_finder(code)
    # Once per name: the check is a secret scan, and a file can read one name on every line.
    shown = {name for name in {name for _, name, _ in found} if name and _is_name(name)}
    return [EnvRead(name if name in shown else None, line_at(at), default)
            for at, name, default in sorted(found, key=lambda r: r[0])]


# --- where a name is documented ------------------------------------------------------------------

TEMPLATE_NAME_RE = re.compile(
    r"(?i)(?:\.env(?:\.[\w-]{1,40}){0,3}\.(?:example|sample|template|dist)"
    r"|(?:example|sample|template)\.env|env\.(?:example|sample|template))")
TEMPLATE_LINE_RE = re.compile(rf"(?m)^[ \t]{{0,20}}+(?:#[# \t]{{0,20}}+)?(?:export[ \t]{{1,20}}+)?"
                              rf"({_NAME})[ \t]{{0,20}}+=")
WORD_RE = re.compile(r"(?<!\w)[A-Za-z_]\w{0,127}+")


def is_template(name: str) -> bool:
    """`.env.example`, `.env.sample` and the other names an env template goes by."""
    return TEMPLATE_NAME_RE.fullmatch(name) is not None


def template_names(text: str) -> set[str]:
    """The names an env template sets, commented-out ones included (`# NAME=`)."""
    return set(TEMPLATE_LINE_RE.findall(text))


def words(text: str) -> set[str]:
    """Every whole word of a README."""
    return set(WORD_RE.findall(text))
