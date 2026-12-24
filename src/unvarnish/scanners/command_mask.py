"""A command line fit for a report (UNVAR-253): what runs, never a credential it carries.

`mask_command` reads a command as a shell does, token by token, and shows a masked part as
`…`. In order:

1. every value the secrets rules or the deployment redactor recognise;
2. `NAME=value` keeps the name, wherever it stands;
3. a program that takes credentials on its command line (`CREDENTIAL_PROGRAMS`, a closed
   list) keeps its name, its subcommand words and its flag names, and nothing else;
4. for any other program: the value of a flag named after a credential, header values, bearer
   tokens, `user:password` pairs, URL queries, what follows a variable's name (`setx NAME
   <value>`), and any word of eight characters or more that does not plainly read as words,
   numbers, a path, a module, an image or a version (`plain`);
5. text that does not tokenise (an open quote) is its first word and `…`.

`sh -c "..."` is read as the command it holds; any other quoted text of several words is
masked whole. The known gap is a value with nothing to mark it that is short or reads as a
word: `./db.sh -phunter2`, or `./deploy.sh hunter2` (docs/known-issues.md)."""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from unvarnish.scanners.deployment_exposure import (
    raw_survives,
    redact_excerpt,
    replace_raws,
    url_passwords,
)
from unvarnish.scanners.secrets import redact_text, scan_text

MASK = "…"
MAX_COMMAND = 2000  # longer text is not a command anyone reads: its first word is kept
MAX_SHOWN = 200
MAX_DEPTH = 4  # `sh -c "sh -c '...'"`
MAX_WORDS = MAX_SHOWN // 2  # more words than can be shown
LONG_TOKEN = 20
MIXED_RUN = 8

CREDENTIAL_PROGRAMS = frozenset("""
    mysql mysqldump mysqladmin mysqlimport mysqlsh mysqlcheck mysqlpump mysqlslap mycli mariadb
    mariadb-dump mariadb-admin mariadb-import mariadb-check mariadb-backup mariabackup xtrabackup
    psql pg_dump pg_dumpall pg_restore pg_basebackup pg_isready pgcli pgbench createdb
    createuser dropdb dropuser
    mongo mongosh mongodump mongorestore mongoexport mongoimport mongostat
    redis-cli redis-benchmark redli valkey-cli keydb-cli
    curl wget aria2c http https httpie xh
    sshpass sqlcmd bcp sqlplus sqlldr expdp impdp rman db2 osql isql cqlsh clickhouse-client influx
    cypher-shell snowsql
    ldapsearch ldapadd ldapmodify ldapdelete ldappasswd ldapwhoami ldapcompare
    smbclient mount.cifs lftp ftp ncftp openssl htpasswd htdigest chpasswd passwd
    aws az gcloud gsutil bq doctl s3cmd mc rclone restic vault
    zip unzip 7z 7za 7zr rar unrar gpg gpg2 qpdf pdftk ssh-keygen keytool jarsigner
    rabbitmqadmin rabbitmqctl kinit expect echo printf
    mosquitto_pub mosquitto_sub snmpwalk snmpget snmpset ipmitool rpcclient winexe xfreerdp
    rdesktop wpa_passphrase signtool useradd usermod
""".split())
# The subcommand words shown for the programs that have them: the others' first words are
# hosts, databases and passwords.
SUBCOMMAND_WORDS = {"aws": 2, "az": 3, "gcloud": 3, "gsutil": 1, "bq": 1, "doctl": 2,
                    "openssl": 1, "rabbitmqadmin": 1, "rabbitmqctl": 1, "vault": 1, "rclone": 1,
                    "restic": 1, "s3cmd": 1}
# Programs that take credentials for some subcommands only: with one of `LOGIN_WORDS` anywhere
# in the segment they are read as the programs above.
LOGIN_PROGRAMS = frozenset("""
    docker podman nerdctl buildah skopeo oras crane helm npm yarn pnpm bun twine poetry uv flit
    hatch cargo gem composer nuget dotnet gh glab vercel netlify heroku firebase fly flyctl oc
    argocd supabase wrangler
""".split())
LOGIN_WORDS = frozenset({"login", "publish", "upload", "push", "adduser", "auth", "token",
                         "secret", "secrets"})
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh", "busybox"})
# Programs whose arguments are command lines of their own.
RUNNERS = frozenset({"concurrently", "ssh", "su", "runuser", "watch", "eval", "nodemon",
                     "tsc-watch", "start-server-and-test"})
INTERPRETER_RE = re.compile(r"(?:python|node|ruby|perl|php|deno|bun)[\d.]*")
# What runs the code that follows it; `node -r <module>` names a file.
CODE_FLAGS = frozenset({"-c", "-e", "-p", "--eval", "--print"})
# `-p` here is a directory, a project or a package, not a password.
PLAIN_P = frozenset({"mkdir", "tsc", "cp", "git", "docker", "podman", "npx", "cargo", "pytest"})

PLAIN_WORD_RE = re.compile(r"[\w./@+:-]{1,80}")
SUBCOMMAND_RE = re.compile(r"[a-z]{1,20}(?:[-_][a-z]{1,20}){0,4}|[a-z]\w{1,2}")  # s3, ec2
FLAG_RE = re.compile(r"(--?[A-Za-z?#][\w.-]{0,60}+)(.*)", re.DOTALL)
CREDENTIAL_NAME_RE = re.compile(
    r"(?i)pass|pwd|pw|secret|token|key|auth|cred|header|cookie|jwt|bearer|signing|session|licen[cs]e"
    r"|(?<![a-z])(?:pin|otp|psk|pat|sid|salt)(?![a-z])")
# A bare word that names the credential after it: `npm config set _authToken <value>`.
CREDENTIAL_WORD_RE = re.compile(
    r"(?i)[\w:/.-]{0,80}?(?:password|passwd|passphrase|passcode|pwd|token|api_?key|bearer|basic"
    r"|digest|authorization|secret|(?<=[_-])key|(?<![a-z])(?:pass|pw)):?")
# A variable's name as a word of its own: `vercel env add STRIPE_KEY <value>`.
ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9]{0,40}(?:_[A-Z0-9]{1,40}){1,8}")
# `setx NAME <value>`, `launchctl setenv NAME <value>`: any name, then its value.
SETTERS = frozenset({"setx", "setenv", "set-env", "putenv"})
SETTER_SWITCHES = frozenset({"/m", "/h", "/x"})  # setx's switches that take no value
# The `NAME` of a `NAME=value` nothing else vouches for: the usual case, however it is spelled
# (CXXFLAGS), or a plain one without the marks a generated value has.
UPPER_NAME_RE = re.compile(r"[A-Z_][A-Z0-9_]*")
SYMBOLS_RE = re.compile(r"[!#^*?~%+,&;|=]")
# `password = <value>`, `[ "$TOKEN" == <value> ]`: what follows is a value.
COMPARISONS = frozenset({"=", "==", "!=", "=~", ":="})
CODE_CLUSTER_RE = re.compile(r"-(?:[abd-zA-Z][a-zA-Z]{0,3})?[ceE]")  # `perl -pe`, `python -uc`
# `sed s/DB_PASSWORD/<value>/`: the text a template's placeholder is replaced with.
SUBSTITUTION_RE = re.compile(r"s([/|#,:@~!]).{0,400}\1.{0,400}\1\w{0,5}")
VERSION_RE = re.compile(r"[vV]?\d[\w.*+!-]{0,30}|latest|main|master")
# `scott/<password>@db`, and Samba's `user%<password>`
SLASH_LOGIN_RE = re.compile(r"(\w[\w$#]{0,60})/[^/@]+@([^@]*)")
PERCENT_LOGIN_RE = re.compile(r"([\w.\\/-]+%)[^%]+")
PROGRAM_RE = re.compile(r"[a-z][a-z-]{0,30}")
JVM_SWITCH_RE = re.compile(r"-XX:[+-][A-Z][A-Za-z0-9]{1,60}")
SCHEME_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{0,30}://)(.*)", re.DOTALL)
# A port, a port mapping or a user and group id.
NUMERIC_ID_RE = re.compile(r"\d{1,5}(?::\d{1,5}){0,3}(?:/(?:tcp|udp))?")
SHOWN_BRACES_RE = re.compile(r"\$\{[^{}]{0,80}\}")
MARKER_RE = re.compile(r"…\[(?:redacted[^\]]{0,40}|line redacted)\]|\[(?:line|text) redacted\]"
                       r"|(?<=://)\*\*\*(?=@)")
DIGEST_RE = re.compile(r"([\w./:-]{1,200}@)?sha256:[0-9a-f]{64}")
# One readable piece of a path, module, image or version: a word (camel case included), a
# number, a word with a short number after it (python3, v2), or up to three characters.
PIECE_RE = re.compile(r"[A-Z]?[a-z]+(?:[A-Z][a-z]+)*\d{0,3}|[A-Z]+\d{0,3}|\d+|v\d+|\w{1,3}")
# What else a run of `MIXED_RUN` characters may be: a size or a time (-Xmx2048m, 300000ms), or a
# short word, a number and a word (s3backup, db2import).
MIXED_WORD_RE = re.compile(r"[A-Z]?[a-z]*\d+(?:[kmgKMG]i?[bB]?|ms|s)|[a-z]{1,4}\d{1,2}[a-z]{3,}")
# Expansions shown by name stay; `$` before anything but a variable's usual name does not count.
RUN_RE = re.compile(r"\$\{[^{}]*\}|\$\([^()]*\)|\$[A-Z_][A-Z0-9_]*(?![A-Za-z0-9_])|[A-Za-z0-9]+")
PIECE_SEP_RE = re.compile(r"[-_.:/\\@+,~$%*?!\[\]()^#]+")
# What `plain` accepts between separators, besides letters alone: a word with a number after it
# (python3, Release2024), a number with a unit (300ms, 10mb), a short word around a number (k8s,
# i18n, s3backup) and the names that mix case on their own.
NUMBERED_RE = re.compile(r"\d+[a-z]{0,3}|\d[A-Z]{1,2}|v\d+[a-z]?\d*|[a-z]{1,4}\d{1,3}[a-z]{1,4}"
                         r"|IPv[46]|iOS\d*")
WORD_NUMBER_RE = re.compile(r"([A-Za-z]+?)\d{1,4}")
CONSONANTS_RE = re.compile(r"[b-df-hj-np-tv-xz]{5}")
TERMS_RE = re.compile(r"https?|sql|html|xml|css|ssl|ssh|tls|rpc|jwt|js|ts")
CASE_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
PLAIN_SEP_RE = re.compile(r"[-_.:/\\@+,~%*?\[\]()]+")
EXPANSION_NAME_RE = re.compile(r"[A-Za-z_]\w{0,60}")
BRACED_RE = re.compile(r"([A-Za-z_]\w{0,60})(:?[-=+?])?")


@dataclass(frozen=True)
class Token:
    text: str
    op: bool = False  # an unquoted `&&`, `|`, `;`, `>` ...


class Unreadable(ValueError):
    """Text a shell would not read as whole commands: an open quote or expansion."""


OPERATORS = ("&&", "||", "<<<", ";;", "&>", ">>", "<<", ">&", "<&", "|&", ";", "|", "&", "<",
             ">", "(", ")", "\n")
SEGMENT_ENDS = frozenset({"&&", "||", ";", ";;", "|", "|&", "&", "(", ")"})
_BRACKETS = {"{": "}", "(": ")"}


def _expansion(text: str, i: int) -> tuple[str, int]:
    """What to show for the `$...` or backtick at `text[i]`, and where it ends. A name is
    kept; a command substitution and a `${NAME:-fallback}`'s fallback are not."""
    if text[i] == "`":
        end = text.find("`", i + 1)
        if end < 0:
            raise Unreadable
        return f"$({MASK})", end + 1
    opener = text[i + 1:i + 2]
    if opener not in _BRACKETS:
        return "$", i + 1
    closer, depth, j = _BRACKETS[opener], 0, i + 1
    while j < len(text):
        depth += (text[j] == opener) - (text[j] == closer)
        j += 1
        if depth == 0:
            break
    if depth:
        raise Unreadable
    body = text[i + 2:j - 1]
    if opener == "(":
        return (f"$({body})" if EXPANSION_NAME_RE.fullmatch(body) else f"$({MASK})"), j
    m = BRACED_RE.match(body)
    if m is None:
        return f"${{{MASK}}}", j
    if m.end() == len(body) and m.group(2) is None:
        return f"${{{body}}}", j
    return f"${{{m.group(1)}{m.group(2) or ':-'}{MASK}}}", j


def tokenise(text: str) -> list[Token]:
    """The words and operators of shell text, quotes removed and expansions shown by name."""
    out: list[Token] = []
    word: list[str] | None = None
    i, n = 0, len(text)
    quote = ""

    def end_word() -> None:
        nonlocal word
        if word is not None:
            out.append(Token("".join(word)))
            word = None

    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            else:
                word.append(ch)  # type: ignore[union-attr]  # a quote opened a word
            i += 1
            continue
        if ch == "\\":
            following = text[i + 1:i + 2]
            if following == "\n":  # a continued line
                i += 2
                continue
            word = [] if word is None else word
            # kept where it is a Windows path's (`C:\tools\mysql.exe`)
            word.append(ch + following if following.isalnum() else following)
            i += 2
            continue
        if ch in "$`":
            shown, i = _expansion(text, i)
            word = [] if word is None else word
            word.append(shown)
            continue
        if quote:
            if ch == quote:
                quote = ""
            else:
                word.append(ch)  # type: ignore[union-attr]
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            word = [] if word is None else word
            i += 1
            continue
        if ch == "#" and word is None:  # a comment, which can hold anything
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        op = next((o for o in OPERATORS if text.startswith(o, i)), None)
        if op is not None:
            fd = ""  # the `2` of `2>file`
            if op[0] in "<>" and word and "".join(word).isdigit():
                fd, word = "".join(word), None
            end_word()
            out.append(Token(";" if op == "\n" else fd + op, op=True))
            i += len(op)
            if op == "<<":  # what follows is input, whatever it holds
                out.append(Token(MASK))
                return out
            continue
        if ch.isspace():
            end_word()
        else:
            word = [] if word is None else word
            word.append(ch)
        i += 1
    if quote:
        raise Unreadable
    end_word()
    return out


def ends_open(text: str) -> bool:
    """Whether a quote, an expansion or a here-document of `text` goes on past its end."""
    try:
        return len(text) > MAX_COMMAND or any(t.op and t.text.endswith("<<")
                                              for t in tokenise(text))
    except Unreadable:
        return True


def _base(token: str) -> str:
    """A program's bare name: `/usr/bin/mysql`, `@mysql` (make) and `$(MYSQL)` are mysql."""
    name = re.sub(r"[@+${}()]", "", re.split(r"[/\\]", token)[-1]).lower()
    name = name.removesuffix(".exe")
    return name if name in CREDENTIAL_PROGRAMS else re.sub(r"-?\d[\d.]*\Z", "", name) or name


def readable(text: str) -> bool:
    """Whether every piece of a path, module, image or version reads as a word or a number."""
    return all(PIECE_RE.fullmatch(p) for p in PIECE_SEP_RE.split(text) if p)


def _word(piece: str) -> bool:
    """Whether letters read as words, camel case included. A generated value changes case every
    letter or two, or has no vowel for long: `MyApp` and `getHTTPSProxy` are words, `KqZrTv` and
    `rnhxylb` are not."""
    parts = CASE_RE.findall(piece)
    if len(parts) > 1 and (len(piece) < (2.5 if len(parts) == 2 else 3) * len(parts)
                           or sum(len(p) == 1 for p in parts) > 1):
        return False
    short = len(piece) < 4 * len(parts)
    return not any(len(p) > 5 and CONSONANTS_RE.search(TERMS_RE.sub("e", p.lower()))
                   for p in ([piece] if short else parts))


def _plain_piece(piece: str) -> bool:
    if piece.isalpha():
        return _word(piece)
    m = WORD_NUMBER_RE.fullmatch(piece)
    if m is not None and _word(m.group(1)):
        return True
    return (NUMBERED_RE.fullmatch(piece) or MIXED_WORD_RE.fullmatch(piece)) is not None


def _bare(text: str) -> str:
    """`text` without the expansions shown by name and what is masked already. The name of a
    `$NAME` inside a longer word is judged too: in single quotes it is part of the value."""
    def rest(m: re.Match[str]) -> str:
        run = m.group(0)
        if run[0] != "$":
            return run
        return "" if run[1] in "{(" or run == text else f".{run[1:]}"

    return RUN_RE.sub(rest, text).replace(MASK, "")


def _all_plain(text: str) -> bool:
    bare = _bare(text)
    bare = bare[1:] if bare[:1] in ("!", "^") else bare  # a negated glob, a version range
    marks = {{"]": "[", ")": "("}.get(c, c) for c in bare if c in "~%*?[]()@+,"}
    return len(marks) < 3 and all(_plain_piece(p) for p in PLAIN_SEP_RE.split(bare) if p)


def plain(text: str) -> bool:
    """Whether `text` is short, or plainly reads as words, numbers and the marks of a path, a
    module, an image, a glob or a version. Anything else could be a generated value."""
    return (len(_bare(text)) < MIXED_RUN or DIGEST_RE.fullmatch(text) is not None
            or _all_plain(text))


def _plain_part(part: str) -> bool:
    """Whether one part of a path is plain. A short one counts too: a generated value can hold
    a `/`."""
    return plain(part) and (len(part) < 4 or _all_plain(part))


def _plain_name(name: str) -> bool:
    """Whether what stands before a `=` is a name, and not the start of a generated value."""
    return not _opaque(name) and (
        UPPER_NAME_RE.fullmatch(name) is not None
        or _all_plain(name) and not SYMBOLS_RE.search(name.rstrip("+?:!~")))


def _hide_unplain(text: str) -> str:
    """`text`, or what of it is plain: a path loses only the parts that are not."""
    if plain(text):
        return text
    if re.match(r"[./~\\$]|[A-Za-z]:\\", text) or re.search(r"/.*\w\.[a-z]{1,4}\d?\Z", text):
        return "".join(p if _plain_part(p) else MASK for p in re.split(r"([/\\])", text))
    return MASK


def _hide_runs(text: str) -> str:
    """`text` without its runs of `MIXED_RUN` letters and digits or more that do not read as a
    word with a number: a generated password has nothing else to mark it."""
    def shown(m: re.Match[str]) -> str:
        run = m.group(0)
        if (run[0] == "$" or len(run) < MIXED_RUN or run.isalpha() or run.isdigit()
                or PIECE_RE.fullmatch(run) or MIXED_WORD_RE.fullmatch(run)):
            return run
        return MASK

    return text if DIGEST_RE.fullmatch(text) else RUN_RE.sub(shown, text)


def _opaque(token: str) -> bool:
    """A single token of `LONG_TOKEN` characters or more mixing letters and digits that is not
    a path, a module name, an image reference or a version."""
    if (len(token) < LONG_TOKEN or not re.search(r"[A-Za-z]", token)
            or not re.search(r"\d", token) or DIGEST_RE.fullmatch(token)):
        return False
    return not (re.search(r"[./\\:@]", token) and readable(token))


def _mask_url(scheme: str, rest: str) -> str:
    """A URL without its user information, its query and any path segment that is a token."""
    cut = min((i for i in (rest.find("?"), rest.find("#")) if i >= 0), default=len(rest))
    body, tail = rest[:cut], rest[cut:]
    if "@" in body:
        user, _, rest = body.rpartition("@")
        host, slash, path = rest.partition("/")
        # Past a `/` the `@` may be a path's, or a generated value's: what follows is no host.
        if SYMBOLS_RE.search(host) or "/" in user and not _all_plain(host):
            host = MASK
        body = f"{MASK}@{host}{slash}{path}"
    host, *path = body.split("/")
    parts = [MASK if _opaque(p) or _opaque(p.replace(":", "")) else p for p in [host, *path]]
    parts[1:] = [p if _plain_part(p) else MASK for p in parts[1:]]
    return scheme + "/".join(parts) + (f"{tail[0]}{MASK}" if tail else "")


def _expand(word: str) -> str:
    """`word` with each expansion shown as `_expansion` shows it: Compose fills in the
    `${NAME:-fallback}` of a list-form word, which no shell has read."""
    if "$" not in word and "`" not in word:
        return word
    out: list[str] = []
    i = 0
    while i < len(word):
        if word[i] in "$`":
            try:
                shown, i = _expansion(word, i)
            except Unreadable:
                return MASK
            out.append(shown)
        else:
            out.append(word[i])
            i += 1
    return "".join(out)


def _mask_value(value: str) -> str:
    """An argument with no flag of its own, as rules 2 and 4 show it."""
    shown = _mask_marked(value)
    if shown == value and "://" not in value and "=" not in value:
        shown = _hide_unplain(value)  # a URL's parts and a `NAME=…` were judged one by one
    elif "://" not in shown and "=" not in shown and not _all_plain(shown):
        shown = MASK  # the `user` or the `host` is no word: this may be one value
    return _hide_runs(shown)


def _mask_marked(value: str) -> str:
    if not value or value == MASK or DIGEST_RE.fullmatch(value):
        return value
    if re.search(r"[\s\"'{}<>]", SHOWN_BRACES_RE.sub("", value)):
        return MASK  # several words, JSON or code: not one plain argument
    if SUBSTITUTION_RE.fullmatch(value) and CREDENTIAL_NAME_RE.search(value):
        return MASK
    url = SCHEME_RE.search(value)
    if url is not None and "=" not in value[:url.start()]:
        return value[:url.start()] + _mask_url(url.group(1), url.group(2))
    name, sep, rest = value.partition("=")
    if rest and not rest.strip("="):  # base64's padding
        return MASK
    if rest and not name:  # `=value`: no name says what it is
        return f"={MASK}"
    if name and sep and (not VERSION_RE.fullmatch(rest[1:]) or not rest.startswith("=")
                         or CREDENTIAL_NAME_RE.search(name)):
        return f"{name if _plain_name(name) else MASK}={MASK}"
    before, _, host = value.rpartition("@")
    if ":" in before:
        return f"{MASK}@{host}"
    head, sep, tail = value.partition(":")
    if sep and tail and CREDENTIAL_NAME_RE.search(head):
        return f"{head}:{MASK}"
    login = SLASH_LOGIN_RE.fullmatch(value)
    if login is not None and not VERSION_RE.fullmatch(login.group(2)):
        return f"{login.group(1)}/{MASK}@{login.group(2)}"
    login = PERCENT_LOGIN_RE.fullmatch(value)
    if login is not None:
        return login.group(1) + MASK
    if _opaque(value):
        if value[0] in "/.~" and "/" in value:  # a path: only the piece that is a token goes
            return "/".join(p if readable(p) else MASK for p in value.split("/"))
        return MASK
    return value


def _flag(token: str) -> tuple[str, str | None]:
    """(flag name, attached value) of a flag; the value is None when none is attached."""
    m = FLAG_RE.fullmatch(token)
    if m is None:
        return token[:2], token[2:] or None
    name, rest = m.groups()
    return name, rest[1:] if rest.startswith("=") else rest or None


def _shown_flag(name: str) -> str:
    """A flag's name; one that holds digits after a credential word may hold the value too
    (`-passhunter2`), so it is cut at the word, and one that is a token goes."""
    m = CREDENTIAL_NAME_RE.search(name)
    hidden = f"--{MASK}" if name.startswith("--") else name[:2] + MASK
    if m is not None and re.search(r"\d", name[m.end():]):
        # A generated value can hold `pw` or `key` by chance: then what precedes it is no word.
        return name[:m.end()] + MASK if _all_plain(name[:m.end()].lstrip("-")) else hidden
    if len(name) >= LONG_TOKEN and not readable(name.lstrip("-")):
        return hidden
    return _hide_runs(name) if plain(name.lstrip("-")) else hidden


def _strict(tokens: Sequence[str], program: str) -> list[str]:
    """Rule 3: the subcommand words before the first flag and the flag names."""
    out: list[str] = []
    words = SUBCOMMAND_WORDS.get(program, 2 if program in LOGIN_PROGRAMS else 0)
    leading = True
    for t in tokens:
        if t.startswith("-") and len(t) > 1:
            leading = False
            name, value = _flag(t)
            if name.startswith("--"):
                shown = _shown_flag(name)
                out.append(f"{shown}={MASK}" if value is not None and shown == name else shown)
            else:  # `-phunter2`: a cluster of flags and a value attached look the same
                out.append(name if len(t) == 2 else f"{name[:2]}{MASK}")
        elif leading and words and SUBCOMMAND_RE.fullmatch(t):
            words -= 1
            out.append(t)
        else:
            leading = False
            if not out or out[-1] != MASK:
                out.append(MASK)
    return out


def _credential_program(tokens: Sequence[str], i: int) -> bool:
    base = _base(tokens[i])
    return base in CREDENTIAL_PROGRAMS or (
        base in LOGIN_PROGRAMS and any(t in LOGIN_WORDS for t in tokens[i + 1:]))


def _mask_segment(tokens: Sequence[str], raws: Sequence[str], depth: int) -> list[str]:
    """One command's words, masked."""
    out: list[str] = []
    program = ""
    shell = runner = setter = False
    code = False  # straight after an interpreter's name
    hide = ""  # why the next word is not shown as it is: "value" or "command"
    for i, token in enumerate(tokens):
        if i >= MAX_WORDS:
            out.append(MASK)
            break
        if hide == "command":
            out.append(_nested(token, raws, depth))
            hide = ""
            continue
        if hide and (token in COMPARISONS or token in ("--", ":", "is")):
            out.append(token)
            continue
        # `--password --verbose`: a word that is plainly another flag is not the value
        if hide and not re.match(r"--[A-Za-z]", token):
            out.append(MASK)
            hide = ""
            continue
        hide = ""
        if token.startswith("-") and len(token) > 1:
            if re.search(r"\s", token):  # `"-X main.version=1"`: a flag and its value in one
                out.append(MASK)
            elif (shell and re.fullmatch(r"-[a-z]*c", token)) or (
                    runner and token in ("-c", "-x", "--exec")):
                out.append(token)
                hide = "command"
            elif code and CODE_CLUSTER_RE.fullmatch(token):
                out.append(token)
                hide = "value"
            elif code and (token in CODE_FLAGS or re.match(r"-[cep][^-]", token)
                           or token.startswith("-r") and program == "php"):
                whole = token in CODE_FLAGS or token == "-r"
                out.append(token if whole else f"{token[:2]}{MASK}")
                hide = "value" if whole else ""
            else:
                shown, takes_next = _mask_flag(token, raws, program)
                out.append(shown)
                following = tokens[i + 1] if i + 1 < len(tokens) else ""
                hide = "value" if takes_next or _credential_follows(
                    token, following, program) else ""
            continue
        if _credential_program(tokens, i):
            return [*out, _mask_value(token), *_strict(tokens[i + 1:], _base(token))]
        base = _base(token)
        first = not program and "=" not in token
        if first:
            program = base
        code = INTERPRETER_RE.fullmatch(base) is not None
        shell = shell or base in SHELLS
        runner = runner or base in RUNNERS
        if runner and re.search(r"\s", token):
            out.append(_nested(token, raws, depth))
            continue
        # A program's name is often no word (`launchctl`).
        out.append(token if first and PROGRAM_RE.fullmatch(token)
                   else _mask_value(_known(token, raws)))
        setter = setter or base in SETTERS or program == "set"
        if (CREDENTIAL_WORD_RE.fullmatch(token) or token in COMPARISONS
                or ENV_NAME_RE.fullmatch(token) or setter and base not in (*SETTERS, "set")
                and token.lower() not in SETTER_SWITCHES):
            hide = "value"
    return out


def _credential_follows(flag: str, value: str, program: str) -> bool:
    """Whether the word after a flag whose name says nothing is still a credential:
    `-u admin:<password>`, or `-p <word>` where no port, path or variable follows."""
    if not value or NUMERIC_ID_RE.fullmatch(value):
        return False
    if flag == "-u" or re.search(r"(?i)user|login", flag):
        return ":" in value
    return flag == "-p" and program not in PLAIN_P and not re.search(r"[./$\\]", value)


def _mask_flag(token: str, raws: Sequence[str], program: str) -> tuple[str, bool]:
    """A flag as shown, and whether the next word is its value and must go."""
    name, value = _flag(token)
    if name.startswith("-H"):  # a header, attached or next
        return ("-H", True) if token == "-H" else (f"-H{MASK}", False)
    if JVM_SWITCH_RE.fullmatch(token):
        return token, False
    credential = CREDENTIAL_NAME_RE.search(name) is not None
    if value is None:
        return _shown_flag(name), credential
    sep = "=" if token[len(name):].startswith("=") else ""
    user = name[:2] if name.startswith("-u") else name
    if credential or re.match(r"-e\w", name) or _credential_follows(user, value, program):
        short = not (sep or name.startswith("--"))
        return f"{name[:2] if short else _shown_flag(name)}{sep}{MASK}", False
    if sep and re.match(r"-[A-Z][\w.]", name):  # `-Dname=value`, `-Pname=value`: rule 2
        return f"{_shown_flag(name)}={MASK}", False
    if _shown_flag(name) != name:  # `-aXk9mQ2vL=7p`: the name is part of the value
        return f"{_shown_flag(name)}{sep}{MASK}", False
    shown = _mask_value(_known(value, raws))
    if not sep and not name.startswith("--") and (MASK in shown or not plain(token[2:])):
        return f"{name[:2]}{MASK}", False  # `-a<value>`: where the value starts is not known
    return f"{_shown_flag(name)}{sep}{shown}", False


def _known(token: str, raws: Iterable[str]) -> str:
    """Rule 1 for one word: values the secrets rules or the deployment redactor know."""
    if not token:
        return token
    return MARKER_RE.sub(MASK, redact_excerpt(_expand(token), raws)) or MASK


def _nested(text: str, raws: Sequence[str], depth: int) -> str:
    """The command another command holds as one word (`sh -c "..."`), masked in turn."""
    inner = _mask_text(text, raws, depth + 1) if depth < MAX_DEPTH else MASK
    return f'"{inner}"' if re.search(r"\s", inner) else inner


def _mask_tokens(tokens: Sequence[Token], raws: Sequence[str], depth: int) -> str:
    out: list[str] = []
    segment: list[str] = []
    files: list[str] = []  # the segment's redirections, shown after its words
    redirect = ""
    for t in [*tokens, Token("", op=True)]:
        if t.op and (not t.text or t.text in SEGMENT_ENDS):
            out += [*_mask_segment(segment, raws, depth), *files, t.text]
            segment, files, redirect = [], [], ""
            if len(out) > MAX_WORDS:
                break
        elif t.op:
            redirect = t.text
        elif redirect:
            shown = MASK if "<<" in redirect else _mask_value(_known(t.text, raws))
            files.append(f"{redirect}{shown}" if redirect.endswith("&")
                         else f"{redirect} {shown}")
            redirect = ""
        else:
            segment.append(t.text)
    return " ".join(o for o in out if o).rstrip("; ")


def _fallback(text: str) -> str:
    """Rule 5: the first word when it can only be a program, and nothing else."""
    first = next(iter(text.split(None, 1)), "")
    if (not PLAIN_WORD_RE.fullmatch(first) or first.startswith("-")
            or _mask_value(first) != first):
        return MASK
    return f"{first} {MASK}"


def _mask_text(text: str, raws: Sequence[str], depth: int) -> str:
    if len(text) > MAX_COMMAND:
        return _fallback(text)
    try:
        return _mask_tokens(tokenise(text), raws, depth)
    except Unreadable:
        return _fallback(text)


def _encodable(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")


def mask_command(command: str | Sequence[str]) -> str:
    """`command` (shell text, or the words of a list-form one) with no credential in it."""
    listed = not isinstance(command, str)
    # An escape in JSON can hold half a character, which no file can be written with.
    command = [_encodable(w) for w in command] if listed else _encodable(command)
    text = " ".join(command) if listed else command
    window = text[:MAX_COMMAND]
    raws = [m.raw for m in scan_text("", window, mask=True)] + list(url_passwords(window))
    if listed and len(text) <= MAX_COMMAND:
        shown = _mask_tokens([Token(w) for w in command], raws, 0)
    else:
        shown = _mask_text(text, raws, 0)
    # The words are masked one by one: a value a rule sees only in the whole goes here.
    shown = MARKER_RE.sub(MASK, redact_text(replace_raws(shown, raws)))
    if raw_survives(shown, raws):
        return MASK
    return shown if len(shown) <= MAX_SHOWN else shown[:MAX_SHOWN - 1] + MASK


@functools.lru_cache(maxsize=4096)
def mask_label(text: str) -> str:
    """A job's or a script's name, through the same masker: a name can hold anything."""
    return mask_command(text.split())
