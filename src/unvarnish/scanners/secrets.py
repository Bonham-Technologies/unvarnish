from __future__ import annotations

import bisect
import codecs
import hashlib
import json
import logging
import math
import re
from collections import Counter
from collections.abc import Callable, Collection, Hashable, Iterable, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path, PurePosixPath

from unvarnish.analysis.languages import (
    CONFIG_LANGS,
    DOC_LANGS,
    TEST_DIRS,
    TEST_FILE_RE,
    Classification,
    detect_language,
    tool_cache_dir,
)
from unvarnish.analysis.notebooks import Notebook, holds_one_line, is_notebook, load_notebook
from unvarnish.analysis.workbooks import is_workbook, read_file_text
from unvarnish.analysis.workflows import is_workflow_name, load_workflow
from unvarnish.config import DEFAULT_SCANNER_OPTIONS
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.connection_strings import (
    CONTEXT_RE,
    PASSWORD_KEY_RE,
    add_settings,
    connection_passwords,
    is_filled_in_later,
)
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.gitleaks import DISABLE_ENV as GITLEAKS_DISABLE_ENV
from unvarnish.scanners.gitleaks import run_gitleaks
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    Category,
    Evidence,
    Finding,
    Severity,
    Source,
    is_evidence_path,
)
from unvarnish.util.gitcmd import GitError, git, git_lines, is_git_repo
from unvarnish.util.hidden_text import escape_hidden
from unvarnish.util.plural import plural

MAX_SCAN_BYTES = 5_000_000
ACRONYMS = {"api", "jwt", "aws", "gcp", "url", "ssh", "pat", "id", "oauth", "pgp", "rsa", "npm",
            "pypi", "sql", "db", "sas", "sdk", "iam", "kms", "ec", "dsa", "gpg", "uri", "hmac"}


def gitleaks_title(rule_id: str) -> str:
    """A short title from a gitleaks rule id: generic-api-key -> Generic API key."""
    words = [w for w in rule_id.replace("_", "-").split("-") if w]
    if not words:
        return "Secret"
    out = [w.upper() if w.lower() in ACRONYMS else w.lower() for w in words]
    out[0] = out[0] if out[0].isupper() else out[0].capitalize()
    return " ".join(out)


# Files that tell scanners what to ignore, and what Unvarnish does about each.
SUPPRESSION_FILES = {
    ".gitleaksignore": "gitleaks omits every finding listed here; Unvarnish cannot override it",
    ".gitleaks.toml": "overridden: Unvarnish runs gitleaks with its default rules",
    "osv-scanner.toml": "overridden: Unvarnish runs osv-scanner with an empty configuration",
    ".secrets.baseline": "detect-secrets baseline; not used by Unvarnish",
    ".trivyignore": "not used by Unvarnish",
    ".snyk": "Snyk policy; not used by Unvarnish",
}
log = logging.getLogger("unvarnish.secrets")

LITERAL_VALUES = {"undefined", "null", "none", "nil", "true", "false", "nan", "empty",
                  "current-password", "new-password", "one-time-code", "username"}
FIXTURE_PREFIXES = ("test", "fake", "mock", "dummy", "sample", "example", "placeholder",
                    "env(", "process.env", "os.environ", "secrets.", "settings.", "config.")
PLACEHOLDER_WORDS = {"changeme", "change_me", "password", "secret", "example", "placeholder",
                     "your_api_key", "your-api-key", "dummy", "test", "todo", "replace_me",
                     "xxx"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


# The marker a value masked before a model call becomes (UNVAR-109, `secret_mask`): a model
# quoting a masked line repeats it, and it is no credential to redact again.
MASK_MARKER_RE = r"\[masked\**\]|\[\*+\]"
_MASK_MARKER = re.compile(MASK_MARKER_RE)


def is_placeholder(value: str) -> bool:
    if _MASK_MARKER.fullmatch(value.strip()):
        return True
    v = value.strip().lower()
    if v in PLACEHOLDER_WORDS or v in LITERAL_VALUES:
        return True
    if v.startswith(("<", "${", "{{", "%(", "$")) or v.endswith(">"):
        return True
    if v.startswith(FIXTURE_PREFIXES):
        return True
    if len(set(v)) <= 2:  # "xxxxxxxx", "********"
        return True
    return any(word in v for word in ("your_", "your-", "example", "changeme", "placeholder"))


DOCUMENTED_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
PEM_BODY_CHARS_RE = re.compile(r"[A-Za-z0-9+/=]")
MIN_PEM_BODY_CHARS = 40
PEM_PUNCTUATION = " \t'\"`+,;)\\"


def is_documented_example(raw: str) -> bool:
    """Vendor-documented sample keys (AWS's AKIAIOSFODNN7EXAMPLE) are public, not leaks."""
    return raw in DOCUMENTED_EXAMPLES or "EXAMPLE" in raw.upper()


def pem_body_is_placeholder(body: str) -> bool:
    """A PEM body like "MIIE..." or "..." is a placeholder. A body line with a colon is a PEM
    header (Proc-Type: 4,ENCRYPTED), and an empty one is unknown: both still count as keys."""
    body = body.strip().strip(PEM_PUNCTUATION)
    if not body or ":" in body:
        return False
    return ("..." in body or "…" in body
            or len(PEM_BODY_CHARS_RE.findall(body)) < MIN_PEM_BODY_CHARS)


# The escaped line breaks a one-line key is written with: `\n`, `\r\n`, and each of them
# escaped twice (a JSON string holding a string literal), longest first.
ESCAPED_NEWLINES = ("\\\\r\\\\n", "\\r\\n", "\\\\n", "\\n")
PEM_BODY_WORD_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _escaped_newline(text: str) -> int:
    """The length of the escaped line break `text` starts with, or 0."""
    return next((len(e) for e in ESCAPED_NEWLINES if text.startswith(e)), 0)


def _cut_escaped_newline(text: str) -> str:
    """`text` without the escaped line break it ends with."""
    return next((text[:-len(e)] for e in ESCAPED_NEWLINES if text.endswith(e)), text)


def _spaced_body(rest: str) -> bool:
    """The text after a header is a key body with spaces for its newlines, as a key flattened
    by an unquoted `echo $KEY` reads: base64 words up to `-----END`, one of them a full body
    line. Prose after a header ("... and ends with -----END") has no 40-character word."""
    if rest[:1] not in (" ", "\t") or "-----END" not in rest:
        return False
    words = rest.split("-----END", 1)[0].split()
    return (bool(words) and all(PEM_BODY_WORD_RE.fullmatch(w) for w in words)
            and max(map(len, words)) >= MIN_PEM_BODY_CHARS)


def _pem_inline_body(line: str, header: str) -> str:
    """The body after a PEM header on the same line, as in "-----BEGIN ...-----\\nMIIE..."
    (or `\\r\\n`, or either escaped twice), with spaces for its newlines (`_spaced_body`), or
    with no separator at all, as a one-line key in a `.env` file is written
    ("-----BEGIN ...-----MIIE...-----END ...", UNVAR-201); or "" when the header ends its
    string ('...-----\\n' + or '...-----" +') and the body is on the next line."""
    rest = line.split(header, 1)[1] if header in line else ""
    if (sep := _escaped_newline(rest)) > 0:
        rest = rest[sep:]
    elif _spaced_body(rest):
        rest = rest.lstrip(" \t")
    elif not PEM_BODY_CHARS_RE.match(rest):
        return ""
    first = rest.split("-----END", 1)[0].split("\\n", 1)[0].strip().strip(PEM_PUNCTUATION)
    while first.endswith("\\r"):  # the CR of an escaped CRLF
        first = first[:-2].rstrip(PEM_PUNCTUATION)
    return first


def _plausible_generic_value(raw: str) -> bool:
    v = raw.strip()
    if is_placeholder(v):
        return False
    # Real credentials are either high-entropy or carry digits/symbols; bare identifiers
    # like "undefined" and prose words are neither.
    return shannon_entropy(v) >= 2.5 or any(ch.isdigit() or not ch.isalnum() for ch in v)


PERCENT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
# A name, not a credential: letters in any script with `_`, `.`, `:` or `-` and no digit
# (`user_password`, `services.stripe.key`, a translated attribute name such as `contraseña`).
NAME_VALUE_RE = re.compile(r"[^\W\d](?:[^\W\d]|[.:-])*+")
# A Laravel validation rule list (`required|string|min:8`, `unique:users,password`,
# `exclude_if:sso,true|required`): lower-case rule names, each with an argument that runs to
# the next `|`, so a strength check such as `regex:/[A-Z]/` is part of it. Any rule name
# counts, not a fixed list; the value must hold a `|` or a `:`.
VALIDATION_RULE_RE = re.compile(r"[a-z_]++(?::[^|]*+)?+(?:\|[a-z_]++(?::[^|]*+)?+)*+")
# A character of a script written without spaces between words (Thai, CJK punctuation, kana,
# CJK ideographs, Hangul syllables, fullwidth forms): a value holding one is a translated
# message (`lang/ja/auth.php`), not a credential written in source.
UNSPACED_SCRIPT_RE = re.compile(
    "[\u0e00-\u0e7f\u3000-\u303f\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff"
    "\uac00-\ud7af\uff00-\uffef]")


def _plausible_typed_value(raw: str) -> bool:
    """A value after a typed key, `:=`, `=>` or an env read (UNVAR-235): as the generic rule
    reads it, but not a bare name (a column, config key or translated label a PHP array maps
    a field to), a message in a script written without spaces, or a validation rule list."""
    if not _plausible_generic_value(raw) or NAME_VALUE_RE.fullmatch(raw) is not None:
        return False
    if UNSPACED_SCRIPT_RE.search(raw) is not None:
        return False
    return not (("|" in raw or ":" in raw) and VALIDATION_RULE_RE.fullmatch(raw) is not None)


def _reads_as_text(raw: str) -> bool:
    """The typed rule's checks where they hold in a mapping entry too (UNVAR-243): a
    message in a script written without spaces, a name with a letter outside ASCII (a
    translated label such as `Contraseña`), or a validation rule list with a `|`
    (`required|string|min:8`). An ASCII word (`mysecretpassword`) is as likely a weak real
    password as a name, and one `name:value` pair (`admin:Xy9...`) a user and password, so
    both are still values there."""
    if UNSPACED_SCRIPT_RE.search(raw) is not None:
        return True
    if not raw.isascii() and NAME_VALUE_RE.fullmatch(raw) is not None:
        return True
    return "|" in raw and VALIDATION_RULE_RE.fullmatch(raw) is not None


def _mapped_text(m: re.Match[str]) -> bool:
    """A generic match (group 2 its value) that is a mapping entry holding text, not a value
    (UNVAR-243): the key is followed by `:` or quoted (`"password": "..."`, `password:
    '...'`, `"password" = "...";` in an Apple `.strings` file), where rule lists and
    translations sit, and the value reads as text (`_reads_as_text`). A plain `key = "..."`
    assignment in code is the value itself, so a password with a `|`, a letter outside ASCII
    or a CJK character is still reported there."""
    head = m.string[m.start():m.start(2) - 1].rstrip()  # the key, its separator
    mapping = head.endswith(":") or head[:-1].rstrip().endswith(("'", '"'))
    return mapping and _reads_as_text(m.group(2))


def _plausible_env_default(raw: str) -> bool:
    """An env fallback (UNVAR-235), as a typed value, that is not a path or a URL: a default
    such as `/var/run/secrets/.../token` names where the secret is read from. A URL with a
    password in it is the URL rules' finding."""
    return not raw.startswith("/") and "://" not in raw and _plausible_typed_value(raw)


def _plausible_url_password(raw: str) -> bool:
    """A URL password that is not an f-string or format field (`{password}`, `%s`); one that
    starts with a percent escape (`%21...`) is a real, encoded password. Anonymous FTP's
    conventional `anonymous:anonymous` is not a secret."""
    if raw.startswith("{") or raw.endswith("}") or raw.lower() == "anonymous":
        return False
    if raw.startswith("%") and not PERCENT_ESCAPE_RE.match(raw):
        return False
    return _plausible_generic_value(raw)


# An unquoted value that is a YAML alias, tag or block marker, a file path, or a SOPS
# ciphertext (`ENC[AES256_GCM,...]`, committed encrypted by design), not a secret.
NOT_A_LITERAL_PREFIXES = ("*", "&", "!", "|", ">", "/", "./", "../", "~/", "ENC[")


MIN_UNQUOTED_CHARS, MAX_UNQUOTED_CHARS = 8, 1024
# A Spring-style resource reference (`classpath:token.txt`, `file:/etc/app/key`) names where
# the value is read from, not the value (UNVAR-157).
RESOURCE_PREFIXES = ("classpath:", "classpath*:", "file:")


def _plausible_unquoted_value(raw: str) -> bool:
    if not MIN_UNQUOTED_CHARS <= len(raw) <= MAX_UNQUOTED_CHARS:
        return False
    if "://" in raw and "@" in raw:  # a URL's password is the URL rules' (one finding)
        return False
    if raw.lower().startswith(RESOURCE_PREFIXES):
        return False
    return not raw.startswith(NOT_A_LITERAL_PREFIXES) and _plausible_generic_value(raw)


# The unquoted-value rules (UNVAR-142), which read a key's value with no quotes to mark it.
UNQUOTED_RULES = frozenset({"config_assignment", "kubernetes_env"})
# Names public by design (a Firebase web API key, a Supabase anon key): the one list
# client_exposure reads, so both scanners agree on what is public (UNVAR-157).
PUBLIC_NAMES: list[str] = DEFAULT_SCANNER_OPTIONS["client_exposure"]["public_names"]


def is_public_name(name: str, public_names: Iterable[str] = PUBLIC_NAMES) -> bool:
    """True when `name` holds a name public by design, in any case."""
    upper = name.upper()
    return any(p.upper() in upper for p in public_names)


# A key that names a Kubernetes Secret object (`adminPasswordSecret`, `tls.secret`,
# `imagePullSecret`, `secretName`, `secretRef`), and a value shaped like an object name
# (DNS-1123: lowercase letters, digits, "-" and ".", at most 253 characters). Only the Helm
# and Kubernetes spellings: a camelCase `...Secret`, or a dotted or bare lowercase `secret`.
# A snake, kebab or upper case `JWT_SECRET`, `client_secret` or `jwt-secret` holds its value,
# and in an `.env` file words joined by "-" are the hardcoded secret they look like.
SECRET_REF_KEY_RE = re.compile(r"(?:(?<=[a-z0-9])Secret|(?<![^.])secret)(?:Name|Ref)?$")
DNS1123_NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
NAME_PART_RE = re.compile(r"[.-]")
MIN_RANDOM_PART = 8


def names_a_secret_object(key: str, raw: str) -> bool:
    """`adminPasswordSecret: grafana-admin` names a Secret, it does not hold one (UNVAR-157).
    The value must read as a name: words joined by "-" or ".", none of them a long run that
    mixes letters and digits, so `client_secret: 3f9a...` (lowercase hex) is still a secret."""
    if not SECRET_REF_KEY_RE.search(key) or not DNS1123_NAME_RE.fullmatch(raw):
        return False
    parts = NAME_PART_RE.split(raw)
    if len(parts) < 2:
        return False
    return not any(len(p) >= MIN_RANDOM_PART and any(c.isdigit() for c in p)
                   and any(c.isalpha() for c in p) for p in parts)


# A Mapbox secret scope token: `MAPBOX_TOKEN` is public for a `pk.` token, never for this
# one, so a value with this prefix under a public name is still a secret (UNVAR-171).
MAPBOX_SECRET_PREFIX = "sk."


def unquoted_noise(path: str, key: str, raw: str) -> bool:
    """True when an unquoted value under `key` is no secret: a public-by-design name (unless
    the value starts `sk.`, a Mapbox secret token's prefix, under any public name: UNVAR-215),
    or, in a YAML file, a reference to a Kubernetes
    Secret by its name. A Secret is named only in a manifest or values file: in a properties,
    `.env` or INI file (or free text, `path` "") `jwt.secret=acme-portal-signing-key` is the
    hardcoded secret it looks like."""
    if is_public_name(key) and not raw.startswith(MAPBOX_SECRET_PREFIX):
        return True
    return is_yaml_path(path) and names_a_secret_object(key, raw)


# Translation files (UNVAR-157): `password: Passwort` there is a label, not a credential.
LOCALE_DIRS = {"locales", "locale", "i18n", "l10n", "lang"}
LOCALE_SUFFIXES = {".yaml", ".yml", ".json", ".properties"}
# Deployment and application config is never a translation, wherever it sits: a compose
# file, Spring `application*`/`bootstrap*` config, Helm values and charts, Kubernetes
# manifests, and anything under a deployment directory (UNVAR-157 QC).
DEPLOY_DIRS = {"k8s", "kubernetes", "helm", "charts", "deploy", ".github"}
DEPLOY_NAME_RE = re.compile(
    r"(?i)docker-compose.*|compose.*\.ya?ml|(?:application|bootstrap).*\.(?:properties|ya?ml)"
    r"|values.*\.ya?ml|deployment.*|chart\.ya?ml|kustomization\.ya?ml|helmfile.*")


def is_deploy_config_path(path: str) -> bool:
    p = PurePosixPath(path)
    return (DEPLOY_NAME_RE.fullmatch(p.name) is not None
            or any(part.lower() in DEPLOY_DIRS for part in p.parts[:-1]))


# ISO 639-1 language codes: a file or folder named for one (`de`, `pt_BR`, `zh-Hans`,
# `devise.en`) is what marks a translation inside a locale directory.
LANGUAGE_CODES = frozenset("""
aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv
cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr
ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw
ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv
ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr
ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi
yo za zh zu""".split())
# ISO 3166-1 alpha-2 regions and the common ISO 15924 scripts: a subtag after the language
# must be one of these (or a 3-digit UN M.49 region), so `my_db` or `no_auth` is not a tag.
REGION_CODES = frozenset("""
ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq
br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm
do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs
gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn
kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq
mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm
pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv
sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi
vn vu wf ws ye yt za zm zw eu""".split())
SCRIPT_CODES = frozenset("""arab armn beng cyrl deva ethi geor grek gujr guru hang hani hans
hant hebr hira jpan kana khmr knda kore laoo latn mlym mong mymr orya sinh taml telu thaa
thai tibt""".split())
LOCALE_TAG_RE = re.compile(r"([A-Za-z]{2})((?:[-_][A-Za-z0-9]{2,4})*)")
LOCALE_SUBTAG_RE = re.compile(r"[A-Za-z]{2}|[0-9]{3}|[A-Za-z]{4}")
LOCALE_BUNDLES = {"messages", "translations", "translation", "strings"}


def _is_locale_subtag(sub: str) -> bool:
    if LOCALE_SUBTAG_RE.fullmatch(sub) is None:
        return False
    if sub.isdigit():
        return True
    return sub.lower() in (REGION_CODES if len(sub) == 2 else SCRIPT_CODES)


def is_locale_tag(word: str) -> bool:
    """A BCP 47 style tag: an ISO 639-1 language, then optional known region or script
    subtags (`de`, `pt_BR`, `zh-Hans`, `es-419`)."""
    m = LOCALE_TAG_RE.fullmatch(word)
    if m is None or m.group(1).lower() not in LANGUAGE_CODES:
        return False
    return all(_is_locale_subtag(sub) for sub in re.split(r"[-_]", m.group(2))[1:])


def names_a_translation(p: PurePosixPath) -> bool:
    """Positive evidence a file holds translated strings: its name, or the last `.`, `_` or
    `-` part of it, is a locale tag (`de.yml`, `devise.en.yml`, `app_de.properties`,
    `pt_BR.json`), its folder is one (`de/messages.yml`), or it is a string bundle
    (`messages.yml`, `translations.yml`). A dotfile never is."""
    if p.name.startswith("."):
        return False
    stem = p.stem
    if is_locale_tag(stem) or stem.lower() in LOCALE_BUNDLES:
        return True
    for sep in "._-":
        head, _, tail = stem.rpartition(sep)
        if head and is_locale_tag(tail):
            return True
    if "_" in stem and is_locale_tag(stem.split(".")[-1].partition("_")[2]):
        return True
    return is_locale_tag(p.parent.name)


def is_locale_path(path: str, po_dirs: Collection[str] = ()) -> bool:
    """A file of translated strings: a YAML, JSON or properties file whose parent or
    grandparent is a locale directory (`locales/de.yml`, `locales/de/messages.yml`) or whose
    directory holds `.po` files, and whose name or folder shows it is a translation
    (`names_a_translation`), or a Java `messages_*.properties` bundle. Deployment and
    application config (`is_deploy_config_path`) never is, and nor is any other file in a
    service or module that merely happens to be called `i18n` or `lang`."""
    p = PurePosixPath(path)
    name = p.name.lower()
    if is_deploy_config_path(path):
        return False
    if name.startswith("messages_") and name.endswith(".properties"):
        return True
    # translations are YAML, JSON or properties: an .env, INI or .npmrc file is config
    # wherever it sits
    if p.suffix.lower() not in LOCALE_SUFFIXES:
        return False
    in_locale_dir = (any(part.lower() in LOCALE_DIRS for part in p.parts[-3:-1])
                     or str(p.parent) in po_dirs)
    return in_locale_dir and names_a_translation(p)


def po_directories(paths: Iterable[str]) -> set[str]:
    """The directories that hold a gettext `.po` file, as `is_locale_path` reads them."""
    return {str(PurePosixPath(p).parent) for p in paths if p.lower().endswith(".po")}


# Documentation (UNVAR-157): a URL password on a host reserved for examples (RFC 2606) in a
# README or docs file is a sample, reported at low severity rather than critical.
DOC_DIRS = {"docs", "doc", "documentation"}
DOC_SUFFIXES = {".md", ".markdown", ".mdx", ".rst", ".adoc"}
URL_RULES = frozenset({"connection_string", "url_password"})
URL_HOST_RE = re.compile(r"@\[?([^\s/?#:@'\"`<>\[\]]{1,253})")
EXAMPLE_HOST_RE = re.compile(
    r"(?i)(?:[a-z0-9-]+\.)*(?:example\.(?:com|net|org)|(?:example|test|invalid|localhost))")


def is_docs_path(path: str) -> bool:
    p = PurePosixPath(path)
    return (p.name.lower().startswith("readme") or p.suffix.lower() in DOC_SUFFIXES
            or any(part.lower() in DOC_DIRS for part in p.parts[:-1]))


def is_example_host(host: str) -> bool:
    return EXAMPLE_HOST_RE.fullmatch(host.rstrip(".")) is not None


def is_loopback_name(host: str) -> bool:
    """`localhost` or a name under it: the reader's own machine, where a real development
    password works, so never a documentation example's host (UNVAR-171)."""
    host = host.rstrip(".").lower()
    return host == "localhost" or host.endswith(".localhost")


DOC_EXAMPLE_NOTE = "a documentation example on a reserved example host"


# Placeholder URLs (UNVAR-194). A URL whose user and password are both placeholder words
# (`postgres://user:pass@...`) holds no credential in any file, so it is not matched, as a
# placeholder value is not.
PLACEHOLDER_URL_USERS = frozenset({"u", "usr", "user", "username", "user_name", "uname",
                                   "myuser", "my_user", "myusername"})
PLACEHOLDER_URL_PASSWORDS = frozenset({"p", "pw", "pwd", "pass", "passw", "passwd",
                                       "password", "pass_word", "mypass", "my_pass",
                                       "mypassword", "my_password"})


# The rest of an authority after a password's `@`, up to another `@`: the database rule ends
# a password at its first `@`, so `user:Pass@123@host` reads as the placeholder `Pass`.
_ANOTHER_AT_RE = re.compile(r"[^\s/?#'\"`<>@]*+@")


def _placeholder_userinfo(m: re.Match[str], group: int) -> bool:
    """A URL rule's match whose user and password (`group`) are both placeholder words, and
    whose password is not cut short at a raw `@` it holds."""
    start = m.start(group)
    user = m.string[m.string.rfind("://", m.start(), start) + 3:start - 1]
    return (user.lower() in PLACEHOLDER_URL_USERS
            and m.group(group).lower() in PLACEHOLDER_URL_PASSWORDS
            and _ANOTHER_AT_RE.match(m.string, m.end(group) + 1) is None)


def is_placeholder_host(host: str) -> bool:
    """A reserved example host (`is_example_host`), or the bare word `host`."""
    host = host.rstrip(".")
    return host.lower() == "host" or is_example_host(host)


def is_prose_path(path: str) -> bool:
    """A README or a Markdown, reStructuredText or AsciiDoc file: prose, wherever it is. A
    README is one with no suffix, a `.txt` or a prose suffix: `readme_tool.py` is code."""
    p = PurePosixPath(path)
    suffix = p.suffix.lower()
    return suffix in DOC_SUFFIXES or (p.name.lower().startswith("readme")
                                      and suffix in ("", ".txt"))


# Where a line holds a comment or a docstring, by the file's language (`detect_language`,
# from the path alone; a config file it does not name, such as `.properties` or `.npmrc`,
# reads as INI). A URL credential on a placeholder host there is an example: matched, so it
# is still masked before a model call, but not reported (UNVAR-194). A line comment starts
# at its marker outside a string (`#` and `;` only at the start or after a blank); a block
# comment (`/* */`, `<!-- -->`) and a Python docstring (a triple-quoted string that starts
# its line and a statement, not one that continues the line before: `(`, `,`, `=`, a quote or
# a dict key's `":` before it is code) run to their closer, across lines. A triple-quoted or
# template string anywhere else is code, and so is everything in it. Every run is possessive
# or lazy and bounded by the line, so a long line stays linear.
_HASH_LANGS = frozenset({"python", "ruby", "bash", "powershell", "r", "elixir", "perl", "php",
                         "yaml", "toml", "ini", "dotenv", "dockerfile", "make", "hcl"})
_SLASH_LANGS = frozenset({"javascript", "typescript", "tsx", "go", "rust", "java", "kotlin",
                          "c_sharp", "swift", "scala", "c", "cpp", "objc", "dart", "php",
                          "groovy", "proto", "hcl", "scss", "vue", "svelte"})
_BLOCK_LANGS = _SLASH_LANGS | {"css", "sql"}
_DASH_LANGS = frozenset({"sql", "lua"})
_MARKUP_LANGS = frozenset({"html", "xml", "vue", "svelte"})
_TICK_LANGS = frozenset({"javascript", "typescript", "tsx", "go", "vue", "svelte"})
COMMENT_LANGS = _HASH_LANGS | _BLOCK_LANGS | _DASH_LANGS | _MARKUP_LANGS
# From a position inside an open string or comment to the end of its closer.
_CLOSERS = {
    '"""': re.compile(r'(?:[^"\\]|\\.?|"(?!""))*+"""'),
    "'''": re.compile(r"(?:[^'\\]|\\.?|'(?!''))*+'''"),
    "`": re.compile(r"(?:[^`\\]|\\.?)*+`"),
    "*/": re.compile(r".*?\*/", re.DOTALL),
    "-->": re.compile(r".*?--!?>", re.DOTALL),  # `--!>` also ends an HTML comment
}
_BLOCK_CLOSERS = {"/*": "*/", "<!--": "-->"}
# A `def` or `class` line, the one before a docstring a mid-file history hunk adds.
_BLOCK_HEADER_RE = re.compile(r"\s*+(?:async\s++)?(?:def|class)\s")
# The last characters of a line that leave its statement open, so a triple-quoted string on
# the next line is part of it: an argument, an element, a value or a concatenation.
_CONTINUES = frozenset("([{,=+-*/%\\|&<>~^'\"")


def _comment_token_re(language: str) -> re.Pattern[str]:
    """What opens a string, a comment or a docstring in `language`, leftmost first."""
    parts = []
    if language == "python":
        parts.append(r"(?P<triple>[rRuUbBfF]{0,2}(?:\"\"\"|'''))")
    if language not in ("html", "xml"):  # quotes in markup text are prose
        parts.append(r"(?P<str>\"(?:[^\"\\]|\\.?)*+(?:\"|\Z)|'(?:[^'\\]|\\.?)*+(?:'|\Z))")
    if language in _TICK_LANGS:
        parts.append(r"(?P<tick>`)")
    blocks = ([r"/\*"] if language in _BLOCK_LANGS else []) + (
        ["<!--"] if language in _MARKUP_LANGS else [])
    if blocks:
        parts.append(f"(?P<block>{'|'.join(blocks)})")
    lines = (([r"(?<!\S)#"] if language in _HASH_LANGS else [])
             + (["(?<!:)//"] if language in _SLASH_LANGS else [])
             + (["--"] if language in _DASH_LANGS else [])
             + ([r"(?<!\S);"] if language == "ini" else []))
    if lines:
        parts.append(f"(?P<line>{'|'.join(lines)})")
    return re.compile("|".join(parts))


def comment_language(path: str) -> str | None:
    """The language whose comments `DocSpans` reads in `path`, or None."""
    language = detect_language(PurePosixPath(path), b"")
    if language is None and is_config_path(path):
        language = "ini"
    return language if language in COMMENT_LANGS else None


class DocSpans:
    """The comment and docstring spans, `(start, end)` columns, of a file's lines. A line is
    read only when one is asked about, and every line before it first, in order, so a file
    with no placeholder URL costs nothing. A history hunk starts a new one: a hunk that
    begins inside a docstring reads it as code. `start`: the first line is the file's
    first, so a docstring may open there; a hunk from the middle of a file has no context,
    so its first triple-quoted string is code (its closing quotes, as often as an opener)."""

    def __init__(self, language: str, lines: list[str] | None = None, *,
                 start: bool = True) -> None:
        self.lines = [] if lines is None else lines
        self._token = _comment_token_re(language)
        self._closer: str | None = None  # the open string's or comment's closer
        self._doc = False  # whether that open one is a comment or docstring
        self._fed = 0
        self._last: list[tuple[int, int]] = []
        # the last code line's last two characters: "" at the file's start, None unknown
        self._prev: str | None = "" if start else None

    def _statement_starts(self) -> bool:
        """Whether a line may start a statement, from the last code line before it."""
        prev = self._prev
        if prev is None or prev == "":
            return prev == ""
        if prev[-1] == ":":
            return prev[-2:-1] not in ("'", '"')  # `def f():`, not a dict key `"db":`
        return prev[-1] not in _CONTINUES

    def spans(self, index: int) -> list[tuple[int, int]]:
        """The spans of `lines[index]`; `index` never goes back."""
        while self._fed <= index:
            self._last = self._feed(self.lines[self._fed])
            self._fed += 1
        return self._last

    def _feed(self, line: str) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        pos = 0
        if self._closer is not None:
            m = _CLOSERS[self._closer].match(line)
            if m is None:
                return [(0, len(line))] if self._doc else []
            if self._doc:
                spans.append((0, m.end()))
            self._closer, pos = None, m.end()
        code_end = len(line)
        while (t := self._token.search(line, pos)) is not None:
            kind = t.lastgroup
            if kind == "line":
                spans.append((t.start(), len(line)))
                code_end = t.start()
                break
            if kind == "str":
                pos = t.end()
                continue
            token = t.group(0)
            closer = (_BLOCK_CLOSERS[token] if kind == "block"
                      else "`" if kind == "tick" else token[-3:])
            doc = kind == "block" or (kind == "triple" and not line[:t.start()].strip()
                                      and self._statement_starts())
            m = _CLOSERS[closer].match(line, t.end())
            if m is None:
                self._closer, self._doc = closer, doc
                if doc:
                    spans.append((t.start(), len(line)))
                break
            if doc:
                spans.append((t.start(), m.end()))
            pos = m.end()
        # in a hunk with no context, a line of prose inside a docstring reads like code, so
        # only a `def` or `class` line sets it (the line before a docstring the hunk adds)
        if (tail := line[:code_end].rstrip()) and (self._prev is not None
                                                   or _BLOCK_HEADER_RE.match(line)):
            self._prev = tail[-2:]
        return spans


# Test credentials (UNVAR-172): a value that reads as a fixture in a file whose path says it
# is a test. Path only, so the working tree and history agree on what a test file is.
TEST_PATH_DIRS = frozenset(TEST_DIRS | {"fixture", "fixtures", "__fixtures__", "mocks",
                                        "__mocks__", "testdata"})
# What TEST_FILE_RE leaves out: ES module and CommonJS test files (`.test.mts`, `.spec.cjs`),
# and files named for fixtures or mocks (`fixtures.json`, `api.mock.ts`).
TEST_NAME_RE = re.compile(r"(?i)\.(?:test|spec)\.[cm]?[jt]sx?$"
                          r"|(?:^|[._-])(?:fixtures?|mocks?)\.[a-z0-9]{1,8}$")
# A fixture word at the start of the value or after a non-letter (`fixture-bypass`,
# `cs_test_secret123`, not `latest` or `contest`), or a whole run of x (`sk_test_xxx`). Each
# branch is a fixed word or a possessive run, so a long value is read in linear time.
FIXTURE_VALUE_RE = re.compile(
    r"(?i)(?<![a-z])(?:fixture|test|mock|example|dummy|fake)|(?<![a-z0-9])x{3,}+(?![a-z0-9])")
# A value with a live key's prefix is never a fixture, whatever words it holds.
LIVE_PREFIXES = ("sk_live_", "rk_live_", "pk_live_", "akia", "asia", "ghp_", "gho_", "ghu_",
                 "ghs_", "ghr_", "github_pat_", "xox", "sk-ant-", "glpat-")
# Rules for a vendor's key shape: a key of that shape is real whatever file holds it.
VENDOR_RULES = frozenset({"anthropic_key", "openai_key", "aws_access_key", "github_token",
                          "slack_token", "private_key"})
TEST_CREDENTIAL_NOTE = "test credential: a fixture value in a test file"


def is_test_path(path: str) -> bool:
    """A test, spec, fixture or mock file, by its directories or its name."""
    p = PurePosixPath(path)
    return (any(part.lower() in TEST_PATH_DIRS for part in p.parts[:-1])
            or TEST_FILE_RE.search(p.name) is not None
            or TEST_NAME_RE.search(p.name) is not None)


def reads_as_fixture(raw: str) -> bool:
    """A value that names itself a fixture (`fixture-bypass`, `mock-token-1`, `sk_test_xxx`)
    and carries no live key's prefix."""
    low = raw.lower()
    if low.startswith(LIVE_PREFIXES) or "_live_" in low:
        return False
    return FIXTURE_VALUE_RE.search(raw) is not None


def is_test_credential(m: SecretMatch) -> bool:
    return (m.rule not in VENDOR_RULES and is_test_path(m.path)
            and reads_as_fixture(m.raw))


# Stripe test mode (UNVAR-172): a test-mode key reaches the account's test data only.
STRIPE_TEST_RE = re.compile(r"(sk|rk|cs)_test_")
STRIPE_CLIENT_SECRET_RE = re.compile(r"pi_[A-Za-z0-9]{1,64}_secret_")
STRIPE_CLIENT_SECRET_NOTE = ("Stripe PaymentIntent client secret in a test file: read as test "
                             "mode, which reaches test data only")
# cs_test_ is a Checkout Session secret, not a key: nothing to roll (UNVAR-182).
STRIPE_CHECKOUT_NOTE = ("Stripe test-mode Checkout Session secret (cs_test_): reaches test data "
                        "only; live ones start cs_live_")


def stripe_test_note(m: SecretMatch) -> str | None:
    """Why a value is a Stripe test-mode credential, or None. A PaymentIntent client secret
    carries no mode, so it counts as test mode only in a test file, and never when it holds
    `_live_`, as reads_as_fixture decides (UNVAR-182)."""
    if prefix := STRIPE_TEST_RE.match(m.raw):
        if prefix.group(1) == "cs":
            return STRIPE_CHECKOUT_NOTE
        return (f"Stripe test-mode key ({prefix.group(0)}): reaches test data only; live keys "
                f"start {prefix.group(1)}_live_")
    if (is_test_path(m.path) and STRIPE_CLIENT_SECRET_RE.match(m.raw)
            and "_live_" not in m.raw.lower()):
        return STRIPE_CLIENT_SECRET_NOTE
    return None


# Env templates (UNVAR-172): a commented-out line in `.env.example` whose value is a
# placeholder once a vendor prefix is taken off (`# STRIPE_SECRET_KEY=sk_test_xxx`).
ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template")
VENDOR_PREFIX_RE = re.compile(r"(?:[srp]k_(?:test|live)_|whsec_|cs_(?:test|live)_)")


def is_env_template(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name.startswith(".env") and name.endswith(ENV_TEMPLATE_SUFFIXES)


def _env_template_placeholder(path: str, text: str, raw: str) -> bool:
    if not is_env_template(path) or not text.lstrip().startswith("#"):
        return False
    prefix = VENDOR_PREFIX_RE.match(raw)
    value = raw[prefix.end():] if prefix else raw
    return bool(value) and is_placeholder(value)


# Hits the target's own .gitleaksignore lists (UNVAR-172): still shown, at low severity.
GITLEAKSIGNORE = ".gitleaksignore"
MAX_IGNORE_BYTES = 1_000_000
MAX_IGNORE_LINE_DIGITS = 9
IGNORE_COMMIT_RE = re.compile(r"[0-9a-fA-F]{40}:")
SUPPRESSED_NOTE = "listed in .gitleaksignore (suppressed by the repository)"


@dataclass(frozen=True)
class IgnoreEntry:
    commit: str | None
    path: str
    rule: str
    line: int


LEADING_DOT_SLASH_RE = re.compile(r"(?:\./)++")


def _ignore_path(path: str) -> str:
    """The entry's path without its leading `./` pairs, taken off in one slice: one pair per
    pass copied the line each time, quadratic in a long run (UNVAR-182)."""
    m = LEADING_DOT_SLASH_RE.match(path)
    return path[m.end():] if m else path


def read_gitleaksignore(root: Path) -> list[IgnoreEntry]:
    """The entries of the root's .gitleaksignore: `path:rule:line` for a working-tree hit,
    `commit:path:rule:line` for a history one. A file over the size cap, or a link that leads
    out of the root, is not read."""
    file = root / GITLEAKSIGNORE
    try:
        real = file.resolve()
        real.relative_to(root.resolve())
        if not real.is_file() or real.stat().st_size > MAX_IGNORE_BYTES:
            return []
        text = read_file_text(real)
    except (OSError, ValueError):
        return []
    entries = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.rsplit(":", 2)
        # a line number is at most MAX_IGNORE_LINE_DIGITS digits: a longer one names no line,
        # and int() refuses one past Python's digit limit
        if (len(parts) != 3 or len(parts[2]) > MAX_IGNORE_LINE_DIGITS
                or not (parts[2].isascii() and parts[2].isdigit())):
            continue
        head, rule, line = parts
        commit = None
        if IGNORE_COMMIT_RE.match(head):
            commit, head = head[:40].lower(), head[41:]
        if head and rule:
            entries.append(IgnoreEntry(commit, _ignore_path(head), rule, int(line)))
    return entries


class GitleaksIgnore:
    """The entries of a .gitleaksignore, indexed so each hit is one set lookup however many
    entries there are. An absolute entry (gitleaks run on an absolute root) names the longest
    of `known` (the scan's paths) that it ends with at a "/" boundary: `/ci/repo/src/ax.ts`
    names `src/ax.ts`, and a root `ax.ts` only when no `src/ax.ts` is known. Only the last
    `MAX_DEPTH` parts are read, and none longer than the longest known path, so a long entry
    costs no more than a short one."""

    MAX_DEPTH = 64

    def __init__(self, entries: Iterable[IgnoreEntry], known: Iterable[str]) -> None:
        known_set = set(known)
        depth = min(max((p.count("/") + 1 for p in known_set), default=0), self.MAX_DEPTH)
        longest = max((len(p) for p in known_set), default=0)
        self._keys: set[tuple[str | None, str, str, int]] = set()
        for e in entries:
            path: str | None = e.path
            if e.path.startswith("/"):
                path, end = None, len(e.path)
                for _ in range(depth):
                    cut = e.path.rfind("/", 0, end)
                    if cut < 0 or len(e.path) - cut - 1 > longest:
                        break
                    tail = e.path[cut + 1:]
                    if tail in known_set:
                        path = tail
                    end = cut
            if path:
                self._keys.add((e.commit, path, e.rule, e.line))

    def lists(self, path: str, rule: str, line: int | None, commit: str | None) -> bool:
        """True when an entry names this hit: the same path, rule and line, and the same
        commit (a tree hit only a commitless entry)."""
        if line is None:
            return False
        return (commit.lower() if commit else None, path, rule, line) in self._keys


def gitleaks_ignored(entries: Iterable[IgnoreEntry], path: str, rule: str, line: int | None,
                     commit: str | None) -> bool:
    """True when an entry names this one hit, with no other path known."""
    return GitleaksIgnore(entries, [path]).lists(path, rule, line, commit)


def _plausible_openai_key(raw: str) -> bool:
    body = raw[3:]
    return (any(ch.isdigit() for ch in body) and any(ch.isalpha() for ch in body)
            and shannon_entropy(body) >= 3.5)


@dataclass(frozen=True)
class SecretRule:
    name: str
    pattern: re.Pattern[str]
    severity: Severity
    title: str
    value_group: int = 0
    keep_prefix: bool = False  # show the first 4 chars (safe only for well-known key prefixes)
    validate: Callable[[str], bool] | None = None
    applies: Callable[[str], bool] | None = None  # the paths the rule reads; None for all
    # A match whose value is text in its place, not a credential (UNVAR-243); None for none.
    # Not reported, but still masked: `scan_text(..., mask=True)` returns it.
    is_text: Callable[[re.Match[str]], bool] | None = None
    # Where the values are, for a rule one pattern cannot say (UNVAR-286): (path, line) to the
    # spans of its values. `pattern` is then only a mark the line must hold.
    find: Callable[[str, str], Iterable[tuple[int, int]]] | None = None
    # The tag its findings carry, where another rule already names the same thing.
    tag: str | None = None


# The key words every assignment rule reads, `SECRET_KEY` (Django, MinIO's `secretKey`)
# included: the generic rule left it out until UNVAR-243. `secret` alone needs a word end
# after it, so `secret[_-]?key` is tried next.
_CONFIG_KEYS = (
    r"api[_-]?key|secret|password|passwd|pwd|auth[_-]?token|access[_-]?token|token"
    r"|access[_-]?key|secret[_-]?key"
)
_DB_SCHEMES = r"postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql"
# One character of a quoted value with no whitespace, by its opening quote (UNVAR-155): any
# character but that quote, whitespace or a backslash; a backslash and the character it
# escapes, or a lone backslash before a final quote at the end of the line; a doubled quote
# with more of the value after it.
_DQ_UNIT = r'[^"\s\\]|\\(?:(?="[ \t\r]*+$)|\S)|""(?=[^\s"])'
_SQ_UNIT = r"[^'\s\\]|\\(?:(?='[ \t\r]*+$)|\S)|''(?=[^\s'])"
# The rest of a quoted string, spaces and all, to its closing quote or the end of the line
# (a final CR is left out); a doubled quote stays inside, as in the units above.
_DQ_REST = r'(?:[^"\\\r]|\\[^\r]?|""|\r(?!$))*+'
_SQ_REST = r"(?:[^'\\\r]|\\[^\r]?|''|\r(?!$))*+"
# A quoted value after a key and its separator: group 1 is the opening double quote, if it
# is one, and group 2 the value (UNVAR-155, below).
_QUOTED_VALUE = (
    r"(?:(\")|')"
    rf"((?=[^'\"\s]{{8}}|(?(1)(?:{_DQ_UNIT})|(?:{_SQ_UNIT})){{8}})"
    rf"(?(1)(?:{_DQ_UNIT})*+(?=\"(?!\"))|(?:{_SQ_UNIT})*+(?='(?!')))"
    rf"|(?=[^'\"\s]{{8,}}+['\"])(?(1){_DQ_REST}|{_SQ_REST}))"
)
# A type between a key's ":" and its "=" (UNVAR-235): it starts with a word character or "&"
# (`&str`, `&'static str`), then runs through words, brackets, `?`, `|` and blanks, possessive
# and bounded, so no comma, quote or "=" is ever inside it.
_TYPE = r"(?=[\w&])[\w.\[\]<>?|&' \t]{1,64}+"
_ASSIGN_EQ = r"=(?![=>~])"
# The separators the generic rule does not read: `=>` after a quoted key (PHP's and Ruby's
# `'password' =>`; after a bare name it is a JavaScript arrow function), `:=`, `: TYPE =`,
# and, after a blank, Go's `string =` and VBA's `As String =`.
_TYPED_SEP = (rf"(?:['\"][ \t]*+=>|['\"]?+[ \t]*+(?::=|:[ \t]*+{_TYPE}{_ASSIGN_EQ}"
              rf"|(?<=[ \t])(?:string|as[ \t]++string)[ \t]*+{_ASSIGN_EQ}))[ \t]*+")
# Any assignment of a secret-named target: those, and a plain `=` or `:`.
_ANY_SEP = (rf"(?:['\"][ \t]*+=>|['\"]?+[ \t]*+(?::=|{_ASSIGN_EQ}"
            rf"|:(?![:=])(?:[ \t]*+{_TYPE}{_ASSIGN_EQ})?"
            rf"|(?<=[ \t])(?:string|as[ \t]++string)[ \t]*+{_ASSIGN_EQ}))[ \t]*+")
# An environment variable's name, quoted or as a `process.env` property: any name, or one
# that ends in a secret word.
_ANY_NAME = r"['\"][\w.-]{1,128}+['\"]"
_SECRET_NAME = rf"['\"][\w.-]{{0,64}}(?:{_CONFIG_KEYS})['\"]"
_ANY_PROP = r"[\w$]{1,128}+"
_SECRET_PROP = rf"[\w$]{{0,64}}(?:{_CONFIG_KEYS})(?![\w$])"
# What an env read hangs off after an assignment (`os.`, `System.`, `std::`): at most three
# bounded parts, each ending at its own "." or "::".
_RECEIVER = r"(?:[\w$]{1,32}(?:\.|::)){0,3}"
_FALLBACK_OP = r"[ \t]*+(?:\|\||\?\?|\?:|or\b)[ \t]*+"


def _env_read(name: str, prop: str) -> str:
    """A read of the environment variable `name` (`prop` as a `process.env` property) and the
    operator or argument before its literal fallback (UNVAR-235)."""
    call = r"(?:\bget_?env|\benviron\.get|\benv\.(?:get|fetch)|\benv)\([ \t]*+"
    return (rf"(?:{call}{name}(?:[ \t]*+,[ \t]*+(?:default[ \t]*+=[ \t]*+)?"
            rf"|[ \t]*+\){_FALLBACK_OP})"
            rf"|\bprocess\.env(?:\.{prop}|\[[ \t]*+{name}[ \t]*+\]){_FALLBACK_OP}"
            rf"|\benv\[[ \t]*+{name}[ \t]*+\]{_FALLBACK_OP}"
            rf"|\benv::var\([ \t]*+{name}[ \t]*+\)[ \t]*+\.unwrap_or\([ \t]*+)")


# Config formats whose values need no quotes (UNVAR-142): an unquoted value after a
# secret-named key is a literal there. In code it is a call, a name or a type, so the
# unquoted rule never reads source files.
CONFIG_SUFFIXES = {".yaml", ".yml", ".ini", ".cfg", ".conf", ".properties", ".env"}
CONFIG_NAMES = {".npmrc", ".pypirc", ".yarnrc"}


def is_config_path(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return (PurePosixPath(name).suffix in CONFIG_SUFFIXES or name in CONFIG_NAMES
            or name.startswith(".env"))


def is_yaml_path(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in (".yaml", ".yml")


# Languages whose files hold connection strings with no quotes around them: a Dockerfile's `ENV`
# and a batch file's `set`, beside configuration, documentation and text of no known language.
LOOSE_LANGS = CONFIG_LANGS | DOC_LANGS | {"dockerfile", "batch"}


def _keyword_passwords(path: str, line: str) -> Iterable[tuple[int, int]]:
    language = detect_language(PurePosixPath(path), b"") if path else None
    return connection_passwords(line, loose=language is None or language in LOOSE_LANGS,
                                free=not path)  # `redact_text` names no file


# The public key token that names a .NET assembly (`PublicKeyToken=b77a...`) is no secret.
ADD_KEY_RE = re.compile(rf"(?i).*(?:{_CONFIG_KEYS})(?<!publickeytoken)")


def _letters(name: str) -> str:
    return re.sub(r"[\W_]++", "", name).lower()


def _add_setting_values(path: str, line: str) -> Iterable[tuple[int, int]]:
    """Each value of an `<add key="..." value="..."/>` whose key names a secret and whose value
    is one word that reads as a secret: not a label, a page or a path, nor the setting's own
    name or an Azure Key Vault reference."""
    for key, (start, end) in add_settings(line):
        raw = line[start:end]
        if (ADD_KEY_RE.fullmatch(key) and not unquoted_noise(path, key, raw)
                and not any(ch.isspace() for ch in raw) and "://" not in raw
                and not is_filled_in_later(raw)
                # a whole connection string: its password is the rule above's
                and not (PASSWORD_KEY_RE.search(raw) and CONTEXT_RE.search(raw))
                and _letters(raw) != _letters(key)  # `key="ResetPassword" value="reset-password"`
                and not ("." in raw and NAME_VALUE_RE.fullmatch(raw))):
            yield start, end


RULES: list[SecretRule] = [
    SecretRule("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
               Severity.critical, "Anthropic API key", keep_prefix=True),
    SecretRule("openai_key", re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_\-]{20,}\b"),
               Severity.critical, "OpenAI API key", keep_prefix=True,
               validate=_plausible_openai_key),
    SecretRule("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
               Severity.critical, "AWS access key ID", keep_prefix=True),
    SecretRule("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"),
               Severity.critical, "GitHub token", keep_prefix=True),
    SecretRule("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
               Severity.critical, "Slack token", keep_prefix=True),
    # A PKCS#8 `ENCRYPTED PRIVATE KEY` is a key too (UNVAR-201): its passphrase is often
    # beside it, and a weak one falls to an offline guess.
    SecretRule(
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?"
                   r"PRIVATE KEY(?: BLOCK)?-----"),
        Severity.critical, "Private key material",
    ),
    SecretRule(
        "connection_string",
        re.compile(
            rf"\b(?:{_DB_SCHEMES})://[^\s:/@]{{0,256}}:([^\s@]{{1,256}})@[^\s'\"]+"
        ),
        Severity.critical, "Database connection string with embedded password", value_group=1,
    ),
    # `password = "..."`, `"api_key": '...'`. The key may end a longer name (`db_password`):
    # nothing before it changes what matches, so the pattern starts at the key, with no run
    # before it to backtrack over (UNVAR-155: an unbounded `[\w.-]*` there took minutes on a
    # 200 KB line). A quoted value runs to its real closing quote, as JSON, YAML and most
    # languages read it: a backslash escapes the next character, a doubled opening quote
    # (`'it''s'`) stays inside, and so does the other kind of quote, so no tail of a value
    # with an escaped quote is left in the excerpt. A doubled quote before a space
    # (`'it'' s'`) is not a closing quote either: the value then runs to its real one. A
    # backslash before a final quote at the end of the line is literal (`'C:\dir\'` in
    # YAML). A value with no whitespace of 8 or more characters is reported; one the old
    # rule matched only in part (an escaped or doubled quote, then a space or the end of the
    # line) is reported whole, to its closing quote or the end of the line. Every run is
    # possessive, so each character is read a bounded number of times.
    SecretRule(
        "generic_assignment",
        re.compile(rf"(?i)(?:{_CONFIG_KEYS})\b['\"]?+\s*+[:=]\s*+{_QUOTED_VALUE}"),
        Severity.critical, "Hardcoded credential assignment", value_group=2,
        validate=_plausible_generic_value, is_text=_mapped_text,
    ),
    # The same quoted value after a secret-named key written another way (UNVAR-235): a type
    # annotation (`password: Optional[str] = "..."`, `apiKey: string`, `API_KEY: &'static
    # str`, `String`), Go's `:=` and `name string =`, PHP's and Ruby's `=>`, and VBA's
    # `Const KEY As String =`. The type is one bounded possessive run with no comma, quote
    # or `=`, so it never reaches into the next key's value; `==` and `=>` after it are not
    # an assignment.
    SecretRule(
        "typed_assignment",
        re.compile(rf"(?i)(?:{_CONFIG_KEYS})\b{_TYPED_SEP}{_QUOTED_VALUE}"),
        Severity.critical, "Hardcoded credential assignment", value_group=2,
        validate=_plausible_typed_value,
    ),
    # A literal fallback for a credential read from the environment (UNVAR-235): the default
    # of `getenv`, `environ.get`, `env.get`, `ENV.fetch` or `env(...)` (Django-environ's
    # `default=` too), or the right of `||`, `??`, `?:` or `or` after `process.env.X`,
    # `ENV["X"]` or one of those calls, or Rust's `env::var("X").unwrap_or(`. Either the
    # variable's name or the target it is assigned to is secret-named.
    SecretRule(
        "env_fallback",
        re.compile(rf"(?i)(?:(?:{_CONFIG_KEYS})\b{_ANY_SEP}{_RECEIVER}"
                   rf"{_env_read(_ANY_NAME, _ANY_PROP)}"
                   rf"|{_env_read(_SECRET_NAME, _SECRET_PROP)}){_QUOTED_VALUE}"),
        Severity.critical, "Hardcoded credential assignment", value_group=2,
        validate=_plausible_env_default,
    ),
    # Any other scheme with a "user:password@" authority (UNVAR-142); database schemes keep
    # the rule above. The password runs to the last "@" before the path, as USERINFO_RE
    # reads it, so one with a raw "@" is redacted whole. The user may be empty, here and in
    # the rule above (`redis://:pw@host`); an image digest after a tag
    # (`docker://nginx:1.25@sha256:...`) is not a host. Only the last "@" before the host
    # ends the password, so one longer than the window with a raw "@" is not reported rather
    # than cut short with its tail left in the excerpt. Every run is bounded or possessive,
    # and the "://" hint skips lines without a URL.
    SecretRule(
        "url_password",
        re.compile(
            rf"(?<![A-Za-z0-9+.-])(?!(?:{_DB_SCHEMES})://)[A-Za-z][A-Za-z0-9+.-]{{0,31}}://"
            r"[^\s:/?#@'\"`<>\[\]]{0,256}:([^\s/?#'\"`<>]{1,256})@"
            r"(?![^\s/?#@'\"`<>]*+@)(?!sha(?:256|384|512):)[^\s/?#@'\"`<>]"
        ),
        Severity.critical, "URL with embedded password", value_group=1,
        validate=_plausible_url_password,
    ),
    # `password: s3cret`, `db.password = s3cret`, `//registry/:_authToken=npm_...` in YAML,
    # INI, .npmrc and .env-style files (UNVAR-142). Quoted values are the rule above's. A Helm
    # `existingSecret` names a Secret object, not a value. The value is one token that runs to
    # the end of the line or a " #" comment, or, after "{" or ", " (a YAML flow mapping), to
    # the next "," or "}": a match never ends inside a value, so no tail of it is left in the
    # excerpt, and a value with spaces is not reported. The run is possessive and bounded, so
    # a long line of failed starts (`pwd:pwd:... x`) costs at most 1 KB each. Any number of
    # blanks may follow the "{" or "," (an aligned flow map), and the value still ends
    # before the next "," or "}" (UNVAR-157).
    SecretRule(
        "config_assignment",
        re.compile(
            rf"(?i)(?:([{{,])[ \t]*+)?(?<![\w.-])['\"]?"
            rf"(?P<key>[\w.-]{{0,64}}(?<!existing)(?<!existing[_-])(?:{_CONFIG_KEYS}))"
            r"['\"]?[ \t]*[:=][ \t]*"
            r"((?(1)[^\s,}'\"`][^\s,}]{0,1023}+|[^\s'\"`]\S{0,1023}+))"
            r"(?(1)(?=[ \t]*[,}])|(?=[ \t\r]*$|[ \t]+#))"
        ),
        Severity.critical, "Hardcoded credential in a configuration file", value_group=3,
        validate=_plausible_unquoted_value, applies=is_config_path,
    ),
    # A Kubernetes `env` entry with a secret name and a literal value (UNVAR-142): this
    # pattern reads the one-line flow form; `KubeEnvTracker` reads the usual two-line form. A
    # quoted value runs to its closing quote (`\"` and `''` stay inside it), a plain one to the
    # next "," or "}", and either must then end at "," or "}"; anything else is not reported,
    # so no tail of a value is left behind.
    SecretRule(
        "kubernetes_env",
        re.compile(
            rf"(?i)\{{[ \t]*name:[ \t]*['\"]?(?P<key>[\w.-]{{0,64}}(?:{_CONFIG_KEYS}))['\"]?"
            r"[ \t]*,[ \t]*value:[ \t]*(?:(?P<dq>\")|(?P<sq>')|)"
            r"((?(dq)(?:[^\"\\\r\n]|\\.)*+|(?(sq)(?:[^'\r\n]|'')*+|[^\s,}'\"][^\s,}]*+)))"
            r"(?(dq)\"|(?(sq)'|))(?=[ \t]*[,}])"
        ),
        Severity.critical, "Hardcoded credential in a Kubernetes env value", value_group=4,
        validate=_plausible_unquoted_value, applies=is_yaml_path,
    ),
    # A password named by key in a connection string (`Server=...;Password=...;`, a JDBC URL,
    # `host=... password=...`), and a .NET setting `<add key="SmtpPassword" value="..."/>`
    # (UNVAR-286). Last, so that what the rules above report keeps its rule and fingerprint.
    SecretRule(
        "connection_string_pairs", PASSWORD_KEY_RE,
        Severity.critical, "Database connection string with embedded password",
        find=_keyword_passwords, tag="connection_string",
    ),
    SecretRule(
        "config_add_setting", re.compile(r"(?i)<add\s"),
        Severity.critical, "Hardcoded credential in a configuration file",
        validate=_plausible_unquoted_value, find=_add_setting_values, tag="config_assignment",
    ),
    # ASP.NET's `<machineKey validationKey="<hex>" decryptionKey="<hex>">`, which signs and
    # encrypts its cookies, often with an attribute to a line, so the tag is not asked for.
    # `AutoGenerate` is no key, and `,IsolateApps` after one is not part of it.
    SecretRule(
        "machine_key",
        re.compile(r"(?i)(?<![\w.-])(?:validation|decryption)Key\s*+=\s*+\\?[\"']"
                   r"([0-9a-f]{32,}+)(?=[,\"'\\])"),
        Severity.critical, "Hardcoded credential in a configuration file", value_group=1,
        tag="config_assignment",
    ),
]

K8S_NAME_RE = re.compile(
    r"^([ \t]*(?:-[ \t]+)?)name:[ \t]*['\"]?([\w.-]{1,128})['\"]?[ \t\r]*(?:#.*)?$")
K8S_VALUE_RE = re.compile(r"^([ \t]*(?:-[ \t]+)?)value:[ \t]*(\S.{0,1023})$")
SECRET_NAME_RE = re.compile(rf"(?i)[\w.-]{{0,64}}(?:{_CONFIG_KEYS})")

# The tags that make a secrets finding a credential match (UNVAR-188): a gitleaks result or
# one of the built-in rules. An allowlist, so the suppression-file finding, and anything the
# scanner reports later that is not a match, stays out of "Credential-like values".
CREDENTIAL_TAGS = frozenset({r.tag or r.name for r in RULES} | {"gitleaks"})


def is_credential_finding(f: Finding) -> bool:
    """A secrets finding that reports a credential value, in the tree or in history."""
    return f.scanner == "secrets" and not CREDENTIAL_TAGS.isdisjoint(f.tags)


def is_history_finding(f: Finding) -> bool:
    """A secret found only in git history (tagged by the secrets scanner)."""
    return "history" in f.tags or f.title.endswith("in git history")  # older artifacts


def credential_counts(findings: Iterable[Finding]) -> tuple[int, int]:
    """(working tree, git history only): the credential matches among `findings`, the one
    count behind the risk row, findings.md and the prose facts (UNVAR-188)."""
    creds = [f for f in findings if is_credential_finding(f)]
    history = sum(1 for f in creds if is_history_finding(f))
    return len(creds) - history, history


YAML_DOUBLE_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*+)"')
YAML_SINGLE_QUOTED_RE = re.compile(r"'((?:[^']|'')*+)'")


def _yaml_scalar(text: str) -> str:
    """The scalar a YAML value holds, as written: the text inside its quotes (an escaped `\"`
    or a doubled `''` stays inside), or up to a comment. An unclosed quote, or text after the
    closing one, runs to the end of the line, so the whole value is redacted, never a prefix."""
    text = text.strip()
    if text[:1] in ("'", '"'):
        quoted = YAML_DOUBLE_QUOTED_RE if text[0] == '"' else YAML_SINGLE_QUOTED_RE
        m = quoted.match(text)
        if m and (m.end() == len(text) or re.match(r"\s+#", text[m.end():])):
            return m.group(1)
        return text[1:]  # unclosed, or text after the closing quote: all of it is the value
    return text.split(" #", 1)[0].strip()


# A block key with no value on its line (`env:`, `- env:`), which opens a nested block: at
# most an anchor and a tag (`&env`, `!!str`), then a block-scalar indicator (`|`, `>-`,
# `|2+`) whose text a Helm `tpl` renders as YAML (`extraEnv: |`), then a comment.
BLOCK_KEY_RE = re.compile(
    r"^([ \t]*)(-[ \t]+)?['\"]?([\w.-]{1,128})['\"]?[ \t]*:(?:[ \t]+[&!]\S{0,128}){0,2}"
    r"(?:[ \t]+[|>][+-]?\d?[+-]?)?[ \t\r]*(?:#.*)?$")
# The start of a line's key, after its indent and any "- ".
KEY_START_RE = re.compile(r"[ \t]*(?:-[ \t]+)?")
ITEM_RE = re.compile(r"^[ \t]*-(?:[ \t]|$)")
ENV_KEY_RE = re.compile(r"(?i)env")  # env, extraEnv, extraEnvVars, environment


BLOCK_PROPERTY_CHARS = ("&", "!", "|", ">")


def _opens_block(line: str) -> bool:
    """A line that ends in a key with no value (`"my key":`, `{{ .Values.k }}: |`), read or
    not: its comment, then up to three anchors, tags and block indicators, come off, and what
    is left ends in ":". Plain string operations, so a long line stays linear."""
    text = line.split(" #", 1)[0].split("\t#", 1)[0].rstrip()
    for _ in range(3):
        head, _sep, last = text.rpartition(" ")
        if not head or not last.startswith(BLOCK_PROPERTY_CHARS):
            break
        text = head.rstrip()
    return text.endswith(":")


class KubeEnvTracker:
    """Kubernetes `env` entries span two lines, `- name: DB_PASSWORD` then `value: <literal>`
    at the same key column; `feed` returns the value when a line completes a secret one, and
    leaves the entry's name in `name`. An entry counts only in an env list: one whose parent
    block key holds "env", or whose parent is not known (a file that is the list, a history
    hunk that starts inside it). Any other `name:`/`value:` list (parameters, settings) is
    not one (UNVAR-157)."""

    def __init__(self) -> None:
        self.column: int | None = None
        self.name = ""
        # open block keys: (column, key), the key None when it could not be read
        self.parents: list[tuple[int, str | None]] = []

    def observe(self, line: str) -> None:
        """Track the block keys open at `line`, whether or not it is an added line."""
        if not line.strip() or line.lstrip().startswith("#"):
            return
        column = len(line) - len(line.lstrip(" \t"))
        item = ITEM_RE.match(line) is not None
        # a list item may sit at its parent key's column (`env:` then `- name: x`)
        while self.parents and (self.parents[-1][0] > column
                                or (self.parents[-1][0] == column and not item)):
            self.parents.pop()
        if m := BLOCK_KEY_RE.match(line):
            self.parents.append((len(m.group(1)) + len(m.group(2) or ""), m.group(3)))
        elif _opens_block(line):  # a key it cannot read: the parent is not known (fail safe)
            self.parents.append((KEY_START_RE.match(line).end(), None))  # type: ignore[union-attr]

    def in_env_list(self) -> bool:
        if not self.parents or self.parents[-1][1] is None:
            return True
        return ENV_KEY_RE.search(self.parents[-1][1]) is not None

    def feed(self, line: str) -> str | None:
        column, self.column = self.column, None
        if not line.strip() or line.lstrip().startswith("#"):
            self.column = column  # a blank or comment line keeps the entry open
            return None
        self.observe(line)
        if "name:" in line and (m := K8S_NAME_RE.match(line)):
            if SECRET_NAME_RE.fullmatch(m.group(2)) and self.in_env_list():
                self.column = len(m.group(1))
                self.name = m.group(2)
            return None
        if column is not None and "value:" in line and (m := K8S_VALUE_RE.match(line)):
            if len(m.group(1)) == column:
                return _yaml_scalar(m.group(2))
        return None


# Credentials before the host: everything between "://" and the last "@" before the path,
# as a URL parser reads the authority, so a password with a raw "@" goes whole and a VCS
# "@<rev>" in the path stays (UNVAR-108). Once a "user:" or a "user@" has started the
# authority, a raw "?" or "#" before that last "@" is read as part of the password, not as a
# query or fragment (UNVAR-127); before either, it ends the host as usual, so
# `https://host?email=a@b.com` keeps its host. Failing that, a "user:password@" is greedy to
# the last "@" within 256 characters (a bound that keeps a long line linear), so a password
# with a raw "/" goes whole too, unless the ":" is a port (`http://localhost:5173/@vite/client`)
# or inside an IPv6 host. Only a scheme URL ("://") matches: an e-mail address,
# `git@host:org/repo` or a decorator never does. A user name without a password
# ("token@host") is removed too.
_NOT_PORT = r"(?!\d{1,5}(?:/|$))"  # a port before a path, or alone
USERINFO_RE = re.compile(
    r"(?<=://)(?:[^\s/?#:@\['\"`<>]*(?:@|:" + _NOT_PORT + r")[^\s/'\"`<>]*@"
    r"|[^\s/?#'\"`<>]+@"
    r"|[^\s/?#@:\['\"`<>]*:" + _NOT_PORT + r"[^\s'\"`<>]{0,256}@)")


# Joins the extract phase's inputs hash, and a unit's when its file holds URL credentials:
# bump it when `redact_text` masks more, so stored model text is redacted again once, from
# the model cache where it still holds the call (UNVAR-127).
MODEL_TEXT_REDACTION = "url-userinfo-masked"


def mask_userinfo(text: str, mask: str = "***") -> str:
    """`text` with the user and password of every scheme URL replaced by `mask`."""
    if "://" not in text or "@" not in text:  # the common case, and no regex cost
        return text
    return USERINFO_RE.sub(lambda _: mask + "@", text)


# How a scheme-less git spec starts (`github:org/repo`, `git@host:path`); one with "://"
# is a URL, masked by `mask_userinfo`.
GIT_SPEC_PREFIXES = ("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "gist:",
                     "hg+", "svn+", "bzr+")


# A package manager's own protocol (`patch:pkg@npm:1.0.0#...`), never an scp user.
PACKAGE_PROTOCOLS = ("npm:", "patch:", "workspace:", "jsr:", "catalog:", "exec:", "link:",
                     "portal:", "file:")


def _spec_secret(token: str) -> tuple[int, int] | None:
    """The span of `token` that `mask_spec` hides, as (start, end), or None."""
    at = token.rfind("@")
    if at < 0 or "://" in token:
        return None
    low = token.lower()
    prefix = next((p for p in GIT_SPEC_PREFIXES if low.startswith(p)), None)
    if prefix is None:
        host, colon, _ = token[at + 1:].partition(":")
        scp = (":" in token[:at] and colon and host
               and not any(c in host for c in "/?#() \t")
               and not low.startswith(PACKAGE_PROTOCOLS))
        return (0, at) if scp else None
    if prefix == "git@" and at == 3:
        return None
    start = 0 if prefix == "git@" else len(prefix)
    return (start, at) if at >= start else None


def _token_spans(token: str, offset: int = 0) -> list[tuple[int, int]]:
    """The spans `mask_spec` hides in one whitespace-free token, moved by `offset`: the token
    read as one spec and, when it holds "||", each of its "||"-joined specs (UNVAR-167). A
    "|" may sit in a password (`github:u:p||q@org/r`), so every span either reading hides is
    hidden: two specs joined by a bare "||" may show as one, never with a credential."""
    spans = [(offset + s[0], offset + s[1]) for s in [_spec_secret(token)] if s]
    if "||" in token:
        for part in token.split("||"):
            if (span := _spec_secret(part)) is not None:
                spans.append((offset + span[0], offset + span[1]))
            offset += len(part) + 2
    return spans


def _apply_spans(text: str, spans: list[tuple[int, int]], mask: str) -> str:
    """`text` with every span, merged where they meet, replaced by `mask`."""
    if not spans:
        return text
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out, pos = [], 0
    for start, end in merged:
        out += [text[pos:start], mask]
        pos = end
    out.append(text[pos:])
    return "".join(out)


def may_hold_credential(spec: str) -> bool:
    """Whether a spec may hold a user, password or token: a URL, a git spec, or a ":" past a
    package protocol's own (`file:../a` and `18.2.0` cannot; `user:password@host:path` can)."""
    low = spec.lower()
    if "://" in low or low.startswith(GIT_SPEC_PREFIXES):
        return True
    rest = next((spec[len(p):] for p in PACKAGE_PROTOCOLS if low.startswith(p)), spec)
    return ":" in rest


def mask_spec(value: str, mask: str = "***") -> str:
    """A scheme-less git spec (`github:user:password@org/repo`, `git:token@host:path`)
    without its user and password (UNVAR-134): everything between the prefix and the spec's
    last "@" becomes `mask`, so a password holding "/", "?", "#" or "@" is hidden whole,
    never cut. `git@host:path` keeps its fixed user, which is no secret. An scp-style spec
    with no prefix and a password (`user:password@host:path`: a ":" before the last "@",
    and a host then a ":" after it) is masked the same way, from its start. Any other text,
    a URL included, is returned as it is.

    A value of several specs (UNVAR-167), joined by whitespace or "||", has each spec masked
    on its own as well, so a range or URL in front of a spec never hides that spec's
    credential. A password may hold a space or "||": a word that may hold a credential is
    masked together with the words after it up to the next one with an "@", and on through
    the words after that which start no spec of their own (`github:u:p@q r@org/repo`). The
    result hides the union of what the whole value read as one spec hides, what each joined
    run hides (read as one spec and as its "||" parts) and what each word hides alone, so
    it never shows what the whole value masked before UNVAR-167 hid."""
    if "@" not in value:
        return value
    return _apply_spans(value, _spec_spans(value), mask)


def mask_spec_cut(value: str, cut: str, mask: str = "***") -> str:
    """`mask_spec(value)` cut at its first `cut` character that is not masked, and never
    later than the first one the value read as one spec leaves (UNVAR-134's rule: a password
    may hold `cut`, so the value is masked before it is cut). A wider mask (UNVAR-167) that
    swallows that character never lets the text after it show."""
    whole = _spec_secret(value) if "@" in value else None
    pos = value.find(cut)
    if whole and whole[0] <= pos < whole[1]:
        pos = value.find(cut, whole[1])
    if pos < 0:
        pos = len(value)
    spans = [(s, min(e, pos)) for s, e in _spec_spans(value) if s < pos] if "@" in value \
        else []
    return _apply_spans(value[:pos], spans, mask).split(cut, 1)[0]


def _spec_spans(value: str) -> list[tuple[int, int]]:
    """The spans of `value` that `mask_spec` hides (one pass)."""
    if not any(c.isspace() for c in value):
        return _token_spans(value)
    spans = [s for s in [_spec_secret(value)] if s]  # the whole value read as one spec
    words = re.split(r"(\s+)", value)  # words at even places, the whitespace between them
    n = len(words)
    starts_at = [0] * n  # where each word starts in `value`
    for i in range(1, n):
        starts_at[i] = starts_at[i - 1] + len(words[i - 1])
    own = [_token_spans(w, starts_at[i]) if "@" in w else [] for i, w in enumerate(words)]
    # a word that starts a spec of its own: a run never joins one after its first "@"
    starts = [bool(own[i]) or words[i] == "||" or "://" in words[i]
              or words[i].lower().startswith(GIT_SPEC_PREFIXES) for i in range(n)]
    # from the end, the next word holding an "@" and the next start at or after each even
    # place; from the front, the last word holding an "@" at or before it: one pass each
    next_at, next_start = [n] * (n + 2), [n] * (n + 2)
    for i in range(n - 1 - (n - 1) % 2, -1, -2):
        next_at[i] = i if "@" in words[i] else next_at[i + 2]
        next_start[i] = i if starts[i] else next_start[i + 2]
    prev_at = [-1] * n
    for i in range(0, n, 2):
        prev_at[i] = i if "@" in words[i] else (prev_at[i - 2] if i else -1)
    i = 0
    while i < n:
        spans += own[i]
        last = i
        if words[i] and may_hold_credential(words[i]) and next_at[i] < n:
            last = next_at[i]
            stop = next_start[last + 2] if last + 2 < n else n
            end = stop - 2 if stop < n else n - 1  # the last word before the next start
            last = max(last, prev_at[end])
        if last > i:
            for j in range(i + 2, last + 1, 2):
                spans += own[j]
            run = value[starts_at[i]:starts_at[last] + len(words[last])]
            spans += _token_spans(run, starts_at[i])
        i = last + 2
    return spans


def fingerprint(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


@dataclass
class SecretMatch:
    rule: str
    path: str
    line: int | None
    raw: str
    line_text: str
    commit: str | None = None
    identity: str | None = None  # what tells two values apart when raw does not (PEM keys)
    # In a notebook (UNVAR-133): the cell, with `line` then a line within it, and whether
    # the match is in the cell's stored output (`line` then counts in that output's text).
    cell: int | None = None
    output: bool = False
    # A URL password on an example host in a README or docs file (UNVAR-157).
    doc_example: bool = False
    # A URL credential on a placeholder host in a comment, docstring or prose file
    # (UNVAR-194): still masked before a model call, but not reported.
    placeholder_url: bool = False
    column: int | None = None  # where the value starts in its line


def fingerprint_of(m: SecretMatch) -> str:
    return fingerprint(m.identity or m.raw)


# A literal each rule's match must contain; lines without it skip the regex.
RULE_HINTS: dict[str, tuple[str, ...]] = {
    "anthropic_key": ("sk-ant-",), "openai_key": ("sk-",), "aws_access_key": ("akia", "asia"),
    "github_token": ("gh",), "slack_token": ("xox",), "private_key": ("private key",),
    "connection_string": ("://",),
    "generic_assignment": ("key", "secret", "password", "passwd", "pwd", "token"),
    "typed_assignment": ("key", "secret", "password", "passwd", "pwd", "token"),
    "env_fallback": ("key", "secret", "password", "passwd", "pwd", "token"),
    "url_password": ("://",),
    "config_assignment": ("key", "secret", "password", "passwd", "pwd", "token"),
    "kubernetes_env": ("value",),
    "connection_string_pairs": ("password", "pwd"), "config_add_setting": ("<add",),
    "machine_key": ("validationkey", "decryptionkey"),
}


def line_may_match(rule: SecretRule, line: str) -> bool:
    hints = RULE_HINTS.get(rule.name)
    if not hints:
        return True
    low = line.lower()
    return any(h in low for h in hints)


GITIGNORED_NOTE = "gitignored: present in the ingested copy, not in the repository"
# Without git, whether a file matching an ignore rule is tracked is unknown: a .env committed
# before it was ignored still matches the rule and is still in the repository.
IGNORE_RULE_NOTE = "matches a .gitignore rule: may be absent from the repository"


def tracked_paths(root) -> set[str] | None:
    """The paths git tracks in root, or None when that is unknown (no git, or git failed).
    The census's "gitignore" reason comes from the ignore rules alone, not from the index."""
    if not is_git_repo(root):
        return None
    try:
        return {p for p in git(["ls-files", "-z"], root).split("\0") if p}
    except GitError:
        return None


def ignore_note(path: str, gitignored: set[str], tracked: set[str] | None) -> str | None:
    """What a secret's evidence says about a file the census recorded as gitignored."""
    if path not in gitignored:
        return None
    if tracked is None:
        return IGNORE_RULE_NOTE
    return None if path in tracked else GITIGNORED_NOTE


def tree_skip_reason(rec) -> str | None:
    """Why the working-tree pass did not read this file, or None if it did. Tool caches are
    skipped by path, whatever the census's exclusion reason: gitignore wins there (pytest
    writes its own .gitignore into .pytest_cache), and a cache holds copies of test data, not
    credentials. Build output (dist/, .next/) is still read, because a key baked into a
    shipped bundle is a live leak, and so is every other gitignored text file (a .env)."""
    if rec.classification in (Classification.binary, Classification.vendored):
        return rec.classification.value
    if rec.bytes > MAX_SCAN_BYTES:
        return "over 5 MB"
    if rec.exclusion_reason == "lockfile":
        return "lockfile"
    cache = tool_cache_dir(PurePosixPath(rec.path))
    if cache:
        return f"tool cache: {cache}"
    return None


def dedupe_gitleaks_history(items: list[dict]) -> list[dict]:
    """One gitleaks history result per rule, file, and commit: gitleaks reports the same
    secret again at each line a later diff hunk moves it to."""
    seen: set[tuple[str, str, str]] = set()
    out = []
    for e in items:
        key = (str(e.get("RuleID")), str(e.get("File")), str(e.get("Commit")))
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out


def history_note(sha: str, path: str, skipped_reason: str | None) -> str:
    """The note on a secret found only in history. A file the tree pass skipped (vendored,
    oversized, a lockfile) is still present, so it was not "removed"."""
    if skipped_reason:
        return (f"added in commit {sha}; the file is still in the working tree but was not "
                f"scanned there ({skipped_reason}); recoverable by anyone with repository access")
    return (f"added in commit {sha}; removed from the working tree but recoverable by anyone "
            f"with repository access")


def _rule(name: str) -> SecretRule:
    return next(r for r in RULES if r.name == name)


# A secret-named key, or a Kubernetes `value:` (its secret name sits in `name:`), and its
# separator, for masking in config files (below).
CONFIG_KEY_SEP_RE = re.compile(
    rf"(?i)(?<![\w.-])(?:['\"]?[\w.-]{{0,64}}(?:{_CONFIG_KEYS})['\"]?|value)[ \t]*[:=][ \t]*")
# One redaction marker (with a kept key prefix such as `sk-a`), quoted or not. A comment
# after it is masked too: it may hold the rest of a value an INI parser reads as one.
LONE_MARKER_RE = re.compile(r"['\"]?\S{0,4}…\[redacted \d+ chars\]['\"]?\s*")


def _mask_after_config_key(text: str) -> str:
    """In a config file, everything after the first secret-named key (or Kubernetes `value:`)
    on the line: a value the rules decline to report (it has spaces, sits in an aligned flow
    map, or ends at a bare CR) must not show beside one they do report (UNVAR-142 QC). A lone
    redaction marker, the usual case, is kept as it is."""
    key = CONFIG_KEY_SEP_RE.search(text)
    if key is None or not text[key.end():] or LONE_MARKER_RE.fullmatch(text, key.end()):
        return text
    return text[:key.end()] + "…[redacted]"


# A secret-named key in any file (`DB_PASSWORD=`, `"api_key": `, `--db-password `) and its
# separator, then the start of its value (UNVAR-190). A key ending in `_FILE` or `_URL` is
# not secret-named: the key must end in its secret word.
LINE_KEY_RE = re.compile(
    rf"(?i)(?<![\w.-])['\"]?(?P<key>[\w.-]{{0,64}}(?:{_CONFIG_KEYS}))['\"]?"
    r"(?:(?P<op>[ \t]*+(?:=>|[:=]{1,2})[ \t]*+)|(?P<ws>[ \t]++))(?=\S)")
# A value already redacted: a marker, with a kept prefix such as `sk-a`, or a value masked
# for a model (`[masked***]`, UNVAR-109) that the model quoted, quoted or not.
VALUE_MARKER_RE = re.compile(
    r"(['\"]?)(?:\S{0,4}…\[redacted(?: \d+ chars)?\]|" + MASK_MARKER_RE + r")\1")
# One shell-style word: unquoted runs, backslash escapes and quoted strings (a doubled
# quote stays inside); an unclosed quote runs to the end of the line.
VALUE_WORD_RE = re.compile(
    r"""(?:[^\s"'\\]++|\\.?|"(?:[^"\\]++|\\.?)*+(?:"|\Z)|'[^']*+(?:'|\Z))++""")
SHELL_NAME_RE = re.compile(r"[A-Z0-9_.]+")


def mask_named_values(line: str) -> str:
    """`line` with the value of every secret-named key that is not already a redaction
    marker shown as `…[redacted]` (UNVAR-190): on a line with a reported secret, a value the
    rules decline (unquoted outside a config file, or quoted with a space) must not show
    beside it. `KEY=value` and `key: "value"` lose one word; a flag (`--password value`)
    loses its next word; an upper-case name and a space (Dockerfile `ENV DB_PASSWORD value`)
    loses the rest of the line, since that is what Docker reads as the value. A lower-case
    word and a space is prose, not a key."""
    parts: list[str] = []
    kept = pos = 0  # line[kept:] is not yet in parts; keys are looked for from pos
    while (m := LINE_KEY_RE.search(line, pos)) is not None:
        start = m.end()
        if (marker := VALUE_MARKER_RE.match(line, start)) is not None:
            pos = marker.end()
            continue
        key = m.group("key")
        if m.group("ws") is not None and not key.startswith("-"):
            if SHELL_NAME_RE.fullmatch(key):
                return "".join(parts) + line[kept:start] + "…[redacted]"
            pos = m.end("key")
            continue
        word = VALUE_WORD_RE.match(line, start)
        parts += [line[kept:start], "…[redacted]"]
        kept = pos = word.end() if word is not None else len(line)
    return "".join(parts) + line[kept:]


# A line this many characters long times this many values is not quoted: hiding each value reads
# the line once, and only its first 200 characters would be shown (UNVAR-286).
MAX_REDACT_WORK = 50_000_000


def redact_line(line_text: str, matches: Iterable[SecretMatch]) -> str:
    """Redact every matched value on a line, and every other secret-named value on it
    (`mask_named_values`). Never returns a line containing a raw value."""
    matches = list(matches)
    if len(line_text) * len(matches) > MAX_REDACT_WORK:
        return "[line redacted]"
    out = line_text
    if any(m.rule == "private_key" for m in matches):
        # an inline or one-line key: its body follows the header on this line (UNVAR-201)
        out = _mask_pem_line(out, False, True)[0]
    for m in sorted(matches, key=lambda m: -len(m.raw)):
        rule = _rule(m.rule)
        keep = m.raw[:4] if (rule.keep_prefix and len(m.raw) > 8) else ""
        out = out.replace(m.raw, f"{keep}…[redacted {len(m.raw)} chars]")
    if matches:
        out = mask_named_values(out)
    if any(is_config_path(m.path) for m in matches):
        out = _mask_after_config_key(out)
    out = out.strip()[:200]
    if any(m.raw in out for m in matches):
        return "[line redacted]"
    return out


URL_CLIP_MARGIN = 512  # past the 256-character "/" fallback cap, so a cut URL is masked whole


def clip_masked(text: str, limit: int) -> str:
    """The first `limit` characters of `text`, with URL user and password masked first over a
    window past the limit: masking after the cut would miss a URL whose "@host" fell beyond
    it, and keep `https://user:pass` (UNVAR-127)."""
    return mask_userinfo(text[:limit + URL_CLIP_MARGIN])[:limit]


PEM_END = "-----END"
PEM_KEY_MASK = "…[redacted private key]"
PEM_LINE_MASK = "…[redacted]"


def _mask_pem_line(line: str, inside: bool, starts: bool) -> tuple[str, bool]:
    """One line of free text with private key material masked (UNVAR-198), and whether a key
    block is still open at its end. `inside`: a block opened above runs into this line up to
    `-----END`; `starts`: a reported private key header is on this line, so everything after
    each header is masked up to its `-----END` (an inline body, `...-----\\nMIIE...`) or the
    end of the line. The `-----END` marker and the text after it are kept. Every search
    starts where the last one stopped, so a line is read a bounded number of times."""
    if not inside and not starts:
        return line, False
    header = _rule("private_key").pattern
    parts: list[str] = []
    pos = 0
    while True:
        if inside:
            stop = line.find(PEM_END, pos)
            if stop < 0:
                parts.append(PEM_LINE_MASK if line[pos:].strip() else line[pos:])
                return "".join(parts), True
            parts.append(PEM_LINE_MASK if line[pos:stop].strip() else line[pos:stop])
            pos, inside = stop, False
        m = header.search(line, pos) if starts else None
        if m is None:
            break
        parts += [line[pos:m.start()], PEM_KEY_MASK]
        pos, inside = m.end(), True
    parts.append(line[pos:])
    return "".join(parts), False


def _mask_pem_blocks(text: str, starts: set[int]) -> str:
    """`text` with each reported private key masked from its header through the text before
    its `-----END` line, or to the end of the text when no END follows (UNVAR-198). One pass
    over the lines, however many headers there are; the line count is kept."""
    out: list[str] = []
    inside = False
    for n, line in enumerate(text.split("\n"), start=1):
        masked, inside = _mask_pem_line(line, inside, n in starts)
        out.append(masked)
    return "\n".join(out)


def mask_key_blocks(text: str) -> str:
    """`text` with every private key masked from its header through the text before its
    `-----END` line, or to the end of the text when no END follows, as `redact_text` masks a
    reported one, but by its header alone, validated or not (UNVAR-202): a body line can match
    a pattern by chance (`/XXX+` as a TODO marker) and must never be read as text."""
    if "-----BEGIN" not in text:  # the common case, and no regex cost
        return text
    header = _rule("private_key").pattern
    starts = {n for n, line in enumerate(text.split("\n"), start=1) if header.search(line)}
    return _mask_pem_blocks(text, starts) if starts else text


# Key body lines quoted with no header beside them (UNVAR-201): the header in another string
# field, a quote that starts below it, or a stored text whose header was masked before
# UNVAR-198 as `…[redacted N chars]`. A full body line is 40 or more base64 characters with
# upper and lower case letters (a hex digest has one case); a run of full lines, and the
# shorter last line of a body after them, is masked when it is three lines or more and holds
# a digit, `+` or `/` (long mixed-case words do not). One full line alone (a hash) is kept.
BODY_HINT_RE = re.compile(r"[A-Za-z0-9+/]{40}|…\[redacted \d+ chars\]")
BODY_LINE_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
MIN_BODY_RUN = 3
# The lengths of every header the private key rule reported before UNVAR-198: a stored
# `…[redacted N chars]` of one of them, followed on its line by an inline body.
LEGACY_HEADER_LENGTHS = sorted({len(f"-----BEGIN {kind}PRIVATE KEY{block}-----")
                                for kind in ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "PGP ")
                                for block in ("", " BLOCK")})
LEGACY_HEADER_MASK_RE = re.compile(
    r"…\[redacted (?:" + "|".join(map(str, LEGACY_HEADER_LENGTHS)) + r") chars\]")


BODY_EDGE_PUNCTUATION = PEM_PUNCTUATION + "[]}"  # a JSON or Python list of body lines
BODY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
# What a quote puts before each line: Markdown quote marks, a list bullet, a line number
# (`12: `, `  12 | `). Each part needs its separator, so a body line itself is never cut.
BODY_PREFIX_RE = re.compile(r"[ \t]*(?:>[ \t]*)*(?:[-*][ \t]+)?(?:\d+[ \t]*[:|][ \t]*)?")


def _body_core(line: str) -> str:
    """A line's possible key body: a quote, list or line-number prefix, quotes, brackets,
    concatenation and a trailing escaped line break taken off."""
    core = line[BODY_PREFIX_RE.match(line).end():]  # type: ignore[union-attr]
    core = core.strip().strip(BODY_EDGE_PUNCTUATION)
    return _cut_escaped_newline(core).strip(BODY_EDGE_PUNCTUATION)


def _right_core(line: str, punctuation: str = BODY_EDGE_PUNCTUATION) -> str:
    """`line` up to its last string's end: closing quotes, brackets, concatenation and a
    trailing escaped line break taken off the right only, so it is a prefix of `line`."""
    return _cut_escaped_newline(line.rstrip(punctuation)).rstrip(punctuation)


def _lead_body(line: str) -> tuple[int, int] | None:
    """The span of a full body line quoted at the end of the line above a run, after a key
    or a list's `[` (`"key": "MIIE...",`, `k = ["MIIE...",`). Read from the right one
    character at a time, so a long line costs one pass."""
    core = _right_core(line)
    start = len(core)
    while start > 0 and core[start - 1] in BODY_CHARS:
        start -= 1
    if start == 0 or core[start - 1] not in "\"'`[":
        return None
    return (start, len(core)) if _full_body_line(core[start:]) else None


def _after_legacy_mask(line: str) -> bool:
    """`line` ends with a header mask stored before UNVAR-198 (`key = '''…[redacted 27
    chars]`, `"…[redacted 31 chars]\\n" +`): the body below it is a key's, however short."""
    core = _right_core(line, PEM_PUNCTUATION)
    m = LEGACY_HEADER_MASK_RE.search(core, max(0, len(core) - 32))
    return m is not None and m.end() == len(core)


def _full_body_line(core: str) -> bool:
    return (len(core) >= MIN_PEM_BODY_CHARS and BODY_LINE_RE.fullmatch(core) is not None
            and any(c.isupper() for c in core) and any(c.islower() for c in core))


def _body_run_has_symbols(cores: list[str]) -> bool:
    """A key body holds a digit, `+` or `/` somewhere; a run of long mixed-case words not."""
    return any(c.isdigit() or c in "+/" for core in cores for c in core)


def _mask_body_line(line: str, core: str) -> str:
    """`line` with its body masked: the core, and a `+`, `/` or `=` at either end of it that
    the punctuation strip took off, so no base64 character is left beside the mask."""
    prefix = BODY_PREFIX_RE.match(line)
    start = line.find(core, prefix.end() if prefix else 0)
    if start < 0:
        start = line.find(core)
    end = start + len(core)
    while start > 0 and line[start - 1] in "+/=":
        start -= 1
    while end < len(line) and line[end] in "+/=":
        end += 1
    return line[:start] + PEM_LINE_MASK + line[end:]


def _body_tail(core: str, below: str) -> bool:
    """The shorter last line of a body after full ones: base64 with a digit, `+`, `/` or `=`
    in it, or followed by its `-----END` line. A plain word after a body ("end") is prose."""
    if not core or BODY_LINE_RE.fullmatch(core) is None:
        return False
    return PEM_END in below or any(c.isdigit() or c in "+/=" for c in core)


def _mask_legacy_inline(line: str) -> str:
    """A line whose key header was stored as `…[redacted N chars]` with its body after it on
    the same line (`\\nMIIE...`, an escaped CRLF, spaces as in `_spaced_body`, or no
    separator): the body masked up to `-----END`."""
    m = LEGACY_HEADER_MASK_RE.search(line)
    if m is None:
        return line
    rest = line[m.end():]
    if (sep := _escaped_newline(rest)) > 0:
        body = rest[sep:]
    else:
        body = rest.lstrip(" \t") if _spaced_body(rest) else rest
    if not PEM_BODY_CHARS_RE.match(body):
        return line
    stop = body.find(PEM_END)
    segment = body if stop < 0 else body[:stop]
    if len(PEM_BODY_CHARS_RE.findall(segment)) < MIN_PEM_BODY_CHARS:
        return line
    return line[:m.end()] + PEM_LINE_MASK + ("" if stop < 0 else body[stop:])


def _mask_key_bodies(text: str) -> str:
    """`text` with every run of key body lines masked, line count kept (UNVAR-201). Each line
    is read once."""
    lines = [_mask_legacy_inline(line) for line in text.split("\n")]
    cores = [_body_core(line) for line in lines]
    i = 0
    while i < len(lines):
        if not _full_body_line(cores[i]):
            i += 1
            continue
        j = i
        while j < len(lines) and _full_body_line(cores[j]):
            j += 1
        if j < len(lines) and _body_tail(cores[j], lines[j + 1] if j + 1 < len(lines) else ""):
            j += 1  # the last line of a body is shorter
        # under an old header mask one line is a key's whole body (an Ed25519 key)
        need = 1 if i > 0 and _after_legacy_mask(lines[i - 1]) else MIN_BODY_RUN
        if j - i >= need and _body_run_has_symbols(cores[i:j]):
            for k in range(i, j):
                lines[k] = _mask_body_line(lines[k], cores[k])
            lead = _lead_body(lines[i - 1]) if i > 0 else None
            if lead is not None:  # the first body line, quoted after a key or a `[`
                lines[i - 1] = lines[i - 1][:lead[0]] + PEM_LINE_MASK + lines[i - 1][lead[1]:]
        i = j
    return "\n".join(lines)


def redact_text(text: str) -> str:
    """Redact every secret the rules recognise anywhere in free text (model output, notes,
    a line another scanner quotes), and the user and password of every scheme URL
    (UNVAR-127). Each line holding one, or a model's quote of a value masked for it
    (`[masked***]`), also has its other secret-named values masked, as in a secrets finding's
    excerpt (UNVAR-190). A private key is masked from its header through its END line, body
    included (UNVAR-198), and so is a run of key body lines with no header beside it
    (UNVAR-201)."""
    text = mask_userinfo(text)
    matches = scan_text("", text, mask=True)
    masked = _MASK_MARKER.search(text) is not None
    bodies = BODY_HINT_RE.search(text) is not None
    if not matches and not masked and not bodies:
        return text
    keys = {m.line for m in matches if m.rule == "private_key" and m.line is not None}
    out = _mask_pem_blocks(text, keys) if keys else text
    if bodies:
        out = _mask_key_bodies(out)
    for m in sorted(matches, key=lambda m: -len(m.raw)):
        rule = _rule(m.rule)
        keep = m.raw[:4] if (rule.keep_prefix and len(m.raw) > 8) else ""
        out = out.replace(m.raw, f"{keep}…[redacted {len(m.raw)} chars]")
    lines = out.split("\n")
    # A line holding a value masked for a model is a model's quote of a reported line.
    reported = {m.line for m in matches if m.line is not None} | (
        {n for n, line in enumerate(lines, start=1) if _MASK_MARKER.search(line)}
        if masked else set())
    for n in reported:
        lines[n - 1] = mask_named_values(lines[n - 1])
    out = "\n".join(lines)
    if any(m.raw in out for m in matches):
        return "[text redacted]"
    return out


def _redact_value(value):
    if isinstance(value, str):  # a model can also echo a hidden character (UNVAR-92)
        return redact_text(escape_hidden(value, at_start=False))
    if isinstance(value, list):
        return [_redact_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_value(v) for k, v in value.items()}
    return value


def redact_model_text[M](model: M) -> M:
    """A copy of a model's output with every string run through redact_text: a model can
    repeat a secret it read in a summary, a description, or a risk. Hidden characters are
    written as [U+XXXX] escapes too."""
    data = _redact_value(model.model_dump())  # type: ignore[attr-defined]
    return type(model).model_validate(data)  # type: ignore[attr-defined]


def redact(line_text: str, raw: str, keep_prefix: bool = True) -> str:
    keep = raw[:4] if (keep_prefix and len(raw) > 8) else ""
    out = line_text.replace(raw, f"{keep}…[redacted {len(raw)} chars]").strip()[:200]
    return out if raw not in out else "[line redacted]"


def _accepts(rule: SecretRule, raw: str) -> bool:
    if (rule.value_group or rule.find) and is_placeholder(raw):
        return False
    if is_documented_example(raw):
        return False
    return rule.validate is None or rule.validate(raw)


def _doc_example(rule: SecretRule, path: str, m: re.Match[str]) -> bool:
    """A URL password on an example host (RFC 2606) in a README or docs file (UNVAR-157);
    `localhost` is not one (UNVAR-171)."""
    if rule.name not in URL_RULES or not is_docs_path(path):
        return False
    host = URL_HOST_RE.match(m.string, m.end(rule.value_group))
    return (host is not None and is_example_host(host.group(1))
            and not is_loopback_name(host.group(1)))


def _placeholder_url(rule: SecretRule, path: str, m: re.Match[str],
                     doc: Callable[[], Sequence[tuple[int, int]]] | None) -> bool:
    """A URL credential on a placeholder host in a prose file, or in a comment or docstring
    of any other (`doc`: the line's spans, from `DocSpans`) (UNVAR-194)."""
    if rule.name not in URL_RULES:
        return False
    host = URL_HOST_RE.match(m.string, m.end(rule.value_group))
    if host is None or not is_placeholder_host(host.group(1)):
        return False
    if is_prose_path(path):
        return True
    return doc is not None and any(a <= m.start() < b for a, b in doc())


def _match_line(
    rule: SecretRule, path: str, lineno: int | None, text: str, commit: str | None,
    locale: bool = False, doc: Callable[[], Sequence[tuple[int, int]]] | None = None, *,
    mask: bool = False,
) -> list[SecretMatch]:
    """`mask` for a caller that hides values rather than reports them: a value a rule reads
    as text in its place (`SecretRule.is_text`) is still returned, so it is masked."""
    out = []
    if rule.applies is not None and not rule.applies(path):
        return out
    if locale and rule.name in UNQUOTED_RULES:  # a translation file (UNVAR-157)
        return out
    if not line_may_match(rule, text):
        return out
    if rule.find is not None:
        if rule.pattern.search(text) is None:
            return out
        for start, end in rule.find(path, text):
            raw = text[start:end]
            if _accepts(rule, raw) and not _env_template_placeholder(path, text, raw):
                out.append(SecretMatch(rule=rule.name, path=path, line=lineno, raw=raw,
                                       line_text=text, commit=commit, column=start))
        return out
    for m in rule.pattern.finditer(text):
        raw = m.group(rule.value_group) if rule.value_group else m.group(0)
        if rule.name in UNQUOTED_RULES and unquoted_noise(path, m.group("key"), raw):
            continue
        # `# KEY=sk_test_xxx` (UNVAR-172); a vendor-shaped key is read as in any other file
        if rule.name not in VENDOR_RULES and _env_template_placeholder(path, text, raw):
            continue
        if _accepts(rule, raw) and (mask or rule.is_text is None or not rule.is_text(m)):
            if rule.name in URL_RULES and _placeholder_userinfo(m, rule.value_group):
                continue  # `user:pass@`, in any file (UNVAR-194)
            out.append(SecretMatch(rule=rule.name, path=path, line=lineno, raw=raw,
                                   line_text=text, commit=commit,
                                   column=m.start(rule.value_group),
                                   doc_example=_doc_example(rule, path, m),
                                   placeholder_url=_placeholder_url(rule, path, m, doc)))
    return out


def has_url_password(text: str) -> bool:
    """True when `text` holds a scheme URL with a real (non-placeholder) password (UNVAR-142)."""
    return any(_match_line(_rule(name), "", None, text, None)
               for name in ("connection_string", "url_password"))


def _kube_env_match(tracker: KubeEnvTracker | None, path: str, lineno: int | None, text: str,
                    commit: str | None) -> list[SecretMatch]:
    if tracker is None:
        return []
    raw = tracker.feed(text)
    rule = _rule("kubernetes_env")
    if raw is None or len(raw) < 8 or not _accepts(rule, raw) or raw not in text:
        return []
    if unquoted_noise(path, tracker.name, raw):
        return []
    return [SecretMatch(rule=rule.name, path=path, line=lineno, raw=raw, line_text=text,
                        commit=commit)]


class _LineValues:
    """What the rules have matched on one line so far, in the order they run."""

    def __init__(self) -> None:
        self._values: set[str] = set()
        self._spans: list[tuple[int, int]] = []

    def new(self, found: list[SecretMatch], *, mask: bool = False) -> list[SecretMatch]:
        """The matches whose value no earlier rule matched on the same line: a GitHub token in
        `token: ghp_...` is one secret, not two (UNVAR-142). A connection string's password
        inside a value an earlier rule reported (a `.env` line, a whole string under a
        secret's name) is not reported again, only masked (UNVAR-286)."""
        if not mask and found and _rule(found[0].rule).find is not None:
            found = self._outside(found)
        out = []
        for m in found:
            if m.raw not in self._values:
                self._values.add(m.raw)
                out.append(m)
            if m.column is not None:
                self._spans.append((m.column, m.column + len(m.raw)))
        return out

    def _outside(self, found: list[SecretMatch]) -> list[SecretMatch]:
        """`found`, by column, without what lies in a span already matched."""
        spans = sorted(self._spans)
        out, i, end = [], 0, 0
        for m in found:
            at = m.column or 0
            while i < len(spans) and spans[i][0] <= at:
                end = max(end, spans[i][1])
                i += 1
            if at >= end:
                out.append(m)
        return out


def scan_text(path: str, text: str, commit: str | None = None, *,
              po_dirs: Collection[str] = (), mask: bool = False) -> list[SecretMatch]:
    """Matches in a file's text. `po_dirs` are the directories that hold `.po` files, so a
    translation file beside them is read as one (`is_locale_path`). `mask` for a caller that
    hides values rather than reports them (an excerpt, a model's prompt): a value the generic
    rule reads as text in a mapping entry is returned too, since masking errs on the side of
    hiding (UNVAR-243)."""
    matches: list[SecretMatch] = []
    lines = text.split("\n")
    locale = is_locale_path(path, po_dirs)
    kube = KubeEnvTracker() if is_yaml_path(path) and not locale else None
    language = comment_language(path)
    docs = DocSpans(language, lines) if language else None
    for lineno, line in enumerate(lines, start=1):
        seen = _LineValues()
        doc = partial(docs.spans, lineno - 1) if docs else None
        for rule in RULES:
            found = _match_line(rule, path, lineno, line, commit, locale, doc, mask=mask)
            if rule.name == "private_key" and found:
                inline = _pem_inline_body(line, found[0].raw)
                body = inline or (lines[lineno].strip() if lineno < len(lines) else "")
                if pem_body_is_placeholder(body):
                    continue
                for m in found:
                    m.identity = m.raw + body  # every PEM header is the same; the body is not
            matches.extend(seen.new(found, mask=mask))
        matches.extend(seen.new(_kube_env_match(kube, path, lineno, line, commit)))
    return matches


def _unquote_git_path(s: str) -> str:
    """Decode a git-quoted path ("b/donn\\303\\251es.py" with C escapes)."""
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        raw, _ = codecs.escape_decode(s[1:-1].encode("utf-8"))  # type: ignore[arg-type]
        return raw.decode("utf-8", errors="replace")
    return s


def _diff_target_path(header: str) -> str | None:
    """Path from a '+++ b/...' header, or None for /dev/null and unknown forms."""
    rest = _unquote_git_path(header[4:].strip())
    if rest.startswith("b/"):
        return rest[2:]
    return None


HUNK_START_RE = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)")


def scan_history_lines(lines: Iterable[str],
                       po_dirs: Collection[str] = ()) -> list[SecretMatch]:
    """Consume a `git log -p --format=%x1e%H` stream; return matches on added lines."""
    matches: list[SecretMatch] = []
    commit: str | None = None
    path: str | None = None
    locale = False
    pending_keys: list[SecretMatch] = []  # PEM headers waiting for their first body line
    kube: KubeEnvTracker | None = None  # added lines are consecutive within a hunk
    language: str | None = None
    docs: DocSpans | None = None  # the current hunk's added lines (UNVAR-194)
    for line in lines:
        if line.startswith("\x1e"):
            commit = line[1:].strip() or None
            path = None
            pending_keys = []
            kube = None
            language = docs = None
        elif line.startswith("+++ "):
            path = _diff_target_path(line)
            pending_keys = []
            locale = path is not None and is_locale_path(path, po_dirs)
            kube = (KubeEnvTracker() if path is not None and is_yaml_path(path) and not locale
                    else None)
            language = comment_language(path) if path is not None else None
            docs = DocSpans(language) if language else None
        elif line.startswith("@@") and kube is not None:
            kube = KubeEnvTracker()  # a new hunk: its parents are not known yet
        elif not line.startswith("+") and kube is not None:
            kube.column = None  # a removed or context line ends the entry
            if line.startswith(" "):
                kube.observe(line[1:])  # a context line still shows the parent keys
        if line.startswith("@@") and language:
            # a new hunk: what it starts inside is not known, unless it starts the file
            first = HUNK_START_RE.match(line)
            docs = DocSpans(language, start=first is not None and first.group(1) == "1")
        if line.startswith("+") and not line.startswith("+++") and path is not None:
            content = line[1:]
            for m in pending_keys:
                m.identity = m.raw + content.strip()
            if pending_keys and pem_body_is_placeholder(content):
                matches = [m for m in matches if all(m is not k for k in pending_keys)]
            pending_keys = []
            seen = _LineValues()
            doc = None
            if docs is not None:
                docs.lines.append(content)
                doc = partial(docs.spans, len(docs.lines) - 1)
            for rule in RULES:
                found = _match_line(rule, path, None, content, commit, locale, doc)
                if rule.name == "private_key" and found:
                    inline = _pem_inline_body(content, found[0].raw)
                    if inline and pem_body_is_placeholder(inline):
                        continue
                    if not inline:
                        pending_keys.extend(found)
                    else:
                        for m in found:
                            m.identity = m.raw + inline
                matches.extend(seen.new(found))
            matches.extend(seen.new(_kube_env_match(kube, path, None, content, commit)))
    return matches


def _line_key(m: SecretMatch) -> tuple:
    """The working-tree line a match is on, for redacting every value on it at once."""
    return (None, m.path, m.cell, m.output, m.line)


def notebook_matches(path: str, nb: Notebook) -> list[SecretMatch]:
    """Matches in a notebook's cells, by cell and line within it, then in each stored
    output's text (UNVAR-133)."""
    out: list[SecretMatch] = []
    for m in scan_text(path, nb.view):
        where = nb.locate(m.line or 0)
        if where is not None:
            m.cell, m.line = where
        out.append(m)
    for cell, output in nb.outputs():
        for m in scan_text(path, output.text):
            m.cell, m.output = cell.number, True
            out.append(m)
    return out


NEWLINE_RE = re.compile("\n")


def json_lines_holding(file: Path, path: str,
                       matches: Iterable[SecretMatch]) -> set[tuple[str, int]]:
    """(path, line) of each line of a notebook's JSON that holds a value the built-in rules
    matched in its cells or outputs, and no other line of cell or output text (UNVAR-133).
    gitleaks reads the JSON, so a gitleaks result on such a line is the same secret, already
    reported by cell; one on any other line is kept, as it was before notebooks were read by
    cell. A JSON line holding several lines (a source stored as one string, a minified
    notebook) may hold a second secret only gitleaks found: its result is kept, so the
    finding is reported and the line is masked before any model call."""
    try:
        text = read_file_text(file)
    except OSError:
        return set()
    newlines = [m.start() for m in NEWLINE_RE.finditer(text)]
    found: set[int] = set()
    for raw in {m.raw for m in matches if m.raw}:
        for needle in {raw, json.dumps(raw)[1:-1]}:  # as stored, or JSON-escaped
            pos = text.find(needle)
            while pos >= 0:
                found.add(bisect.bisect_left(newlines, pos) + 1)
                pos = text.find(needle, pos + 1)
    lines = text.split("\n")
    return {(path, n) for n in found if n <= len(lines) and holds_one_line(lines[n - 1])}


HISTORY_LOG_ARGS = [
    "log", "-p", "--all", "--no-color", "--unified=0", "--no-ext-diff", "--no-textconv",
    "--src-prefix=a/", "--dst-prefix=b/", "--format=%x1e%H",
]


CREDENTIAL_IMPACT = ("Anyone who can read this code or its history holds a working credential. "
                     "Rotation is required regardless of whether the file is still present.")
CREDENTIAL_REMEDIATION = ("Rotate the credential now. Move it to a secret manager or environment "
                          "variable. Purge it from git history (git filter-repo) before the "
                          "repository moves anywhere.")


@dataclass(frozen=True)
class Rating:
    """Why a credential finding is rated below its rule (UNVAR-172): the text that replaces
    the impact and remediation, a sentence appended to the summary, and its tags."""

    impact: str
    remediation: str
    summary: str
    tags: tuple[str, ...]


SUPPRESSED_SUMMARY = (" The repository's .gitleaksignore lists this hit (suppressed by the "
                      "repository), so its own gitleaks runs hide it; it is shown at low "
                      "severity so the suppression can be reviewed.")
SUPPRESSED_IMPACT = ("The repository marks this hit as a false positive. If that is wrong, "
                     "anyone who can read this code or its history holds a working credential.")
SUPPRESSED_REMEDIATION = ("Confirm the .gitleaksignore entry names a confirmed false positive "
                          "and says why. If the value is a real credential, rotate it, remove "
                          "the entry and purge the value from git history.")


TEST_CREDENTIAL = Rating(
    impact=("The value reads as a fixture in a test file, so it is unlikely to unlock "
            "anything; if it is a real credential after all, anyone who can read this code "
            "holds it."),
    remediation=("Confirm the value is a fixture, not a copied real credential. If it is real, "
                 "rotate it and have the test read it from the environment."),
    summary=" It reads as a test fixture in a test file, so it is rated low.",
    tags=("test-credential",))
STRIPE_TEST_MODE = Rating(
    impact=("A Stripe test-mode credential reaches the account's test data only: it moves no "
            "money, but anyone who can read this code can read and change that test data."),
    remediation=("Roll the test-mode key in the Stripe dashboard and load it from the "
                 "environment. Check that no live-mode key (sk_live_, rk_live_) sits beside "
                 "it."),
    summary=" It is a Stripe test-mode credential, so it is rated no higher than medium.",
    tags=("stripe-test-mode",))
# A client secret is not a key: it opens one PaymentIntent and cannot be rolled.
STRIPE_CLIENT_SECRET = Rating(
    impact=("A Stripe PaymentIntent client secret lets whoever holds it confirm or read that "
            "one payment, nothing else on the account. In a test file it is read as test "
            "data."),
    remediation=("Treat it as test data and do not ship it: create the PaymentIntent in the "
                 "test (test mode) instead of hardcoding its client secret, and keep the value "
                 "out of shipped code and logs. A client secret cannot be rolled; if it belongs "
                 "to a live payment, cancel that PaymentIntent."),
    summary=(" It is a Stripe PaymentIntent client secret in a test file, read as test mode, "
             "so it is rated no higher than medium."),
    tags=("stripe-test-mode", "stripe-client-secret"))
# A Checkout Session secret (cs_test_) is a client secret too: one session, nothing to roll.
STRIPE_CHECKOUT_SECRET = Rating(
    impact=("A Stripe test-mode Checkout Session secret lets whoever holds it reach that one "
            "Checkout Session, nothing else on the account; in test mode it moves no money."),
    remediation=("Treat it as test data and do not ship it: create the Checkout Session when it "
                 "is needed instead of hardcoding its secret, and keep the value out of shipped "
                 "code and logs. A session secret cannot be rolled; if its session is still "
                 "open, expire that session."),
    summary=(" It is a Stripe test-mode Checkout Session secret, so it is rated no higher than "
             "medium."),
    tags=("stripe-test-mode", "stripe-client-secret"))
STRIPE_RATINGS = {STRIPE_CLIENT_SECRET_NOTE: STRIPE_CLIENT_SECRET,
                  STRIPE_CHECKOUT_NOTE: STRIPE_CHECKOUT_SECRET}


def _rate(severity: Severity, note: str, test_cred: bool,
          stripe: str | None) -> tuple[Severity, str, Rating | None]:
    """The severity, note and rating of a credential finding: a test credential is low, a
    Stripe test-mode key at most medium; each says why in the note."""
    rating = None
    if stripe is not None:
        if SEVERITY_ORDER[severity] < SEVERITY_ORDER[Severity.medium]:
            severity = Severity.medium
        note += f"; {stripe}"
        rating = STRIPE_RATINGS.get(stripe, STRIPE_TEST_MODE)
    if test_cred:
        severity = Severity.low
        note += f"; {TEST_CREDENTIAL_NOTE}"
        rating = (TEST_CREDENTIAL if rating is None
                  else Rating(TEST_CREDENTIAL.impact, TEST_CREDENTIAL.remediation,
                              TEST_CREDENTIAL.summary, (*TEST_CREDENTIAL.tags, *rating.tags)))
    return severity, note, rating


class SecretsScanner:
    name = "secrets"
    category = Category.security

    def __init__(self) -> None:
        self.notes: list[str] = []

    def run(self, ctx: ScanContext) -> list[Finding]:
        self.notes = []
        current: dict[str, list[SecretMatch]] = {}
        line_groups: dict[tuple, list[SecretMatch]] = {}
        tree_seen: set[tuple[str, int | None]] = set()
        history_seen: set[tuple[str, str]] = set()
        po_dirs = po_directories(r.path for r in ctx.census.files)
        for rec in ctx.census.files:
            reason = tree_skip_reason(rec)
            # A notebook is read cell by cell up to its own limit: most of a large one is
            # stored outputs, which are scanned as text, never images (UNVAR-133).
            nb = (load_notebook(ctx.source_root / rec.path)
                  if reason in (None, "over 5 MB") and is_notebook(rec.path) else None)
            if reason and nb is None:
                continue
            if nb is not None:
                matches = notebook_matches(rec.path, nb)
                if matches:  # gitleaks counts JSON lines: the ones holding these values
                    tree_seen.update(json_lines_holding(ctx.source_root / rec.path, rec.path,
                                                        matches))
            else:
                text = read_file_text(ctx.source_root / rec.path)
                matches = scan_text(rec.path, text, po_dirs=po_dirs)
                tree_seen.update((m.path, m.line) for m in matches)
            for m in matches:
                current.setdefault(fingerprint_of(m), []).append(m)
                line_groups.setdefault(_line_key(m), []).append(m)

        history: dict[str, SecretMatch] = {}
        history_counts: dict[str, int] = {}
        history_real: set[str] = set()  # values found in history outside a docs example
        history_kept: set[str] = set()  # ...outside a placeholder URL example (UNVAR-194)
        history_not_test: set[str] = set()  # ...outside a test credential (UNVAR-172)
        history_not_stripe_test: set[str] = set()  # ...as other than Stripe test mode
        uncitable: set[str] = set()  # a name with a backslash, which no evidence can cite
        # where a placeholder URL example was found: a gitleaks duplicate only if reported
        example_seen: list[tuple[str, tuple[str, str]]] = []
        if is_git_repo(ctx.source_root):
            try:
                stream = git_lines(HISTORY_LOG_ARGS, ctx.source_root)
                for m in scan_history_lines(stream, po_dirs):
                    if not is_evidence_path(m.path):
                        uncitable.add(m.path)
                        continue
                    fp = fingerprint_of(m)
                    if m.placeholder_url:
                        example_seen.append((fp, ((m.commit or "")[:12], m.path)))
                    else:
                        history_seen.add(((m.commit or "")[:12], m.path))
                    if history.setdefault(fp, m).placeholder_url and not m.placeholder_url:
                        history[fp] = m  # cite an occurrence that is not an example
                    history_counts[fp] = history_counts.get(fp, 0) + 1
                    if not m.doc_example:
                        history_real.add(fp)
                    if not m.placeholder_url:
                        history_kept.add(fp)
                    if not is_test_credential(m):
                        history_not_test.add(fp)
                    if stripe_test_note(m) is None:
                        history_not_stripe_test.add(fp)
                    line_groups.setdefault((m.commit, m.path, m.line_text), []).append(m)
            except GitError:
                pass  # history unavailable; working-tree findings still stand
        # an example's commit and file hides gitleaks hits there only when its value is
        # reported: every gitleaks hit beside an unreported example stays (UNVAR-194)
        history_seen.update(key for fp, key in example_seen if fp in history_kept
                            or any(not o.placeholder_url for o in current.get(fp, ())))

        gitignored = {r.path for r in ctx.census.files if r.exclusion_reason == "gitignore"}
        tracked = tracked_paths(ctx.source_root) if gitignored else None
        findings: list[Finding] = []
        excerpts: dict[Hashable, str] = {}  # one line may hold thousands of findings

        def excerpt_of(m: SecretMatch, key: Hashable) -> str:
            if key not in excerpts:
                excerpts[key] = redact_line(m.line_text, line_groups[key])
            return excerpts[key]

        for fp, ms in current.items():
            kept = [o for o in ms if not o.placeholder_url]
            if not kept and fp not in history_kept:
                continue  # every occurrence is a placeholder URL example (UNVAR-194)
            m = (kept or ms)[0]
            rule = _rule(m.rule)
            note = f"fingerprint {fp}"
            if extra_note := ignore_note(m.path, gitignored, tracked):
                note += f"; {extra_note}"
            if fp in history_counts:
                note += f"; also appears in {plural(history_counts[fp], 'commit')} in git history"
            excerpt = excerpt_of(m, _line_key(m))
            severity = rule.severity
            if all(o.doc_example for o in ms) and fp not in history_real:
                severity = Severity.low
                note += f"; {DOC_EXAMPLE_NOTE}"
            test_cred = all(is_test_credential(o) for o in ms) and fp not in history_not_test
            stripe = (stripe_test_note(m) if fp not in history_not_stripe_test
                      and all(stripe_test_note(o) for o in ms) else None)
            severity, note, rating = _rate(severity, note, test_cred, stripe)
            findings.append(self._finding(ctx, rule, m, fp, severity, rule.title,
                                          note, excerpt, extra=len(ms) - 1, rating=rating))

        skipped = {r.path: tree_skip_reason(r) for r in ctx.census.files if tree_skip_reason(r)}
        for fp, m in history.items():
            if fp in current or fp not in history_kept:
                continue
            rule = _rule(m.rule)
            sha = (m.commit or "unknown")[:12]
            note = f"fingerprint {fp}; " + history_note(sha, m.path, skipped.get(m.path))
            doc_example = fp not in history_real  # every occurrence is a docs example
            if doc_example:
                note += f"; {DOC_EXAMPLE_NOTE}"
            excerpt = excerpt_of(m, (m.commit, m.path, m.line_text))
            stripe = stripe_test_note(m) if fp not in history_not_stripe_test else None
            severity, note, rating = _rate(Severity.low if doc_example else Severity.high,
                                           note, fp not in history_not_test, stripe)
            findings.append(self._finding(ctx, rule, m, fp, severity,
                                          f"{rule.title} in git history", note, excerpt,
                                          history=True, rating=rating))
        if ctx.options.get("use_gitleaks", True) is not False:
            findings += self._gitleaks(ctx, tree_seen, history_seen, uncitable)
        if uncitable:
            shown = ", ".join(code_span(p) for p in sorted(uncitable)[:10])
            more = f", and {len(uncitable) - 10} more" if len(uncitable) > 10 else ""
            self.notes.append(
                f"secrets: matches in {plural(len(uncitable), 'file')} whose name holds a "
                f"backslash are not listed, because a finding cannot cite such a path: "
                f"{shown}{more}.")
        return findings + self._suppression(ctx)

    def _suppression(self, ctx: ScanContext) -> list[Finding]:
        hits = [r for r in ctx.census.files if PurePosixPath(r.path).name in SUPPRESSION_FILES]
        if not hits:
            return []
        names = sorted({PurePosixPath(r.path).name for r in hits})
        return [Finding(
            tool=ctx.tool, category=self.category,
            severity=Severity.medium if ".gitleaksignore" in names else Severity.low,
            title="Scanner suppression files in the source",
            summary=(f"The repository carries files that tell security scanners what to "
                     f"ignore: {', '.join(names)}. Unvarnish's built-in secret rules ignore "
                     f"all of them; see each file's note for what gitleaks and osv-scanner do."),
            impact=("A suppression entry can silence a real secret or vulnerability for "
                    "everyone who relies on the scans."),
            remediation=("Review every entry. Each should name a confirmed false positive and "
                         "the reason; fix and remove entries that hide real issues."),
            evidence=[Evidence(path=r.path, note=SUPPRESSION_FILES[PurePosixPath(r.path).name])
                      for r in hits[:20]],
            source=Source.scanner, scanner=self.name, tags=["suppression"],
            **rule_effort(ctx, self.name, "suppression"),
        )]

    def _gitleaks(self, ctx: ScanContext, tree_seen: set, history_seen: set,
                  uncitable: set[str]) -> list[Finding]:
        tree, history, note = run_gitleaks(ctx.source_root, history=is_git_repo(ctx.source_root))
        if note:
            if note == f"disabled by {GITLEAKS_DISABLE_ENV}":
                # only gitleaks is off; the built-in rules above have already run (UNVAR-121)
                log.info("secrets: gitleaks %s; built-in rules still ran", note)
            else:
                log.info("secrets: %s", note)
            self.notes.append(f"gitleaks: {note}")
            return []
        skipped = {r.path for r in ctx.census.files
                   if r.excluded or r.classification in (Classification.binary,
                                                         Classification.vendored)}
        tree_rules = {(e.get("RuleID"), e.get("File")) for e in tree}
        # the repository's .gitleaksignore, read against every path the scan knows and can
        # cite (UNVAR-172); a backslash name is left out with a note below (UNVAR-131)
        known = [*(r.path for r in ctx.census.files),
                 *(str(e.get("File") or "") for e in (*tree, *history))]
        ignored = GitleaksIgnore(
            read_gitleaksignore(ctx.source_root) if tree or history else [],
            [p for p in known if p and is_evidence_path(p)])
        out: list[Finding] = []
        seen: set[str] = set()
        history = dedupe_gitleaks_history(history)
        for entry, in_history in [(e, False) for e in tree] + [(e, True) for e in history]:
            path = str(entry.get("File") or "")
            line = int(entry.get("StartLine") or 0) or None
            # a multi-line match (a key split over lines) spans to EndLine: prompts mask
            # every line of it (UNVAR-109)
            end = max(line, int(entry.get("EndLine") or 0)) if line else None
            rule = str(entry.get("RuleID") or "unknown")
            sha = str(entry.get("Commit") or "")[:12]
            if not path or path.startswith(("/", "../")):
                continue
            if not is_evidence_path(path):
                uncitable.add(path)
                continue
            # a workbook's gitleaks lines are lines of the file, the built-in rules' lines of
            # its modules (UNVAR-181), and so are an n8n export's of its view (UNVAR-232):
            # equal numbers say nothing, so neither hides the other
            if not in_history and (path in skipped or (
                    (path, line) in tree_seen and not is_workbook(path)
                    and not (is_workflow_name(path)
                             and load_workflow(ctx.source_root / path) is not None))):
                continue
            if in_history and ((sha, path) in history_seen or (rule, path) in tree_rules):
                continue
            fp = hashlib.sha256(str(entry.get("Fingerprint") or f"{sha}:{path}:{rule}:{line}")
                                .encode("utf-8")).hexdigest()[:12]
            if fp in seen:
                continue
            seen.add(fp)
            desc = str(entry.get("Description") or rule)
            where = f" in commit {sha}" if in_history else ""
            # listed in the repository's .gitleaksignore: shown for review, rated low
            listed = ignored.lists(path, rule, line,
                                   str(entry.get("Commit") or "") if in_history else None)
            out.append(Finding(
                tool=ctx.tool, category=self.category,
                severity=(Severity.low if listed
                          else Severity.high if in_history else Severity.critical),
                title=(f"{gitleaks_title(rule)} (gitleaks)"
                       + (" in git history" if in_history else "")),
                summary=(f"gitleaks rule {rule} matched in {code_span(path)}{where}: "
                         f"{desc.rstrip('.')}. The value is redacted by gitleaks and never "
                         "seen by Unvarnish." + (SUPPRESSED_SUMMARY if listed else "")),
                impact=SUPPRESSED_IMPACT if listed else CREDENTIAL_IMPACT,
                remediation=SUPPRESSED_REMEDIATION if listed else CREDENTIAL_REMEDIATION,
                evidence=[Evidence(path=path, line_start=line, line_end=end,
                                   excerpt="[redacted by gitleaks]", fingerprint=fp,
                                   note=f"gitleaks {rule}{where}"
                                   + (f"; {SUPPRESSED_NOTE}" if listed else ""))],
                source=Source.scanner, scanner=self.name,
                tags=["gitleaks", rule, *(["history"] if in_history else []),
                      *(["suppressed"] if listed else [])],
                **rule_effort(ctx, self.name,
                              "credential_history" if in_history else "credential"),
            ))
        return out

    def _finding(self, ctx: ScanContext, rule: SecretRule, m: SecretMatch, fp: str,
                 severity: Severity, title: str, note: str, excerpt: str | None,
                 extra: int = 0, history: bool = False,
                 rating: Rating | None = None) -> Finding:
        more = (f" ({plural(extra, 'more occurrence', 'more occurrences')} with the same value)"
                if extra else "")
        path = code_span(m.path)
        where = (f"the stored output of cell {m.cell} of {path}" if m.output
                 else f"cell {m.cell} of {path}" if m.cell is not None else path)
        if m.output:
            note = note.replace(f"fingerprint {fp}", f"fingerprint {fp}; in cell output", 1)
            # Whole or hidden: the rest of an output's line is the notebook's data (a printed
            # row), so an output match shows no excerpt, only the cell and the note.
            excerpt = None
        line = None if m.output else m.line
        return Finding(
            tool=ctx.tool, category=self.category, severity=severity, title=title,
            summary=(f"{rule.title} found in {where}{more}. The value is redacted here and "
                     f"identified by fingerprint." + (rating.summary if rating else "")),
            impact=(rating.impact if rating else CREDENTIAL_IMPACT),
            remediation=(rating.remediation if rating else CREDENTIAL_REMEDIATION),
            evidence=[Evidence(path=m.path, cell=m.cell, line_start=line, line_end=line,
                               excerpt=excerpt, fingerprint=fp, note=note)],
            source=Source.scanner, scanner=self.name,
            tags=[rule.tag or rule.name, *(["history"] if history else []),
                  *(["notebook-output"] if m.output else []), *(rating.tags if rating else [])],
            **rule_effort(ctx, self.name, "credential_history" if history else "credential"),
        )
