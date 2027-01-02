"""Where each dependency comes from, read offline (UNVAR-134).

A package from the default registry is published once under a version that never changes and
is tracked by the advisory databases. A dependency installed from a git repository, from a
URL, or through another registry is not: whoever controls that source decides what the tool
installs. This module reads, from text alone and without a network:

- the places a manifest or a registry configuration file sends a dependency elsewhere
  (requirements files, pyproject.toml for PEP 621, Poetry and uv, package.json, Cargo.toml,
  .npmrc, .yarnrc.yml, pip.conf), each with its line;
- each lockfile entry: whether it records an integrity hash, whether it was resolved from
  outside the default registry, and whether it runs an install script (npm's
  `hasInstallScript`, pnpm's `requiresBuild`), with whether the tool declares it.

A URL of any scheme is kept only as `shown` makes it (user, password, query, fragment and
token-like path segments removed), and a lockfile's resolved URL only as its scheme and host,
so no credential leaves this module. Every reader is a single pass over lines or a parsed
document, and lines are found through indexes built in one pass (`_LineIndex`); a file that
cannot be parsed is skipped, as the inventory already notes it."""

from __future__ import annotations

import json
import tomllib
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from unvarnish.analysis import lockfiles
from unvarnish.analysis.dependencies import PY_COMMENT_RE
from unvarnish.analysis.licences import normal_name
from unvarnish.analysis.workbooks import read_file_text
from unvarnish.scanners.hardcoded_infra import mask_userinfo, safe_url, scrub_text
from unvarnish.scanners.secrets import GIT_SPEC_PREFIXES, mask_spec
from unvarnish.schemas.inventory import DependencyRecord, FileRecord

VCS_PREFIXES = GIT_SPEC_PREFIXES
LOCAL_PREFIXES = ("file:", "path:", "link:", "portal:", "workspace")
NPM_HOSTS = frozenset({"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"})
PYPI_HOSTS = frozenset({"pypi.org", "pypi.python.org", "files.pythonhosted.org"})
CARGO_SOURCES = frozenset({"registry+https://github.com/rust-lang/crates.io-index",
                           "sparse+https://index.crates.io/"})
MAX_FILE_BYTES = lockfiles.MAX_LOCKFILE_BYTES
KIND_WORDS = {"vcs": "git or another version-control repository", "url": "a URL",
              "registry": "a registry other than the default"}
# What may stand next to a package name in a manifest without being part of it.
_NAME_BEFORE = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_.@/")
_NAME_AFTER = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_.")


@dataclass(frozen=True)
class SourceHit:
    """One place a dependency resolves outside the default registry. `shown` is already safe
    to print; a lockfile row stands for `count` packages from one origin."""
    path: str
    line: int | None
    kind: str  # "vcs", "url" or "registry"
    shown: str
    name: str | None = None
    ecosystem: str | None = None
    count: int = 1
    lockfile: bool = False


@dataclass
class LockEntry:
    """One package a lockfile resolved."""
    name: str
    version: str | None
    line: int | None
    hashed: bool
    source: tuple[str, str] | None = None  # (kind, scheme://host) outside the default registry
    install_script: bool = False
    direct: bool = False

    def __post_init__(self) -> None:
        # an old npm lockfile records a git or URL dependency's location, credentials and
        # all, as its version: never keep it raw
        self.name = _safe(self.name) or self.name
        self.version = _safe(self.version)


@dataclass
class Provenance:
    sources: list[SourceHit] = field(default_factory=list)
    locks: dict[str, list[LockEntry]] = field(default_factory=dict)  # lockfile -> entries


# --- small helpers -------------------------------------------------------------------------------

def _str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def shown(value: str) -> str:
    """A spec or URL safe to print: each `scheme://` token of any scheme (git+ssh, svn, git
    and the rest, not only those `scrub_text` recognises) without its user, password, query,
    fragment or token-like path segments, each scheme-less git spec without its user and
    password (`mask_spec`, over the whole value once each URL is made safe: a password may
    hold a space, UNVAR-167, and a mask must never swallow the "?" or "#" a URL is cut at),
    then every recognised secret redacted."""
    tokens = value.strip().split()
    return scrub_text(mask_spec(" ".join(safe_url(t) if "://" in t else t for t in tokens)))


def _safe(value: str | None) -> str | None:
    """A lockfile name or version, shown safely when it is a URL or a git spec."""
    if value is None or not ("://" in value or value.lower().startswith(VCS_PREFIXES)
                             or (":" in value and "@" in value)):
        return value
    return shown(value)[:200]


def origin(url: str) -> tuple[str, str] | None:
    """(scheme, host[:port]) of a URL, without its user, password or path; None without a
    scheme. The userinfo is masked first by the shared last-"@" rule (`mask_userinfo`), so a
    password holding a raw "/", "?" or "#" is never read as the host."""
    scheme, sep, rest = mask_userinfo(url.strip()).partition("://")
    if not sep or not scheme:
        return None
    end = len(rest)
    for ch in "/?#":
        i = rest.find(ch)
        if 0 <= i < end:
            end = i
    return scheme.lower(), rest[:end].rpartition("@")[2].lower()


def _origin_text(url: str) -> str:
    """A URL as scheme://host; a hosted shorthand (`github:org/repo`) by its prefix; another
    scheme-less spec (`git@host:path`) by the host after its last "@", so nothing before an
    "@", a user or a password, is ever shown."""
    got = origin(url)
    if got:
        return f"{got[0]}://{got[1]}"
    low = url.lower()
    for prefix in ("github:", "gitlab:", "bitbucket:", "gist:"):
        if low.startswith(prefix):
            return prefix[:-1]
    rest = url.rpartition("@")[2]
    cut = len(rest)
    for ch in ":/#?":
        i = rest.find(ch)
        if 0 <= i < cut:
            cut = i
    return rest[:cut]


def _host(url: str) -> str:
    """A URL's host without its port; "" without a scheme."""
    got = origin(url)
    return got[1].partition(":")[0] if got else ""


def _default_pypi(url: str) -> bool:
    return _host(url) in PYPI_HOSTS


def _default_npm(url: str) -> bool:
    return _host(url) in NPM_HOSTS


def spec_kind(spec: str, ecosystem: str | None = None) -> str | None:
    """"vcs", "url" or None (a registry version, or a local path) for a dependency spec as a
    manifest writes it: `git+https://...`, `github:org/repo`, `https://.../x.tgz`, and for
    npm the GitHub shorthand `org/repo`."""
    s = spec.strip()
    low = s.lower()
    if low.startswith(VCS_PREFIXES):
        return "vcs"
    if low.startswith(("http://", "https://")):
        bare = low.partition("#")[0].partition("?")[0]
        return "vcs" if bare.endswith(".git") else "url"
    if (ecosystem == "npm" and "/" in s and ":" not in s and " " not in s and s[:1].isalnum()
            and not low.startswith(LOCAL_PREFIXES)):
        return "vcs"  # GitHub shorthand: org/repo or org/repo#ref
    if ecosystem == "npm" and _scp(s):
        return "vcs"  # git over ssh, scp-style: user[:password]@host.tld:path
    return None


def _scp(spec: str) -> bool:
    """npm's scp-style git spec, `user@host:path` with a dotted host and no space, as
    npm-package-arg reads one (`git@` is a VCS prefix already)."""
    at = spec.find("@")
    if at <= 0 or " " in spec:
        return False
    host, colon, path = spec[at + 1:].partition(":")
    return bool(colon and path and "." in host and not any(c in host for c in "/?#"))


def is_local(spec: str) -> bool:
    """A local path or workspace member: the tool's own code, not a package."""
    s = spec.strip()
    return s.lower().startswith(LOCAL_PREFIXES) or s.startswith((".", "/", "~"))


def registry_name(rec: DependencyRecord) -> str | None:
    """The name to look a declared record up by on its ecosystem's registry, or None when it
    does not resolve from there: a git, URL or local source, or an npm protocol other than
    the registry's (`jsr:`, `workspace:`, `patch:`, `catalog:` and the rest). An npm alias
    (`"x": "npm:real@^1"`, `npm:@scope/real`) is looked up by the package it names."""
    c = (rec.constraint or "").strip()
    if c.startswith("@"):  # PEP 508 direct reference: name @ url
        c = c[1:].strip()
    if c and (spec_kind(c, rec.ecosystem) or is_local(c)):
        return None
    if rec.ecosystem != "npm":
        return rec.name
    protocol, sep, rest = c.partition(":")
    if not sep or not protocol.isalpha():
        return rec.name
    if protocol.lower() != "npm":
        return None
    at = rest.find("@", 1)
    real = rest[:at] if at > 0 else rest
    return real if real and ":" not in real and " " not in real else None


def from_registry(rec: DependencyRecord) -> bool:
    """Whether a declared record names a package of its ecosystem's registry, so looking the
    name up there means something (`registry_name`)."""
    return registry_name(rec) is not None


def _line_equal(lines: list[str], text: str, start: int = 0) -> int | None:
    for i in range(start, len(lines)):
        if lines[i].strip() == text:
            return i + 1
    return None


def _unquote(s: str) -> str:
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'" else s


def _stripped(line: str) -> str | None:
    return line.strip() or None


def _assigned(line: str) -> str | None:
    """The key a line assigns with `=` or `:` (TOML, JSON), unquoted; None for another line."""
    text = line.lstrip()
    if text[:1] in ("\"", "'"):
        end = text.find(text[0], 1)
        if end < 0:
            return None
        key, rest = text[1:end], text[end + 1:]
    else:
        end = next((i for i, c in enumerate(text) if c in " \t=:"), len(text))
        key, rest = text[:end], text[end:]
    return key if key and rest.lstrip()[:1] in ("=", ":") else None


def _mapping_key(line: str) -> str | None:
    """The key of a YAML block mapping line (`  key:`, `  'key':`), unquoted."""
    s = line.strip()
    return (_unquote(s[:-1].rstrip()) or None) if s.endswith(":") else None


def _quoted(line: str) -> list[str]:
    """Every '...' or "..." string on a line, in order. Each quote kind's next position is
    searched for again only once passed, so a line costs one pass however many it holds."""
    out: list[str] = []
    i = 0
    nxt = {q: line.find(q) for q in "\"'"}
    while True:
        for q, j in nxt.items():
            if 0 <= j < i:
                nxt[q] = line.find(q, i)
        starts = [j for j in nxt.values() if j >= 0]
        if not starts:
            return out
        j = min(starts)
        end = line.find(line[j], j + 1)
        if end < 0:
            return out
        out.append(line[j + 1:end])
        i = end + 1


class _LineIndex:
    """Line numbers by what each line holds, built in one pass, so finding the lines of n
    entries in a file of m lines costs n + m, never n * m (a pnpm or yarn lockfile holds
    thousands of each)."""

    def __init__(self, lines: list[str], keys: Callable[[str], object]) -> None:
        self._at: dict[str, list[int]] = defaultdict(list)
        for n, line in enumerate(lines, start=1):
            got = keys(line)
            for key in (got if isinstance(got, list) else [got]):
                if key is not None:
                    self._at[key].append(n)

    def first(self, key: str, start: int = 0) -> int | None:
        """The first line numbered after `start`, an index as in `range(start, ...)`."""
        ns = self._at.get(key)
        if not ns:
            return None
        i = bisect_left(ns, start + 1)
        return ns[i] if i < len(ns) else None


def declaration_line(text: str, name: str) -> int | None:
    """The first line that names the package as a whole word (case-blind), or None. Each
    `find` starts after the previous hit, so a line costs one pass per occurrence."""
    target = name.lower()
    if not target:
        return None
    for n, line in enumerate(text.lower().splitlines(), start=1):
        i = line.find(target)
        while i >= 0:
            before = line[i - 1] if i else ""
            after = line[i + len(target):i + len(target) + 1]
            if before not in _NAME_BEFORE and after not in _NAME_AFTER:
                return n
            i = line.find(target, i + 1)
    return None


class _Hits:
    """Collects one manifest's source hits; the shown value is made safe here, once."""

    def __init__(self, path: str, ecosystem: str | None) -> None:
        self.path, self.ecosystem = path, ecosystem
        self.out: list[SourceHit] = []

    def add(self, kind: str, value: str, name: str | None, line: int | None) -> None:
        self.out.append(SourceHit(path=self.path, line=line, kind=kind,
                                  shown=shown(value)[:200], name=name or None,
                                  ecosystem=self.ecosystem))


def _table_source(spec: dict) -> tuple[str, str] | None:
    """A Poetry, uv or Cargo dependency table that names its source: (kind, what to show)."""
    for key, kind in (("git", "vcs"), ("url", "url")):
        if isinstance(spec.get(key), str):
            return kind, spec[key]
    for key in ("source", "index", "registry"):
        value = spec.get(key)
        if isinstance(value, str) and value.lower() not in ("pypi", "crates-io"):
            return "registry", f"{key} {value}"
    if isinstance(spec.get("registry-index"), str):
        return "registry", spec["registry-index"]
    return None


# --- manifests and registry configuration --------------------------------------------------------

def _logical_lines(text: str) -> list[tuple[int, str]]:
    """A requirements file's lines with backslash continuations joined, each with the number
    of its first physical line."""
    out: list[tuple[int, str]] = []
    parts: list[str] = []
    start = 0
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not parts:
            start = n
        if line.endswith("\\") and not PY_COMMENT_RE.search(line):
            parts.append(line[:-1])
            continue
        parts.append(line)
        out.append((start, " ".join(parts)))
        parts = []
    if parts:
        out.append((start, " ".join(parts)))
    return out


def _egg(value: str) -> str | None:
    for part in value.partition("#")[2].split("&"):
        if part.startswith("egg="):
            return part[4:].lower() or None
    return None


def _requirements(path: str, text: str) -> list[SourceHit]:
    hits = _Hits(path, "pypi")
    for n, line in _logical_lines(text):
        if m := PY_COMMENT_RE.search(line):
            line = line[:m.start()]
        tokens = line.split()
        if not tokens:
            continue
        first = tokens[0]
        if first.startswith("-"):
            opt, eq, value = first.partition("=")
            if not eq:
                value = tokens[1] if len(tokens) > 1 else ""
            if opt in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
                if "://" in value and not _default_pypi(value):
                    hits.add("registry", value, None, n)
            elif opt in ("-e", "--editable") and (kind := spec_kind(value)):
                hits.add(kind, value, _egg(value), n)
            continue
        if kind := spec_kind(first):
            hits.add(kind, first, _egg(first), n)
            continue
        name, at, ref = line.partition("@")
        ref_tokens = ref.split()
        if at and ref_tokens and (kind := spec_kind(ref_tokens[0])):
            hits.add(kind, ref_tokens[0], name.partition("[")[0].strip().lower(), n)
    return hits.out


def _pyproject(path: str, text: str) -> list[SourceHit]:
    data = tomllib.loads(text)
    lines = text.splitlines()
    quoted = _LineIndex(lines, _quoted)
    hits = _Hits(path, "pypi")
    project = data.get("project") or {}
    reqs: list[object] = list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        reqs += list(group or [])
    for group in (data.get("dependency-groups") or {}).values():
        reqs += list(group or [])
    for req in reqs:
        if not isinstance(req, str):
            continue
        name, at, ref = req.partition("@")
        ref_tokens = ref.split()
        if at and ref_tokens and (kind := spec_kind(ref_tokens[0])):
            hits.add(kind, ref_tokens[0], name.partition("[")[0].strip().lower(),
                     quoted.first(req))
    tool = data.get("tool") or {}
    poetry = tool.get("poetry") or {}
    tables = [("tool.poetry.dependencies", poetry.get("dependencies")),
              ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies"))]
    for group, body in (poetry.get("group") or {}).items():
        if isinstance(body, dict):
            tables.append((f"tool.poetry.group.{group}.dependencies", body.get("dependencies")))
    uv = tool.get("uv") or {}
    tables.append(("tool.uv.sources", uv.get("sources")))
    keys = _TomlKeys(lines)
    for header, table in tables:
        _source_tables(hits, keys, header, table)
    indexes = [s.get("url") for s in [*(poetry.get("source") or []), *(uv.get("index") or [])]
               if isinstance(s, dict)]
    for key in ("index-url", "extra-index-url"):
        value = uv.get(key)
        indexes += value if isinstance(value, list) else [value]
    for url in indexes:
        if isinstance(url, str) and "://" in url and not _default_pypi(url):
            hits.add("registry", url, None, quoted.first(url))
    return hits.out


class _TomlKeys:
    """A TOML file's key lines and table headers, indexed once."""

    def __init__(self, lines: list[str]) -> None:
        self.keys = _LineIndex(lines, _assigned)
        self.headers = _LineIndex(lines, _stripped)

    def table(self, header: str) -> int:
        """The index just after `[header]`, or 0 when the file has none."""
        return self.headers.first(f"[{header}]") or 0

    def key(self, header: str, name: str, start: int) -> int | None:
        """The line from `start` that assigns `name` (bare or quoted), else its own table's
        header (`[dependencies.name]`)."""
        return (self.keys.first(name, start) or self.headers.first(f"[{header}.{name}]")
                or self.headers.first(f'[{header}."{name}"]'))


def _source_tables(hits: _Hits, keys: _TomlKeys, header: str, table: object) -> None:
    if not isinstance(table, dict):
        return
    start = keys.table(header)
    for name, spec in table.items():
        for one in spec if isinstance(spec, list) else [spec]:
            if isinstance(one, dict) and (got := _table_source(one)):
                hits.add(got[0], got[1], str(name).lower(), keys.key(header, str(name), start))


def _cargo_toml(path: str, text: str) -> list[SourceHit]:
    data = tomllib.loads(text)
    lines = text.splitlines()
    hits = _Hits(path, "cargo")
    keys = _TomlKeys(lines)
    for table in ("dependencies", "dev-dependencies", "build-dependencies"):
        _source_tables(hits, keys, table, data.get(table))
    return hits.out


def _package_json(path: str, text: str) -> list[SourceHit]:
    data = json.loads(text)
    if not isinstance(data, dict):
        return []
    lines = text.splitlines()
    # a key at the start of its line, as npm writes package.json; else any line quoting it
    # (a minified file)
    keys, quoted = _LineIndex(lines, _assigned), _LineIndex(lines, _quoted)
    hits = _Hits(path, "npm")
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        table = data.get(key)
        if not isinstance(table, dict):
            continue
        start = (keys.first(key) or quoted.first(key) or 1) - 1
        for name, spec in table.items():
            if isinstance(spec, str) and (kind := spec_kind(spec, "npm")):
                hits.add(kind, spec, name, keys.first(name, start) or quoted.first(name, start))
    return hits.out


def _npmrc(path: str, text: str) -> list[SourceHit]:
    """`registry=` and `@scope:registry=` lines; an `_authToken` line is never read."""
    hits = _Hits(path, None)
    for n, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        key, eq, value = s.partition("=")
        key = key.strip()
        if not eq or not (key == "registry" or key.endswith(":registry")):
            continue
        value = value.strip().strip("\"'")
        if "://" in value and not _default_npm(value):
            hits.add("registry", value, key[:-len(":registry")] or None, n)
    return hits.out


def _yarnrc(path: str, text: str) -> list[SourceHit]:
    hits = _Hits(path, None)
    for n, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if s.startswith("npmRegistryServer:"):
            value = s[len("npmRegistryServer:"):].strip().strip("\"'")
            if "://" in value and not _default_npm(value):
                hits.add("registry", value, None, n)
    return hits.out


def _pip_conf(path: str, text: str) -> list[SourceHit]:
    hits = _Hits(path, "pypi")
    for n, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        for sep in "=:":
            key, found, value = s.partition(sep)
            if found and key.strip() in ("index-url", "extra-index-url", "find-links"):
                value = value.strip()
                if "://" in value and not _default_pypi(value):
                    hits.add("registry", value, None, n)
                break
    return hits.out


def _manifest_reader(path: str) -> Callable[[str, str], list[SourceHit]] | None:
    name = PurePosixPath(path).name
    if name.startswith("requirements") and name.endswith(".txt"):
        return _requirements
    return {"pyproject.toml": _pyproject, "package.json": _package_json,
            "Cargo.toml": _cargo_toml, ".npmrc": _npmrc, ".yarnrc.yml": _yarnrc,
            "pip.conf": _pip_conf, "pip.ini": _pip_conf}.get(name)


# --- lockfiles -----------------------------------------------------------------------------------

def _npm_source(resolved: object) -> tuple[str, str] | None:
    """Where an npm lockfile says a package came from, when not the default registry."""
    url = _str(resolved)
    if url is None or url.startswith(lockfiles.LOCAL_VERSION_PREFIXES):
        return None
    if url.lower().startswith(VCS_PREFIXES):
        return "vcs", _origin_text(url)
    if url.lower().startswith(("http://", "https://")) and not _default_npm(url):
        # a registry serves tarballs under /-/; any other URL is a tarball of its own
        path = url.partition("://")[2].partition("/")[2]
        return ("registry" if "/-/" in path else "url"), _origin_text(url)
    return None


def _json_object_keys(lines: list[str]) -> dict[str, int]:
    """Each `"key": {` line's key and first line number, as npm pretty-prints its lockfile."""
    out: dict[str, int] = {}
    for n, raw in enumerate(lines, start=1):
        s = raw.strip()
        if s.startswith('"') and s.endswith("{"):
            end = s.find('"', 1)
            if end > 0:
                out.setdefault(s[1:end], n)
    return out


def _package_lock(text: str) -> list[LockEntry]:
    data = lockfiles._object(json.loads(text), "package-lock.json")
    keys = _json_object_keys(text.splitlines())
    packages = data.get("packages")
    out: list[LockEntry] = []
    if isinstance(packages, dict) and packages:
        owners = lockfiles.package_lock_owners(packages)
        for path, info in packages.items():
            if ("node_modules/" not in path or not isinstance(info, dict) or info.get("link")
                    or info.get("inBundle")):
                continue
            version, resolved = _str(info.get("version")), _str(info.get("resolved"))
            if any(v and v.startswith(lockfiles.LOCAL_VERSION_PREFIXES)
                   for v in (version, resolved)):
                continue
            out.append(LockEntry(
                name=_str(info.get("name")) or path.rsplit("node_modules/", 1)[1],
                version=version, line=keys.get(path), hashed=bool(info.get("integrity")),
                source=_npm_source(resolved), install_script=bool(info.get("hasInstallScript")),
                direct=bool(owners.get(path))))
        return out
    _package_lock_v1(data.get("dependencies"), keys, out)
    return out


def _package_lock_v1(deps: object, keys: dict[str, int], out: list[LockEntry]) -> None:
    if not isinstance(deps, dict):
        return
    for name, info in deps.items():
        if not isinstance(info, dict):
            continue
        version = _str(info.get("version"))
        if version and not version.startswith(lockfiles.LOCAL_VERSION_PREFIXES) \
                and not info.get("bundled"):
            resolved = info.get("resolved") or (version if "://" in version
                                                or version.startswith(VCS_PREFIXES) else None)
            out.append(LockEntry(name=name, version=version, line=keys.get(name),
                                 hashed=bool(info.get("integrity")),
                                 source=_npm_source(resolved)))
        _package_lock_v1(info.get("dependencies"), keys, out)


def _bun_lock(text: str) -> list[LockEntry]:
    lines = text.splitlines()
    start = (_line_equal(lines, '"packages": {') or 1) - 1
    keys = _LineIndex(lines, _assigned)
    return [LockEntry(name=p.name, version=p.spec, line=keys.first(p.key, start),
                      hashed=p.integrity, direct=bool(p.importers),
                      source=_npm_source(p.spec) if p.registry is None else
                      ("registry", _origin_text(p.registry))
                      if p.registry and not _default_npm(p.registry) else None)
            for p in lockfiles.bun_packages(text)]


def _sha1_fragment(url: str) -> bool:
    frag = url.rpartition("#")[2] if "#" in url else ""
    return len(frag) == 40 and all(c in "0123456789abcdef" for c in frag.lower())


def _yarn_lock(text: str) -> list[LockEntry]:
    if ("\n" + text).find("\n__metadata:") >= 0:
        return _yarn_berry(text)
    entries: list[dict] = []
    for n, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        s = raw.strip()
        if indent == 0:
            if not s.endswith(":"):
                raise ValueError("an entry must end with ':'")
            specs = [x.strip().strip('"') for x in s[:-1].split(",") if x.strip()]
            entries.append({"specs": specs, "line": n, "version": None, "resolved": "",
                            "integrity": False})
        elif not entries:
            raise ValueError("an indented line before the first entry")
        elif indent == 2:
            if s.startswith("version "):
                entries[-1]["version"] = s[len("version "):].strip().strip('"')
            elif s.startswith("resolved "):
                entries[-1]["resolved"] = s[len("resolved "):].strip().strip('"')
            elif s.startswith("integrity "):
                entries[-1]["integrity"] = True
    out = []
    for e in entries:
        if not e["version"]:
            raise ValueError("an entry without a version")
        if not e["specs"] or any(p in spec for spec in e["specs"]
                                 for p in ("@file:", "@link:", "@portal:")):
            continue
        out.append(LockEntry(name=lockfiles._spec_name(e["specs"][0], classic=True),
                             version=e["version"],
                             line=e["line"],
                             hashed=e["integrity"] or _sha1_fragment(e["resolved"]),
                             source=_npm_source(e["resolved"])))
    return out


def _yarn_berry(text: str) -> list[LockEntry]:
    data = lockfiles._object(lockfiles._load_yaml(text), "yarn.lock")
    keys = _LineIndex(text.splitlines(), _mapping_key)
    out = []
    for key, info in data.items():
        if key == "__metadata" or not isinstance(info, dict):
            continue
        resolution = str(info.get("resolution") or "")
        if any(p in resolution for p in ("@workspace:", "@link:", "@portal:", "@file:")) \
                or str(info.get("version") or "").endswith("-use.local"):
            continue
        name = lockfiles._spec_name(resolution or str(key).split(",")[0].strip())
        protocol = resolution[len(name) + 1:] if resolution.startswith(name + "@") else ""
        out.append(LockEntry(name=name, version=_str(info.get("version")),
                             line=keys.first(str(key)), hashed=bool(info.get("checksum")),
                             source=_npm_source(protocol)))
    return out


def _pnpm_lock(text: str) -> list[LockEntry]:
    data = lockfiles._object(lockfiles._load_yaml(text), "pnpm-lock.yaml")
    raw = str(data.get("lockfileVersion") or "").strip("'\"")
    major = int(raw.split(".")[0]) if raw.split(".")[0].isdigit() else 0
    # a URL or git package's Locked keeps its masked spec as the constraint, not the version
    direct = {(e.name, e.version or e.constraint) for e in lockfiles.parse_pnpm_lock(text)
              if e.direct}
    lines = text.splitlines()
    start = (_line_equal(lines, "packages:") or 1) - 1
    keys = _LineIndex(lines, _mapping_key)
    out = []
    for key, info in lockfiles._object(data.get("packages") or {}, "packages").items():
        info = info if isinstance(info, dict) else {}
        res = info.get("resolution") if isinstance(info.get("resolution"), dict) else {}
        if "directory" in res:
            continue  # a local folder
        name, version = lockfiles._pnpm_key(str(key), major)
        name, version = info.get("name") or name, info.get("version") or version
        if not name:
            continue
        if res.get("type") == "git" or "repo" in res:
            source: tuple[str, str] | None = ("vcs", _origin_text(str(res.get("repo") or "")))
        else:
            source = _npm_source(res.get("tarball"))
        out.append(LockEntry(name=name, version=version, line=keys.first(str(key), start),
                             hashed=bool(res.get("integrity")), source=source,
                             install_script=str(info.get("requiresBuild")).lower() == "true",
                             direct=(name, version) in direct))
    return out


def _pypi_lock_source(kind: str | None, url: object) -> tuple[str, str] | None:
    url = _str(url)
    if kind is None or url is None:
        return None
    if kind == "registry" and _default_pypi(url):
        return None
    return kind, _origin_text(url)


def _poetry_lock(text: str) -> list[LockEntry]:
    packages = lockfiles._toml_packages(text)
    meta = (tomllib.loads(text).get("metadata") or {}).get("files") or {}
    names = _LineIndex(text.splitlines(), _stripped)
    out = []
    pos = 0
    for p in packages:
        source = p.get("source") if isinstance(p.get("source"), dict) else {}
        kind = {"git": "vcs", "url": "url", "legacy": "registry"}.get(str(source.get("type")))
        line = names.first(f'name = "{p["name"]}"', pos)
        pos = line or pos
        if source.get("type") in ("directory", "file"):
            continue
        files = list(p.get("files") or []) + list(meta.get(p["name"]) or [])
        out.append(LockEntry(name=p["name"], version=_str(p.get("version")), line=line,
                             hashed=any(isinstance(f, dict) and f.get("hash") for f in files),
                             source=_pypi_lock_source(kind, source.get("url"))))
    return out


def _uv_lock(text: str) -> list[LockEntry]:
    names = _LineIndex(text.splitlines(), _stripped)
    out = []
    pos = 0
    for p in lockfiles._toml_packages(text):
        source = p.get("source") if isinstance(p.get("source"), dict) else {}
        line = names.first(f'name = "{p["name"]}"', pos)
        pos = line or pos
        if any(k in source for k in ("path", "directory", "editable", "virtual")):
            continue
        kind = next((k for k in ("git", "url", "registry") if k in source), None)
        wheels = [w for w in p.get("wheels") or [] if isinstance(w, dict)]
        sdist = p.get("sdist") if isinstance(p.get("sdist"), dict) else {}
        out.append(LockEntry(name=p["name"], version=_str(p.get("version")), line=line,
                             hashed=bool(sdist.get("hash")) or any(w.get("hash") for w in wheels),
                             source=_pypi_lock_source({"git": "vcs"}.get(kind, kind),
                                                      source.get(kind) if kind else None)))
    return out


def _cargo_lock(text: str) -> list[LockEntry]:
    names = _LineIndex(text.splitlines(), _stripped)
    meta = tomllib.loads(text).get("metadata") or {}
    checksums = {tuple(k.split(" ")[1:3]) for k in meta if k.startswith("checksum ")}
    out = []
    pos = 0
    for p in lockfiles._toml_packages(text):
        line = names.first(f'name = "{p["name"]}"', pos)
        pos = line or pos
        src = _str(p.get("source"))
        if src is None:
            continue  # a workspace crate or a local path
        source = None
        if src.startswith("git+"):
            source = ("vcs", _origin_text(src[4:]))
        elif src not in CARGO_SOURCES:
            source = ("registry", _origin_text(src.partition("+")[2] or src))
        out.append(LockEntry(name=p["name"], version=_str(p.get("version")), line=line,
                             hashed=bool(p.get("checksum"))
                             or (p["name"], p.get("version")) in checksums,
                             source=source))
    return out


LOCK_READERS: dict[str, Callable[[str], list[LockEntry]]] = {
    "package-lock.json": _package_lock, "npm-shrinkwrap.json": _package_lock,
    "bun.lock": _bun_lock, "yarn.lock": _yarn_lock, "pnpm-lock.yaml": _pnpm_lock,
    "poetry.lock": _poetry_lock, "uv.lock": _uv_lock, "Cargo.lock": _cargo_lock,
}


# --- entry points --------------------------------------------------------------------------------

def _read(root: Path, rec: FileRecord) -> str | None:
    if rec.bytes > MAX_FILE_BYTES:
        return None
    try:
        return read_file_text(root / rec.path)
    except OSError:
        return None


def manifest_sources(root: Path, files: Iterable[FileRecord]) -> list[SourceHit]:
    """Every place a manifest or registry configuration file sends a dependency outside the
    default registry. A file that cannot be parsed is skipped: the inventory notes it."""
    out: list[SourceHit] = []
    for rec in files:
        reader = _manifest_reader(rec.path)
        if rec.excluded or reader is None or (text := _read(root, rec)) is None:
            continue
        try:
            out += reader(rec.path, text)
        except Exception:  # one bad manifest never stops the scan
            continue
    return out


def lock_entries(root: Path, files: Iterable[FileRecord]) -> dict[str, list[LockEntry]]:
    """Each lockfile the inventory reads (`lockfiles._readable`), with its entries."""
    out: dict[str, list[LockEntry]] = {}
    for rec in files:
        reader = LOCK_READERS.get(PurePosixPath(rec.path).name)
        if reader is None or not lockfiles._readable(rec) or (text := _read(root, rec)) is None:
            continue
        try:
            entries = reader(text)
            for e in entries:
                lockfiles.writable(e.name, e.version, *(e.source or ()))
            out[rec.path] = entries
        except Exception:  # the inventory already notes it
            continue
    return out


def read(root: Path, files: Iterable[FileRecord]) -> Provenance:
    """Manifest sources, then one row per lockfile and origin, and every lockfile's entries."""
    files = list(files)
    locks = lock_entries(root, files)
    sources = manifest_sources(root, files)
    for path, entries in locks.items():
        rows: dict[tuple[str, str], list[LockEntry]] = {}
        for e in entries:
            if e.source:
                rows.setdefault(e.source, []).append(e)
        for (kind, shown), group in rows.items():
            lines = [e.line for e in group if e.line]
            sources.append(SourceHit(path=path, line=min(lines) if lines else None, kind=kind,
                                     shown=scrub_text(shown)[:200], count=len(group),
                                     lockfile=True))
    return Provenance(sources=sources, locks=locks)


def source_names(hits: Iterable[SourceHit]) -> set[tuple[str, str]]:
    """(ecosystem, registry name) of each package a manifest names a source for, and
    ("npm", "@scope/*") for each scope an `.npmrc` sends to another registry."""
    hits = list(hits)
    out = {(h.ecosystem, normal_name(h.ecosystem, h.name)) for h in hits
           if h.name and h.ecosystem}
    out |= {("npm", f"{h.name.lower()}/*") for h in hits
            if h.ecosystem is None and h.name and h.name.startswith("@")
            and PurePosixPath(h.path).name == ".npmrc"}
    return out
