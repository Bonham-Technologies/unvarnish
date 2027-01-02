"""Exact resolved versions, read offline from lockfiles (UNVAR-104).

A manifest says which versions a tool accepts (`^4.17.0`); its lockfile says which one was
installed (`4.17.21`) and every package that came in with it. Each parser here reads one
lockfile format from text alone, with the standard library and PyYAML (already a runtime
dependency), so nothing touches the network. The parse follows osv-scanner's lockfile
extractors where they say what a package and its version are; the direct flag comes from what
the lockfile records about the root project, else from the manifest beside it.

A lockfile resolves the manifests in its own folder, and those of the workspace members it
names. A declared dependency it resolves keeps its manifest and constraint and gains the
version and the lockfile, unless the manifest pins another version exactly. Every other
package it lists becomes a record of its own, transitive: the direct records are always the
manifests' own, so a lockfile adds versions and transitive packages and changes nothing a
manifest declared. Only where no manifest Unvarnish reads covers the lockfile's folder
(Gemfile.lock) does the lockfile say which packages are direct.
A resolved URL, which can carry a registry token, is never stored: a version that is a URL is
kept masked as the record's constraint, and every other URL in a lockfile is not read at all.
A lockfile that cannot be parsed, or is over the size limit, is a note, and its folder's
dependencies stay as the manifest declares them."""

from __future__ import annotations

import json
import re
import tomllib
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml

from unvarnish.analysis.licences import normal_name
from unvarnish.export.sbom import exact_version
from unvarnish.scanners.hardcoded_infra import mask_userinfo
from unvarnish.scanners.secrets import mask_spec, mask_spec_cut, may_hold_credential
from unvarnish.schemas.inventory import DependencyRecord, FileRecord

# Starts only where a run of ".0" does, so a long one that ends in something else costs one pass.
TRAILING_ZEROS_RE = re.compile(r"(?<!\.0)(?:\.0)++$")
# A package a lockfile holds in more versions than this is not matched to what a manifest
# declares: comparing many with many takes hours, and no real lockfile comes near.
MAX_VERSIONS = 100
# A monorepo's lockfile can run to tens of megabytes; one over this is noted, not parsed.
MAX_LOCKFILE_BYTES = 25 * 1024 * 1024
# PyYAML's base loader keeps every scalar a string, so a version such as 5.10 stays "5.10"
# (the safe loader reads it as the float 5.1); the C loader when PyYAML was built with it.
YAML_LOADER = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
# A version that names a location rather than a release: kept, masked, as the constraint.
URL_VERSION_PREFIXES = ("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "http:",
                        "https:")
# A local package, which is the tool's own code rather than a dependency.
LOCAL_VERSION_PREFIXES = ("file:", "link:", "workspace:", "portal:")
GEM_SPEC_RE = re.compile(r"^(\S+) \(([^)]+)\)$")
GEM_DEP_RE = re.compile(r"^(\S+?)(!)?(?: \((.+)\))?$")
# A platform gem's version carries its platform: nokogiri (1.16.2-x86_64-linux).
GEM_PLATFORM_RE = re.compile(r"^(\d[\w.]*?)-((?:x86|x64|aarch64|arm|universal|java|mswin|"
                             r"mingw|darwin|linux|ruby)\S*)$")


@dataclass
class Locked:
    """One package a lockfile resolved."""
    name: str
    version: str | None  # None: a URL version, kept masked in `constraint`
    direct: bool | None = None  # None: the lockfile does not say; the manifest decides
    dev: bool = False
    constraint: str | None = None
    specs: frozenset[str] = field(default_factory=frozenset)  # yarn: "name@range" keys
    # The folders, relative to the lockfile, whose manifest the lockfile says declares this
    # package ("." for its own): pnpm importers, yarn berry and uv workspaces, package-lock
    # workspace folders. Empty where the lockfile does not say.
    importers: frozenset[str] = field(default_factory=frozenset)
    # (folder, name) for each name a manifest installs it under: its own, or an npm alias's
    # (`"my-alias": "npm:lodash@^3"` installs lodash as my-alias). The folder is relative to
    # the lockfile, or ANY where the lockfile does not say which folder; the set is empty
    # where the lockfile does not say what it is installed as (UNVAR-152).
    installed: frozenset[tuple[str, str]] = field(default_factory=frozenset)


ANY = "*"  # an `installed` folder: whichever manifest the lockfile covers


def _folder_key(path: str) -> str:
    """A workspace folder as the lockfile wrote it ("", ".", "./a/") -> "." or "a"."""
    return PurePosixPath(path.strip().strip("/") or ".").as_posix()


def _entry(name: object, version: object, **kw) -> Locked | None:
    """A Locked for a name and version as a lockfile wrote them; None for a local package or
    one without a usable name or version."""
    if not isinstance(name, str) or not name or ":" in name:
        return None  # a URL or git spec, never a package name (no ecosystem here has ':')
    if not isinstance(version, str) or not version.strip():
        return None
    version = version.strip()
    if version.startswith(LOCAL_VERSION_PREFIXES):
        return None
    masked = mask_spec(mask_userinfo(version))
    if version.startswith(URL_VERSION_PREFIXES) or "://" in version or masked != version:
        return Locked(name=name, version=None, constraint=masked, **kw)
    return Locked(name=name, version=version, **kw)


def _load_yaml(text: str) -> object:
    """The document, built only after its node graph is checked for aliases. An alias makes
    one node appear many times, so a file of a few hundred bytes can stand for billions of
    values that a later str() or walk would expand; pnpm and yarn never write one, so a file
    with one is not analysed. The base loader builds no Python objects from tags."""
    loader = YAML_LOADER(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        seen: set[int] = set()
        stack = [node]
        while stack:
            n = stack.pop()
            if id(n) in seen:
                raise ValueError("a YAML alias, which no lockfile writer uses")
            seen.add(id(n))
            if isinstance(n, yaml.MappingNode):
                stack += [part for pair in n.value for part in pair]
            elif isinstance(n, yaml.SequenceNode):
                stack += n.value
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _object(data: object, what: str) -> dict:
    if not isinstance(data, dict):
        raise ValueError(f"{what} is not a mapping")
    return data


def writable(*values: str | None) -> None:
    """Raises (a ValueError) on half a character, which JSON may escape ("\\ud800") and no
    artifact can be written with."""
    for value in values:
        if value:
            value.encode("utf-8")


# --- npm: package-lock.json ----------------------------------------------------------------------

def parse_package_lock(text: str) -> list[Locked]:
    """v2 and v3 read `packages` (keyed by install path); v1 reads the nested `dependencies`.
    Workspace folders and links are the tool's own code; `resolved` is never read."""
    data = _object(json.loads(text), "package-lock.json")
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        return _package_lock_packages(packages)
    out: list[Locked] = []
    _package_lock_v1(_object(data.get("dependencies") or {}, "dependencies"), True, out)
    return out


def package_lock_owners(packages: dict) -> dict[str, set[str]]:
    """Install path -> the workspace folders whose package.json declares it. The root ("")
    and each workspace folder declare what their package.json's dependencies and
    devDependencies name, as the manifest parser reads them; peer and optional dependencies
    are not declarations. A member's package resolves to its own node_modules copy if it
    has one, else the root's hoisted one."""
    owners: dict[str, set[str]] = defaultdict(set)
    for folder, info in packages.items():
        if "node_modules/" in folder:
            continue
        info = _object(info, folder or "the root package")
        member = _folder_key(folder)
        for key in ("dependencies", "devDependencies"):
            for name in _object(info.get(key) or {}, key):
                path = f"{folder}/node_modules/{name}" if folder else f"node_modules/{name}"
                if path not in packages:
                    path = f"node_modules/{name}"  # hoisted to the root
                owners[path].add(member)
    return owners


def _package_lock_packages(packages: dict) -> list[Locked]:
    """Every installed package, direct when a workspace folder declares it
    (`package_lock_owners`)."""
    owners = package_lock_owners(packages)
    out = []
    for path, info in packages.items():
        if "node_modules/" not in path:
            continue  # the root project or a workspace folder
        info = _object(info, path)
        if info.get("link"):
            continue
        key_name = path.rsplit("node_modules/", 1)[1]
        importers = frozenset(owners.get(path, ()))
        entry = _entry(info.get("name") or key_name, info.get("version"),
                       direct=bool(importers), importers=importers,
                       dev=bool(info.get("dev") or info.get("devOptional")),
                       installed=frozenset((m, key_name) for m in importers or {ANY}))
        if entry:
            out.append(entry)
    return out


def _package_lock_v1(deps: dict, top: bool, out: list[Locked]) -> None:
    for name, info in deps.items():
        info = _object(info, name)
        # v1 does not record the root's declarations: a top-level package is direct when
        # the manifest declares it, a nested one never is. An alias's version names the
        # package it installs: `"my-alias": {"version": "npm:lodash@3.10.1"}`.
        real, version = name, info.get("version")
        if isinstance(version, str) and version.startswith("npm:"):
            at = version.find("@", 5)  # an alias spec without a version resolves nothing
            real, version = (version[4:at], version[at + 1:]) if at > 0 else (name, None)
        entry = _entry(real, version, direct=None if top else False,
                       dev=bool(info.get("dev")), installed=frozenset({(ANY, name)}))
        if entry:
            out.append(entry)
        _package_lock_v1(_object(info.get("dependencies") or {}, name), False, out)


# --- npm: bun.lock ------------------------------------------------------------------------------

# A string, kept whole even unclosed, or a comma with nothing after it before its bracket.
# Possessive, so text that never closes a string is read once, not once per quote.
TRAILING_COMMA_RE = re.compile(r'("(?:[^"\\]|\\.)*+"?+)|,(?=\s*+[}\]])', re.DOTALL)


def _without_trailing_commas(text: str) -> str:
    """Bun's JSON with trailing commas as plain JSON, line for line."""
    return TRAILING_COMMA_RE.sub(lambda m: m[1] or "", text)


@dataclass
class BunPackage:
    """One entry of a bun.lock's `packages`."""
    key: str  # where it is installed: "lodash", "jest/lodash", "<member name>/lodash"
    name: str  # the package's own name, which an alias's key is not
    spec: str  # what follows the "@": a version, or a git or tarball URL
    registry: str | None  # "" for the default one; None for a git or URL source
    integrity: bool
    importers: frozenset[str]  # the workspace folders that declare it

    @property
    def installed_as(self) -> str:
        """The last name of the key, with its scope ("jest/@types/node" -> "@types/node")."""
        *parents, last = self.key.split("/")
        return f"{parents[-1]}/{last}" if parents and parents[-1].startswith("@") else last


def _bun_parent(key: str) -> tuple[str, str]:
    """A key's first name, with its scope, and what follows it ("@org/a/ms" -> "@org/a", "ms")."""
    at = key.find("/", key.find("/") + 1) if key.startswith("@") else key.find("/")
    return (key[:at], key[at + 1:]) if at > 0 else (key, "")


def bun_packages(text: str) -> list[BunPackage]:
    """The packages a bun.lock (Bun 1.2 on) resolved from a registry, a git host or a URL.
    Workspace members, folders, links and local tarballs are the tool's own code. Each
    workspace declares its `dependencies` and `devDependencies`, as the manifest parser reads
    them; a member's own copy is keyed by the member's name, else it uses the hoisted one."""
    data = _object(json.loads(_without_trailing_commas(text)), "bun.lock")
    packages = _object(data.get("packages") or {}, "packages")
    # first name of a key -> the rest -> the key, so a member's own copies are looked up
    # without writing its name, of any length, once per dependency
    nested: dict[str, dict[str, str]] = defaultdict(dict)
    for key in packages:
        parent, rest = _bun_parent(key)
        if rest:
            nested[parent][rest] = key
    owners: dict[str, set[str]] = defaultdict(set)
    for folder, info in _object(data.get("workspaces") or {}, "workspaces").items():
        info = _object(info, folder or "the root workspace")
        member = _folder_key(folder)
        own = nested.get(str(info.get("name")), {}) if folder else {}
        for group in ("dependencies", "devDependencies"):
            for name in _object(info.get(group) or {}, group):
                owners[own.get(name, name)].add(member)
    out = []
    for key, entry in packages.items():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            raise ValueError("a package is not a list that starts with its name")
        name, _, spec = entry[0][1:].partition("@")
        name = entry[0][:1] + name
        if ":" in name:
            continue  # a bare URL cut at its userinfo's "@", password and all: no name has ":"
        # only a registry package names its registry, an empty string for the default one
        registry = entry[1] if len(entry) > 1 and isinstance(entry[1], str) else None
        # and a registry's version is a release, which holds no ":" or "@"
        if not spec.startswith(URL_VERSION_PREFIXES) and (
                registry is None or ":" in spec or "@" in spec):
            continue
        out.append(BunPackage(
            key=key, name=name, spec=spec, registry=registry,
            integrity=any(isinstance(v, str) and v.startswith(("sha512-", "sha384-", "sha256-",
                                                               "sha1-")) for v in entry[1:]),
            importers=frozenset(owners.get(key, ()))))
    return out


def parse_bun_lock(text: str) -> list[Locked]:
    """Every package of `bun_packages`, direct when a workspace declares it. Bun does not
    record which packages only a dev dependency brings in, so none is marked dev."""
    return [entry for p in bun_packages(text) if (entry := _entry(
        p.name, p.spec, direct=bool(p.importers), importers=p.importers,
        installed=frozenset((m, p.installed_as) for m in p.importers or {ANY})))]


# --- npm: yarn.lock (classic v1 and berry) -------------------------------------------------------

def _spec_name(spec: str, classic: bool = False) -> str:
    """"@scope/ui@^1.2" -> "@scope/ui"; an alias "x@npm:real@^1" -> "real". In a classic
    (v1) yarn.lock, whose keys carry `npm:` only for an alias, an alias with no range,
    "x@npm:real", names "real" too (UNVAR-212); berry writes `npm:` before every range
    ("lodash@npm:^4", "lodash@npm:latest"), so there the word after it is no name. A key
    that is a bare URL or git spec (`https://user:password@host/x.tgz`,
    `github:u:p@org/repo`) is no name: no npm name holds a ':', so it comes back whole,
    never cut at its userinfo's "@" into a part a URL mask no longer recognises."""
    at = spec.find("@", 1)
    if at < 0 or ":" in spec[:at]:
        return spec
    name, rng = spec[:at], spec[at + 1:]
    if rng.startswith("npm:") and (end := rng.find("@", 5)) > 0:
        return rng[4:end]
    if classic and rng.startswith("npm:") and rng[4:] not in ("", "@") and ":" not in rng[4:]:
        return rng[4:]  # `npm:` or `npm:@` alone names nothing, as the manifest parser reads
    return name


def _installed(specs, declared: dict[str, set[str]] | None = None
               ) -> frozenset[tuple[str, str]]:
    """(folder, name) for each name yarn keys install a package under ("my-alias@npm:lodash@^3"
    -> my-alias), in the workspace folders that declare that key (berry), else ANY."""
    out = set()
    for spec in specs:
        at = spec.find("@", 1)
        if at > 0 and ":" not in spec[:at]:
            out |= {(m, spec[:at]) for m in (declared or {}).get(spec) or {ANY}}
    return frozenset(out)


def parse_yarn_lock(text: str) -> list[Locked]:
    if re.search(r"^__metadata:", text, re.M):
        return _yarn_berry(text)
    return _yarn_classic(text)


def _yarn_classic(text: str) -> list[Locked]:
    """Entries at indent 0 (`"a@^1", a@^1.2:`) with a `version` line at indent 2."""
    entries: list[dict] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if indent == 0:
            if not line.endswith(":"):
                raise ValueError(f"line {len(entries) + 1}: an entry must end with ':'")
            specs = [s.strip().strip('"') for s in line[:-1].split(",") if s.strip()]
            entries.append({"specs": specs, "version": None})
        elif not entries:
            raise ValueError("an indented line before the first entry")
        elif indent == 2 and line.startswith("version "):
            entries[-1]["version"] = line[len("version "):].strip().strip('"')
    out = []
    for e in entries:
        if not e["version"]:
            raise ValueError(f"no version for {e['specs'][0]}")  # a truncated file
        entry = _entry(_spec_name(e["specs"][0], classic=True), e["version"],
                       specs=frozenset(e["specs"]),
                       installed=_installed(e["specs"]))
        if entry:
            out.append(entry)
    return out


def _yarn_berry(text: str) -> list[Locked]:
    """YAML keyed by specs; the root workspace's entry lists what the project declares."""
    data = _object(_load_yaml(text), "yarn.lock")
    declared: dict[str, set[str]] = defaultdict(set)  # "name@range" -> workspace folders
    workspaces = 0
    out = []
    for key, info in data.items():
        if key == "__metadata":
            continue
        info = _object(info, key)
        resolution = str(info.get("resolution") or "")
        specs = frozenset(s.strip() for s in key.split(",") if s.strip())
        if "@workspace:" in resolution:
            workspaces += 1
            member = _folder_key(resolution.split("@workspace:", 1)[1])
            for dkey in ("dependencies", "devDependencies"):
                for name, rng in _object(info.get(dkey) or {}, dkey).items():
                    declared[f"{name}@{rng}"].add(member)
            continue
        version = info.get("version")
        if not version:
            raise ValueError(f"no version for {key}")
        if str(version).endswith("-use.local"):
            continue  # a linked local package
        name = _spec_name(resolution) if resolution else _spec_name(next(iter(specs)))
        entry = _entry(name, version, specs=specs)
        if entry:
            out.append(entry)
    for entry in out:
        entry.installed = _installed(entry.specs, declared)
    if workspaces:
        for entry in out:
            entry.importers = frozenset().union(*(declared.get(s, ()) for s in entry.specs))
            entry.direct = bool(entry.importers)
    return out


# --- npm: pnpm-lock.yaml -------------------------------------------------------------------------

def _strip_peers(version: str) -> str:
    """"18.2.0(react@18.2.0)" (v6, v9) or "18.2.0_react@18.2.0" (v5) -> "18.2.0"."""
    return version.split("(", 1)[0].split("_", 1)[0]


def _pnpm_version(version: str) -> str:
    """A pnpm version as a key or an importer writes it, without its peer suffix. A URL or
    git spec (`https://user:password@host/x.tgz(react@18.2.0)`) is masked whole first
    (`mask_userinfo`, `mask_spec`), then cut at its "(" only: a password may hold "_" or
    "(", which must never cut it into a part the masks no longer recognise. A version that
    holds no credential before its first "(", where a well-formed peer suffix follows, is cut
    there first (UNVAR-167): its peers (`18.2.0(b@file:../b)(c@file:../c)`) are no part of
    it, and masked whole they read as an scp-style `user:password@host:path`."""
    if ":" not in version:
        return _strip_peers(version)
    head, paren, _ = version.partition("(")
    if paren and not may_hold_credential(head) and _peer_suffix(version, len(head)):
        return mask_spec(mask_userinfo(head))
    return mask_spec_cut(mask_userinfo(version), "(")


# where a pnpm peer group starts: "(" then a package name, scoped or not, then "@"
PEER_GROUP_RE = re.compile(r"\((?:@[\w.~-]+/)?[\w.~-]+@")


def _peer_suffix(version: str, start: int) -> bool:
    """Whether `version[start:]` is a pnpm peer suffix as pnpm writes one: one or more
    "(name@version)" groups, each balanced, a group's own peers nested inside it, with
    nothing between or after them. One pass: each "(" is checked once."""
    depth = 0
    for i in range(start, len(version)):
        c = version[i]
        if c == "(":
            if (depth == 0 and i > start and version[i - 1] != ")") or \
                    not PEER_GROUP_RE.match(version, i):
                return False
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
        elif depth == 0:
            return False  # text outside every group
    return depth == 0


def _pnpm_key(key: str, major: int) -> tuple[str | None, str | None]:
    """A `packages` key: "/name/1.0.0" (v5), "/name@1.0.0" (v6) or "name@1.0.0" (v9). The
    name ends at the first "@" after a leading scope "@", so a version that is a URL or git
    spec (`blob@https://user:password@host/x.tgz`) stays whole, and masked; a key with no
    name in front of its spec (a ":" before that "@") has no name."""
    k = key.lstrip("/")
    if major and major < 6:
        name, _, version = k.rpartition("/")
        return (name or None), _strip_peers(version) or None
    at = k.find("@", 1)
    if at < 0 or ":" in k[:at] or "(" in k[:at]:
        return None, (_pnpm_version(k) if ":" in k else None)
    return k[:at], _pnpm_version(k[at + 1:]) or None


def _pnpm_alias(version: str, major: int) -> tuple[str, str] | None:
    """An importer's version for an npm alias as (the package it names, its version):
    `lodash@3.10.1` or `@scope/real@1.0.0(peer@1)` (v6, v9), `/lodash/3.10.1` (v5). None for
    any other version: a plain one, its peers after it (`18.2.0_react@18.2.0`), or a URL,
    git or link spec, which always holds a ':' before any peer suffix (a peer's own spec,
    `(b@file:../b)`, may hold one too: UNVAR-167)."""
    if ":" in (version if major and major < 6 else version.split("(", 1)[0]):
        return None  # pnpm v5 writes its peers after "_", never in "(...)"
    if major and major < 6:
        if not version.startswith("/"):
            return None
        name, _, v = version[1:].rpartition("/")
        return (name, _strip_peers(v)) if name and v else None
    v = version.lstrip("/")
    at = v.find("@", 1)
    if at < 0 or "(" in v[:at] or re.match(r"\d+\.\d", v) or not v[at + 1:]:
        return None
    return v[:at], _pnpm_version(v[at + 1:])


def parse_pnpm_lock(text: str) -> list[Locked]:
    data = _object(_load_yaml(text), "pnpm-lock.yaml")
    raw = str(data.get("lockfileVersion") or "")
    major = int(m.group(0)) if (m := re.match(r"\d+", raw.strip("'\""))) else 0
    importers = _object(data.get("importers") or {".": data}, "importers")
    direct: dict[tuple[str, str], bool] = {}
    owners: dict[tuple[str, str], set[str]] = defaultdict(set)
    installed: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for folder, importer in importers.items():
        importer = _object(importer or {}, "an importer")
        # what package.json's dependencies and devDependencies name, as the manifest parser
        # reads them; an optional dependency is not a declaration
        for key, dev in (("dependencies", False), ("devDependencies", True)):
            for name, value in _object(importer.get(key) or {}, key).items():
                version = value.get("version") if isinstance(value, dict) else value
                if isinstance(version, str) and version:
                    pair = _pnpm_alias(version, major) or (name, _pnpm_version(version))
                    direct[pair] = direct.get(pair, True) and dev
                    owners[pair].add(_folder_key(str(folder)))
                    installed[pair].add((_folder_key(str(folder)), name))
    out = []
    seen: set[tuple[str, str]] = set()
    for key, info in _object(data.get("packages") or {}, "packages").items():
        info = _object(info or {}, key)
        name, spec = _pnpm_key(key, major)
        name = info.get("name") or name
        version = info.get("version") or spec
        if (name, version) in seen:
            continue
        seen.add((name, version))
        # an importer names a URL or git package by the key's spec, not by its version
        pair = (name, version) if (name, version) in direct else (name, spec)
        is_direct = pair in direct
        dev = direct[pair] if is_direct else str(info.get("dev")) == "true"
        entry = _entry(name, version, direct=is_direct, dev=dev,
                       importers=frozenset(owners.get(pair, ())),
                       installed=frozenset(installed.get(pair, ())))
        if entry:
            out.append(entry)
    return out


# --- Python: poetry.lock and uv.lock -------------------------------------------------------------

def _toml_packages(text: str) -> list[dict]:
    packages = tomllib.loads(text).get("package") or []
    if not isinstance(packages, list) or not all(isinstance(p, dict) for p in packages):
        raise ValueError("[[package]] is not a list of tables")
    for p in packages:
        if not isinstance(p.get("name"), str):
            raise KeyError("name")  # a truncated or hand-broken entry
    return packages


def parse_poetry_lock(text: str) -> list[Locked]:
    """Every [[package]]; a dev-only one by its groups (Poetry 1.2+) or category (older).
    poetry.lock does not say which are direct: pyproject.toml does."""
    out = []
    for p in _toml_packages(text):
        groups = p.get("groups")
        dev = "main" not in groups if isinstance(groups, list) else p.get("category") == "dev"
        entry = _entry(p["name"], p["version"], dev=dev)
        if entry:
            out.append(entry)
    return out


def _local_uv(p: dict) -> str | None:
    """The folder of the project or a workspace member (an editable or virtual source)."""
    source = p.get("source")
    if not isinstance(source, dict):
        return None
    where = source.get("editable", source.get("virtual"))
    return _folder_key(where) if isinstance(where, str) else None


def parse_uv_lock(text: str) -> list[Locked]:
    """The project and workspace members (an editable or virtual source) are the tool itself;
    the packages they list, their extras and dev groups included, are direct."""
    packages = _toml_packages(text)
    roots = [p for p in packages if _local_uv(p)]
    declared: dict[str, bool] = {}
    owners: dict[str, set[str]] = defaultdict(set)
    for r in roots:
        for d in r.get("dependencies") or []:
            declared[normal_name("pypi", d["name"])] = False
            owners[normal_name("pypi", d["name"])].add(_local_uv(r))
        for key in ("optional-dependencies", "dev-dependencies"):
            for group in (r.get(key) or {}).values():
                for d in group:
                    declared.setdefault(normal_name("pypi", d["name"]), True)
                    owners[normal_name("pypi", d["name"])].add(_local_uv(r))
    out = []
    for p in packages:
        if _local_uv(p):
            continue
        n = normal_name("pypi", p["name"])
        entry = _entry(p["name"], p.get("version"),
                       direct=(n in declared) if roots else None, dev=declared.get(n, False),
                       importers=frozenset(owners.get(n, ())))
        if entry:
            out.append(entry)
    return out


# --- Rust: Cargo.lock ----------------------------------------------------------------------------

def parse_cargo_lock(text: str) -> list[Locked]:
    """A package without a `source` is a workspace crate or a local path, the tool's own
    code; what those depend on is direct. `source` (a registry or git URL) is never read."""
    packages = _toml_packages(text)
    roots = [p for p in packages if "source" not in p]
    declared: set[tuple[str, str | None]] = set()
    for r in roots:
        for d in r.get("dependencies") or []:
            parts = str(d).split(" ")
            declared.add((parts[0], parts[1] if len(parts) > 1 else None))
    out = []
    for p in packages:
        if "source" not in p:
            continue
        name, version = p["name"], p["version"]
        is_direct = (name, version) in declared or (name, None) in declared
        entry = _entry(name, version, direct=is_direct if roots else None)
        if entry:
            out.append(entry)
    return out


# --- Ruby: Gemfile.lock --------------------------------------------------------------------------

def parse_gemfile_lock(text: str) -> list[Locked]:
    """Specs under GEM, GIT and PLUGIN SOURCE (PATH is local code); DEPENDENCIES lists what the
    Gemfile declares, with its constraint. A `remote:` line is never read."""
    section = None
    specs: list[tuple[str, str]] = []
    declared: dict[str, str | None] = {}
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if not raw.startswith(" "):
            section = raw.strip()
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if section in ("GEM", "GIT", "PLUGIN SOURCE") and indent == 4:
            m = GEM_SPEC_RE.match(line)
            if not m:
                raise ValueError(f"a {section} spec without a version: {line[:40]!r}")
            version = m.group(2)
            if platform := GEM_PLATFORM_RE.match(version):
                version = platform.group(1)
            specs.append((m.group(1), version))
        elif section == "DEPENDENCIES" and indent == 2:
            m = GEM_DEP_RE.match(line)
            if m:
                declared[m.group(1)] = m.group(3)
    out = []
    seen = set()
    for name, version in specs:
        if (name, version) in seen:
            continue
        seen.add((name, version))
        entry = _entry(name, version, direct=name in declared, constraint=declared.get(name))
        if entry:
            out.append(entry)
    return out


# --- PHP: composer.lock --------------------------------------------------------------------------

def parse_composer_lock(text: str) -> list[Locked]:
    """`packages` and `packages-dev`; composer.json says which are direct. `source` and `dist`
    URLs are never read."""
    data = _object(json.loads(text), "composer.lock")
    out = []
    for key, dev in (("packages", False), ("packages-dev", True)):
        packages = data.get(key) or []
        if not isinstance(packages, list):
            raise ValueError(f"{key} is not a list")
        for p in packages:
            p = _object(p, key)
            entry = _entry(str(p["name"]).lower(), p["version"], dev=dev)
            if entry:
                out.append(entry)
    return out


# --- NuGet: packages.lock.json ------------------------------------------------------------------

def parse_nuget_lock(text: str) -> list[Locked]:
    """`dependencies`: for each target framework, every package by name with its resolved
    version. `type` says which the project declares; a `Project` is the solution's own code."""
    data = _object(json.loads(text), "packages.lock.json")
    out = []
    for framework in _object(data["dependencies"], "dependencies").values():
        for name, p in _object(framework, "a target framework").items():
            p = _object(p, "a package")
            kind = str(p.get("type")).lower()
            if kind == "project":
                continue
            if entry := _entry(name, p.get("resolved"), direct=kind == "direct"):
                out.append(entry)
    return out


# --- Go: go.sum ----------------------------------------------------------------------------------

def parse_go_sum(text: str) -> list[Locked]:
    """`module version hash` lines. A `/go.mod` line hashes only a module's go.mod, read to
    walk the module graph, so only a module whose code is hashed is listed. go.sum has no
    direct flag: every module go.mod requires is, `// indirect` ones included, since go.mod
    declares them."""
    out = []
    seen = set()
    for n, line in enumerate(text.splitlines(), start=1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 3:
            raise ValueError(f"line {n}: expected module, version and hash")
        module, version, _ = fields
        if version.endswith("/go.mod") or (module, version) in seen:
            continue
        seen.add((module, version))
        entry = _entry(module, version)
        if entry:
            out.append(entry)
    return out


Parser = Callable[[str], list[Locked]]
# lockfile name -> (the manifest parser's ecosystem, parser); when one folder has two lockfiles
# for an ecosystem, the first listed resolves its declared dependencies
LOCKFILES: dict[str, tuple[str, Parser]] = {
    # package-lock.json's format; npm reads it and ignores a package-lock.json beside it
    "npm-shrinkwrap.json": ("npm", parse_package_lock),
    "package-lock.json": ("npm", parse_package_lock),
    "yarn.lock": ("npm", parse_yarn_lock),
    "pnpm-lock.yaml": ("npm", parse_pnpm_lock),
    "bun.lock": ("npm", parse_bun_lock),
    "uv.lock": ("pypi", parse_uv_lock),
    "poetry.lock": ("pypi", parse_poetry_lock),
    "Cargo.lock": ("cargo", parse_cargo_lock),
    "Gemfile.lock": ("rubygems", parse_gemfile_lock),
    "composer.lock": ("packagist", parse_composer_lock),
    "go.sum": ("go", parse_go_sum),
    "packages.lock.json": ("nuget", parse_nuget_lock),
}
ORDER = {name: n for n, name in enumerate(LOCKFILES)}


def _folder(path: str) -> str:
    return PurePosixPath(path).parent.as_posix()


def _readable(rec: FileRecord) -> bool:
    """A lockfile the census kept or excluded only for being a lockfile; one under
    node_modules, build output or a .gitignore rule is not the tool's own."""
    return PurePosixPath(rec.path).name in LOCKFILES and (
        not rec.excluded or rec.exclusion_reason == "lockfile")


def _why(exc: Exception) -> str:
    """The parse error by kind and place only: its message can quote the file, URLs and all."""
    where = ""
    if isinstance(exc, json.JSONDecodeError):
        where = f" at line {exc.lineno}"
    elif isinstance(exc, yaml.MarkedYAMLError) and exc.problem_mark is not None:
        where = f" at line {exc.problem_mark.line + 1}"
    elif isinstance(exc, tomllib.TOMLDecodeError) and getattr(exc, "lineno", None):
        where = f" at line {exc.lineno}"
    elif isinstance(exc, KeyError):
        where = f": no {exc.args[0]!r}" if exc.args and isinstance(exc.args[0], str) else ""
    return f"{type(exc).__name__}{where}"


FALLBACK = "its folder's dependencies are listed as the manifest declares them, without exact " \
           "versions or transitive packages"


def apply_lockfiles(source_root: Path, files: list[FileRecord],
                    declared: list[DependencyRecord],
                    ) -> tuple[list[DependencyRecord], list[str], list[str]]:
    """Returns (dependencies, lockfiles read, notes): the manifest's records with the versions
    their lockfiles resolved, then every other package those lockfiles list. A lockfile that
    could not be read is a note, never raised."""
    deps = [d.model_copy() for d in declared]
    read: list[str] = []
    notes: list[str] = []
    seen: set[tuple[str, str, str | None, str]] = set()
    by_folder = _by_folder(deps)
    # the deepest first, so a workspace member's own lockfile resolves it before the root's
    locks = sorted((r for r in files if _readable(r)),
                   key=lambda r: (-len(PurePosixPath(r.path).parts), _folder(r.path),
                                  ORDER[PurePosixPath(r.path).name]))
    for rec in locks:
        eco, parser = LOCKFILES[PurePosixPath(rec.path).name]
        if rec.bytes > MAX_LOCKFILE_BYTES:
            notes.append(f"{rec.path}: lockfile not analysed: {rec.bytes / 1_048_576:.0f} MB, "
                         f"over the {MAX_LOCKFILE_BYTES // 1_048_576} MB limit; {FALLBACK}")
            continue
        try:
            text = (source_root / rec.path).read_text(encoding="utf-8", errors="replace")
            locked = parser(text)
            for e in locked:
                writable(e.name, e.version, e.constraint)
        except Exception as exc:  # one bad lockfile never kills a run
            notes.append(f"{rec.path}: lockfile not analysed: it could not be parsed "
                         f"({_why(exc)}); {FALLBACK}")
            continue
        read.append(rec.path)
        note = _merge(deps, by_folder, eco, rec.path, locked, seen)
        if note:
            notes.append(note)
    read.sort(key=lambda path: (_folder(path), ORDER[PurePosixPath(path).name]))
    return deps, read, notes


def _dedupe(eco: str, locked: list[Locked]) -> list[Locked]:
    """One entry per name and version: direct if any is, dev only if all are."""
    out: dict[tuple[str, str | None], Locked] = {}
    for entry in locked:
        key = (normal_name(eco, entry.name), entry.version or entry.constraint)
        have = out.get(key)
        if have is None:
            out[key] = entry
            continue
        if entry.direct is not None:
            have.direct = bool(have.direct) or entry.direct
        have.dev = have.dev and entry.dev
        have.specs = have.specs | entry.specs
        have.importers = have.importers | entry.importers
        have.installed = have.installed | entry.installed
        have.constraint = have.constraint or entry.constraint
    return list(out.values())


def _same_version(eco: str, a: str | None, b: str) -> bool:
    """A lockfile's version and a manifest's pin name one release: "v1.2.3" is "1.2.3" outside
    Go, and a PyPI or NuGet "2.0" is "2.0.0"."""
    if a is None:
        return False
    if eco != "go":
        a, b = a.lower().removeprefix("v"), b.lower().removeprefix("v")
    if eco in ("pypi", "nuget"):
        a, b = TRAILING_ZEROS_RE.sub("", a), TRAILING_ZEROS_RE.sub("", b)
    return a == b


def _rel(folder: str, lock_folder: str) -> str | None:
    """A manifest's folder relative to a lockfile's ("." for its own), or None outside it."""
    if folder == lock_folder:
        return "."
    if lock_folder == ".":
        return folder
    return folder[len(lock_folder) + 1:] if folder.startswith(lock_folder + "/") else None


def _pick(rec: DependencyRecord, rel: str, eco: str, by_spec: dict[str, Locked],
          by_name: dict[str, list[Locked]]) -> list[Locked]:
    """The lockfile entries that resolve one declared dependency, from the manifest at `rel`
    (its folder relative to the lockfile's). A workspace member's own declarations only; for
    the lockfile's own folder, the one its exact range names (yarn), else the ones the
    lockfile says this folder declares. A manifest that pins an exact version takes that
    version or nothing; otherwise the one the lockfile marks direct, else the only one. An
    npm alias and a package it names, declared side by side, each take the entry installed
    under their own name (UNVAR-152)."""
    spec = (f"{rec.alias}@npm:{rec.name}@{rec.constraint}" if rec.alias
            else f"{rec.name}@{rec.constraint}")
    if rel == "." and rec.constraint and (hit := by_spec.get(spec)):
        found = [hit]
    else:
        found = by_name.get(normal_name(eco, rec.name), [])
        if len(found) > MAX_VERSIONS:
            return []
        scoped = [e for e in found if rel in e.importers]
        found = scoped if rel != "." else (scoped or found)
        want = rec.alias or rec.name
        # an entry the lockfile says this folder installs under the name comes before one it
        # installs under the name somewhere: a nested copy at an alias's version is "lodash,
        # anywhere" as well as the alias's, and never the plain lodash's (UNVAR-212)
        named = ([e for e in found if (rel, want) in e.installed]
                 or [e for e in found if (ANY, want) in e.installed])
        # an alias never takes an entry installed under another name, or under none the
        # lockfile names: unresolved is better than another package's version
        found = named if rec.alias else (named or found)
    if pin := exact_version(rec):
        same = [e for e in found if _same_version(eco, e.version, pin)]
        # a bare NuGet version is the lowest accepted: where the feed lacks it, or a central
        # file this tool did not see raises it, the lockfile names another
        if same or eco != "nuget" or (rec.constraint or "").strip().startswith("["):
            return same
    return ([e for e in found if e.direct] or [e for e in found if e.direct is None]
            or found)


def _by_folder(declared: list[DependencyRecord],
               ) -> dict[str, dict[str, list[DependencyRecord]]]:
    """Ecosystem -> folder -> the records its manifests declare. Grouped once: NuGet writes a
    lockfile per project, and a pass over every record for each one is quadratic."""
    out: dict[str, dict[str, list[DependencyRecord]]] = defaultdict(lambda: defaultdict(list))
    for d in declared:
        out[d.ecosystem][_folder(d.manifest)].append(d)
    return out


def _merge(deps: list[DependencyRecord],
           by_folder: dict[str, dict[str, list[DependencyRecord]]], eco: str, lockfile: str,
           locked: list[Locked], seen: set[tuple[str, str, str | None, str]]) -> str | None:
    folder = _folder(lockfile)
    locked = _dedupe(eco, locked)
    # what the manifests at or under this folder declare, resolved or not: the direct records
    manifests = [(rel, records) for at, records in by_folder.get(eco, {}).items()
                 if (rel := _rel(at, folder)) is not None]
    members = {m for e in locked for m in e.importers} | {"."}
    declared = [(d, rel) for rel, records in manifests if rel in members
                for d in records if d.lockfile is None]
    by_spec = {s: e for e in locked for s in e.specs}
    by_name: dict[str, list[Locked]] = defaultdict(list)
    for e in locked:
        by_name[normal_name(eco, e.name)].append(e)
    used: set[int] = set()
    for rec, rel in declared:
        picked = _pick(rec, rel, eco, by_spec, by_name)
        versions = {e.version for e in picked}
        if len(versions) != 1 or None in versions:
            continue  # absent, ambiguous or another version than the pin: the manifest's stays
        rec.version, rec.lockfile = versions.pop(), lockfile
        used.update(id(e) for e in picked)
        seen.add((eco, normal_name(eco, rec.name), rec.version, folder))
    # go.mod selects one version of each module it requires; go.sum's others are not built
    selected = ({normal_name(eco, d.name) for d, _ in declared} if eco == "go" else set())
    added = 0
    for e in locked:
        n = normal_name(eco, e.name)
        key = (eco, n, e.version or e.constraint, folder)
        if id(e) in used or n in selected or key in seen:
            continue
        seen.add(key)
        added += 1
        # beside a manifest, the manifest's records are the direct ones (UNVAR-104 is
        # additive); only a lockfile no manifest covers says which packages are direct
        deps.append(DependencyRecord(
            ecosystem=eco, name=e.name, constraint=e.constraint, manifest=lockfile,
            version=e.version, lockfile=lockfile, direct=bool(e.direct) and not manifests,
            dev=e.dev))
    if added and not declared and all(e.direct is None for e in locked):
        return (f"{lockfile}: no manifest beside it says which packages are direct, so all "
                f"{added} it resolved are listed as transitive")
    return None
