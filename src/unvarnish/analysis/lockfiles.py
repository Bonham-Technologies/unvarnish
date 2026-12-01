"""Exact resolved versions, read offline from lockfiles (UNVAR-104).

A manifest says which versions a tool accepts (`^4.17.0`); its lockfile says which one was
installed (`4.17.21`) and every package that came in with it. Each parser here reads one
lockfile format from text alone, with the standard library and PyYAML (already a runtime
dependency), so nothing touches the network. The parse follows osv-scanner's lockfile
extractors where they say what a package and its version are; the direct flag comes from what
the lockfile records about the root project, else from the manifest beside it.

A lockfile resolves the manifests in its own folder. A declared dependency it resolves keeps
its manifest and constraint and gains the version and the lockfile; every other package it
lists becomes a record of its own, transitive unless the lockfile says the root declares it.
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
from unvarnish.scanners.hardcoded_infra import mask_userinfo
from unvarnish.schemas.inventory import DependencyRecord, FileRecord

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


def _entry(name: object, version: object, **kw) -> Locked | None:
    """A Locked for a name and version as a lockfile wrote them; None for a local package or
    one without a usable name or version."""
    if not isinstance(name, str) or not name or "://" in name:
        return None
    if not isinstance(version, str) or not version.strip():
        return None
    version = version.strip()
    if version.startswith(LOCAL_VERSION_PREFIXES):
        return None
    if version.startswith(URL_VERSION_PREFIXES) or "://" in version:
        return Locked(name=name, version=None, constraint=mask_userinfo(version), **kw)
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


def _package_lock_packages(packages: dict) -> list[Locked]:
    root = _object(packages.get("") or {}, "the root package")
    declared: dict[str, bool] = {}
    for key, dev in (("dependencies", False), ("optionalDependencies", False),
                     ("peerDependencies", False), ("devDependencies", True)):
        for name in _object(root.get(key) or {}, key):
            declared.setdefault(name, dev)
    out = []
    for path, info in packages.items():
        if "node_modules/" not in path:
            continue  # the root project or a workspace folder
        info = _object(info, path)
        if info.get("link"):
            continue
        key_name = path.rsplit("node_modules/", 1)[1]
        top = path.startswith("node_modules/") and path.count("node_modules/") == 1
        entry = _entry(info.get("name") or key_name, info.get("version"),
                       direct=top and key_name in declared,
                       dev=bool(info.get("dev") or info.get("devOptional")))
        if entry:
            out.append(entry)
    return out


def _package_lock_v1(deps: dict, top: bool, out: list[Locked]) -> None:
    for name, info in deps.items():
        info = _object(info, name)
        # v1 does not record the root's declarations: a top-level package is direct when
        # the manifest declares it, a nested one never is
        entry = _entry(name, info.get("version"), direct=None if top else False,
                       dev=bool(info.get("dev")))
        if entry:
            out.append(entry)
        _package_lock_v1(_object(info.get("dependencies") or {}, name), False, out)


# --- npm: yarn.lock (classic v1 and berry) -------------------------------------------------------

def _spec_name(spec: str) -> str:
    """"@scope/ui@^1.2" -> "@scope/ui"; an alias "x@npm:real@^1" -> "real"."""
    at = spec.find("@", 1)
    if at < 0:
        return spec
    name, rng = spec[:at], spec[at + 1:]
    if rng.startswith("npm:") and rng.find("@", 5) > 0:
        return rng[4:rng.find("@", 5)]
    return name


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
        entry = _entry(_spec_name(e["specs"][0]), e["version"], specs=frozenset(e["specs"]))
        if entry:
            out.append(entry)
    return out


def _yarn_berry(text: str) -> list[Locked]:
    """YAML keyed by specs; the root workspace's entry lists what the project declares."""
    data = _object(_load_yaml(text), "yarn.lock")
    declared: dict[str, bool] = {}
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
            for dkey, dev in (("dependencies", False), ("devDependencies", True)):
                for name, rng in _object(info.get(dkey) or {}, dkey).items():
                    declared.setdefault(f"{name}@{rng}", dev)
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
    if workspaces:
        for entry in out:
            entry.direct = bool(entry.specs & declared.keys())
    return out


# --- npm: pnpm-lock.yaml -------------------------------------------------------------------------

def _strip_peers(version: str) -> str:
    """"18.2.0(react@18.2.0)" (v6, v9) or "18.2.0_react@18.2.0" (v5) -> "18.2.0"."""
    return version.split("(", 1)[0].split("_", 1)[0]


def _pnpm_key(key: str, major: int) -> tuple[str | None, str | None]:
    """A `packages` key: "/name/1.0.0" (v5), "/name@1.0.0" (v6) or "name@1.0.0" (v9)."""
    k = key.lstrip("/")
    if major and major < 6:
        name, _, version = k.rpartition("/")
        return (name or None), _strip_peers(version) or None
    k = _strip_peers(k)
    at = k.rfind("@")
    if at <= 0:
        return None, None
    return k[:at], k[at + 1:]


def parse_pnpm_lock(text: str) -> list[Locked]:
    data = _object(_load_yaml(text), "pnpm-lock.yaml")
    raw = str(data.get("lockfileVersion") or "")
    major = int(m.group(0)) if (m := re.match(r"\d+", raw.strip("'\""))) else 0
    importers = _object(data.get("importers") or {".": data}, "importers")
    direct: dict[tuple[str, str], bool] = {}
    for importer in importers.values():
        importer = _object(importer or {}, "an importer")
        for key, dev in (("dependencies", False), ("optionalDependencies", False),
                         ("devDependencies", True)):
            for name, value in _object(importer.get(key) or {}, key).items():
                version = value.get("version") if isinstance(value, dict) else value
                if isinstance(version, str) and version:
                    pair = (name, _strip_peers(version))
                    direct[pair] = direct.get(pair, True) and dev
    out = []
    seen: set[tuple[str, str]] = set()
    for key, info in _object(data.get("packages") or {}, "packages").items():
        info = _object(info or {}, key)
        name, version = _pnpm_key(key, major)
        name = info.get("name") or name
        version = info.get("version") or version
        if (name, version) in seen:
            continue
        seen.add((name, version))
        is_direct = (name, version) in direct
        dev = direct[(name, version)] if is_direct else str(info.get("dev")) == "true"
        entry = _entry(name, version, direct=is_direct, dev=dev)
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


def _local_uv(p: dict) -> bool:
    source = p.get("source")
    return isinstance(source, dict) and bool({"editable", "virtual"} & source.keys())


def parse_uv_lock(text: str) -> list[Locked]:
    """The project and workspace members (an editable or virtual source) are the tool itself;
    the packages they list, their extras and dev groups included, are direct."""
    packages = _toml_packages(text)
    roots = [p for p in packages if _local_uv(p)]
    declared: dict[str, bool] = {}
    for r in roots:
        for d in r.get("dependencies") or []:
            declared[normal_name("pypi", d["name"])] = False
        for key in ("optional-dependencies", "dev-dependencies"):
            for group in (r.get(key) or {}).values():
                for d in group:
                    declared.setdefault(normal_name("pypi", d["name"]), True)
    out = []
    for p in packages:
        if _local_uv(p):
            continue
        n = normal_name("pypi", p["name"])
        entry = _entry(p["name"], p.get("version"),
                       direct=(n in declared) if roots else None, dev=declared.get(n, False))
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


# --- Go: go.sum ----------------------------------------------------------------------------------

def parse_go_sum(text: str) -> list[Locked]:
    """`module version hash` lines. A `/go.mod` line hashes only a module's go.mod, read to
    walk the module graph, so only a module whose code is hashed is listed. go.sum has no
    direct flag: go.mod's `require` without `// indirect` is."""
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
    "package-lock.json": ("npm", parse_package_lock),
    "yarn.lock": ("npm", parse_yarn_lock),
    "pnpm-lock.yaml": ("npm", parse_pnpm_lock),
    "uv.lock": ("pypi", parse_uv_lock),
    "poetry.lock": ("pypi", parse_poetry_lock),
    "Cargo.lock": ("cargo", parse_cargo_lock),
    "Gemfile.lock": ("rubygems", parse_gemfile_lock),
    "composer.lock": ("packagist", parse_composer_lock),
    "go.sum": ("go", parse_go_sum),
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
    locks = sorted((r for r in files if _readable(r)),
                   key=lambda r: (_folder(r.path), ORDER[PurePosixPath(r.path).name]))
    for rec in locks:
        eco, parser = LOCKFILES[PurePosixPath(rec.path).name]
        if rec.bytes > MAX_LOCKFILE_BYTES:
            notes.append(f"{rec.path}: lockfile not analysed: {rec.bytes / 1_048_576:.0f} MB, "
                         f"over the {MAX_LOCKFILE_BYTES // 1_048_576} MB limit; {FALLBACK}")
            continue
        try:
            text = (source_root / rec.path).read_text(encoding="utf-8", errors="replace")
            locked = parser(text)
        except Exception as exc:  # one bad lockfile never kills a run
            notes.append(f"{rec.path}: lockfile not analysed: it could not be parsed "
                         f"({_why(exc)}); {FALLBACK}")
            continue
        read.append(rec.path)
        note = _merge(deps, eco, rec.path, locked, seen)
        if note:
            notes.append(note)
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
        have.constraint = have.constraint or entry.constraint
    return list(out.values())


def _pick(rec: DependencyRecord, eco: str, by_spec: dict[str, Locked],
          by_name: dict[str, list[Locked]]) -> list[Locked]:
    """The lockfile entries that resolve one declared dependency: the one its exact range
    names (yarn), else the one at the version it pins, else the one the lockfile marks
    direct, else the only one."""
    if rec.constraint and (hit := by_spec.get(f"{rec.name}@{rec.constraint}")):
        return [hit]
    found = by_name.get(normal_name(eco, rec.name), [])
    pinned = (rec.constraint or "").strip().lstrip("=").strip()
    return ([e for e in found if e.version == pinned] or [e for e in found if e.direct]
            or [e for e in found if e.direct is None] or found)


def _merge(deps: list[DependencyRecord], eco: str, lockfile: str, locked: list[Locked],
           seen: set[tuple[str, str, str | None, str]]) -> str | None:
    folder = _folder(lockfile)
    locked = _dedupe(eco, locked)
    declared = [d for d in deps if d.ecosystem == eco and d.lockfile is None
                and _folder(d.manifest) == folder]
    by_spec = {s: e for e in locked for s in e.specs}
    by_name: dict[str, list[Locked]] = defaultdict(list)
    for e in locked:
        by_name[normal_name(eco, e.name)].append(e)
    used: set[int] = set()
    for rec in declared:
        picked = _pick(rec, eco, by_spec, by_name)
        versions = {e.version for e in picked}
        if len(versions) != 1 or None in versions:
            continue  # absent from the lockfile, or ambiguous: the constraint stays
        rec.version, rec.lockfile = versions.pop(), lockfile
        used.update(id(e) for e in picked)
        seen.add((eco, normal_name(eco, rec.name), rec.version, folder))
    # go.mod selects one version of each module it requires; go.sum's others are not built
    selected = ({normal_name(eco, d.name) for d in declared} if eco == "go" else set())
    added = 0
    for e in locked:
        n = normal_name(eco, e.name)
        key = (eco, n, e.version or e.constraint, folder)
        if id(e) in used or n in selected or key in seen:
            continue
        seen.add(key)
        added += 1
        deps.append(DependencyRecord(
            ecosystem=eco, name=e.name, constraint=e.constraint, manifest=lockfile,
            version=e.version, lockfile=lockfile, direct=bool(e.direct), dev=e.dev))
    if added and not declared and all(e.direct is None for e in locked):
        return (f"{lockfile}: no manifest beside it says which packages are direct, so all "
                f"{added} it resolved are listed as transitive")
    return None
