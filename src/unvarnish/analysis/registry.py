"""Whether each declared package exists on its registry (UNVAR-134), online only.

AI assistants invent plausible package names, and a name nobody has published is one anyone
can publish later. deps.dev, which osv-scanner already reads licences from online (UNVAR-93),
answers GetPackage with 404 for a name it does not index: that is the finding. Only declared
(direct) dependencies resolved from their registry are looked up; a git, URL or local source,
a package whose manifest names another source (an npm scope `.npmrc` sends to another registry
included), and a name in `scanners.dependencies.internal_packages` are never sent. Offline,
or with the `registry` rule in `ignore_rules`, nothing is sent. A failed request, or lookups
that together run past `MAX_SECONDS`, stop the check: the result is "not checked", never a
finding."""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from typing import NamedTuple

from unvarnish import __version__
from unvarnish.analysis.licences import normal_name
from unvarnish.analysis.provenance import registry_name
from unvarnish.scanners.hardcoded_infra import scrub_text
from unvarnish.schemas.inventory import DependencyRecord, MissingPackage
from unvarnish.util.env import env_flag

DEPS_DEV_URL = "https://api.deps.dev/v3/systems/{system}/packages/{name}"
DISABLE_ENV = "UNVARNISH_DISABLE_REGISTRY_CHECK"
# the manifest parser's ecosystem -> deps.dev's system
SYSTEMS = {"pypi": "pypi", "npm": "npm", "cargo": "cargo", "go": "go", "maven": "maven",
           "rubygems": "rubygems"}
# how a finding names each registry
REGISTRY_NAMES = {"pypi": "PyPI", "npm": "npm", "cargo": "crates.io", "go": "the Go module proxy",
                  "maven": "Maven Central", "rubygems": "RubyGems"}
# why an ecosystem is not looked up, where the reason is not that deps.dev lacks it
NOT_CHECKED = {"nuget": "its private feeds (nuget.config) are not read, so an internal package "
                        "could not be told from a missing one"}
MAX_LOOKUPS = 500
TIMEOUT = 10  # seconds per request
MAX_SECONDS = 300  # for every lookup together


class RegistryCheck(NamedTuple):
    checked: bool
    missing: list[MissingPackage]
    note: str | None  # why not checked, or what was not


def fetch_status(url: str) -> int:
    """The HTTP status deps.dev answers for one package. Raises on a network failure."""
    req = urllib.request.Request(url, headers={"User-Agent": f"unvarnish/{__version__}",
                                               "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def switched_off(options: dict) -> str | None:
    """Why the online lookup is off although the engagement is online, or None."""
    if options.get("enabled", True) is False:
        return "disabled in engagement.yaml"
    ignored = options.get("ignore_rules") or []
    if isinstance(ignored, list) and "registry" in ignored:
        return "switched off by scanners.dependencies.ignore_rules"
    if env_flag(DISABLE_ENV):
        return f"disabled by {DISABLE_ENV}"
    return None


def internal_patterns(options: dict) -> list[str] | None:
    """`internal_packages` as a list of names, or None when it is not one."""
    value = options.get("internal_packages") or []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return None
    return [x.strip() for x in value if x.strip()]


class _Names:
    """Names compared as the registry compares them: exact names in a set, and prefixes
    (`@acme/*`, `acme-*`) in a set looked up by each length one holds, so matching n names
    against p patterns costs n * (distinct prefix lengths), never n * p (UNVAR-134). An npm
    scope (`@acme/`) is one such length: a single set lookup on the name's `@acme/` part."""

    def __init__(self, ecosystem: str, patterns: Iterable[str]) -> None:
        self.exact: set[str] = set()
        self.prefixes: set[str] = set()
        for pattern in patterns:
            if pattern.endswith("*"):
                self.prefixes.add(normal_name(ecosystem, pattern[:-1]))
            else:
                self.exact.add(normal_name(ecosystem, pattern))
        self.lengths = sorted({len(p) for p in self.prefixes})

    def match(self, key: str) -> bool:
        """Whether a name, already normalised, is one of the names or starts with a prefix."""
        if key in self.exact:
            return True
        for n in self.lengths:
            if n > len(key):
                return False
            if key[:n] in self.prefixes:
                return True
        return False


def is_internal(ecosystem: str, name: str, patterns: Iterable[str]) -> bool:
    """A name the client publishes privately: an exact name, or a prefix ending in `*`
    (`@acme/*`, `acme-*`), compared as the registry compares names."""
    return _Names(ecosystem, patterns).match(normal_name(ecosystem, name))


def _url(ecosystem: str, name: str) -> str:
    name = normal_name("pypi", name) if ecosystem == "pypi" else name
    return DEPS_DEV_URL.format(system=SYSTEMS[ecosystem],
                               name=urllib.parse.quote(name, safe=""))


def check_registry(records: Iterable[DependencyRecord], options: dict, *,
                   skip: Iterable[tuple[str, str]] = (),
                   fetch: Callable[[str], int] | None = None) -> RegistryCheck:
    """Look each declared package up on deps.dev. `skip` holds (ecosystem, normalised name)
    pairs a manifest sends to another source; a name ending in `*` is a prefix (an npm scope,
    `@acme/*`)."""
    if options.get("offline", True) is not False:
        return RegistryCheck(False, [], None)
    if off := switched_off(options):
        return RegistryCheck(False, [], off)
    patterns = internal_patterns(options)
    if patterns is None:
        return RegistryCheck(False, [], "scanners.dependencies.internal_packages must be a "
                                        "list of package names")
    fetch = fetch or fetch_status
    skip = list(skip)
    skipped = {pair for pair in skip if not pair[1].endswith("*")}
    # built once per ecosystem, before any request and outside the deadline: each record
    # then costs a few set lookups, however many names and scopes are configured
    internal = {eco: _Names(eco, patterns) for eco in SYSTEMS}
    scoped = {eco: _Names(eco, [p for e, p in skip if e == eco and p.endswith("*")])
              for eco in SYSTEMS}
    # (record, the name looked up): an npm alias's own package, else the record's name
    todo: list[tuple[DependencyRecord, str]] = []
    seen: set[tuple[str, str]] = set()
    unsupported: set[str] = set()
    for rec in records:
        if not rec.direct:
            continue
        if rec.ecosystem not in SYSTEMS:
            unsupported.add(rec.ecosystem)
            continue
        name = registry_name(rec)
        if name is None:
            continue
        key = (rec.ecosystem, normal_name(rec.ecosystem, name))
        if (key in seen or key in skipped
                or internal[rec.ecosystem].match(key[1])
                or scoped[rec.ecosystem].match(key[1])):
            continue
        seen.add(key)
        todo.append((rec, name))
    missing: list[MissingPackage] = []
    deadline = time.monotonic() + MAX_SECONDS
    for rec, name in todo[:MAX_LOOKUPS]:
        if time.monotonic() >= deadline:
            return RegistryCheck(False, [], f"deps.dev lookups took over {MAX_SECONDS} seconds")
        try:
            status = fetch(_url(rec.ecosystem, name))
        except Exception as exc:  # any failure is "not checked", never a crash or a finding
            why = scrub_text(f"{type(exc).__name__}: {exc}")[:160]
            return RegistryCheck(False, [], f"deps.dev could not be reached ({why})")
        if status == 404:
            missing.append(MissingPackage(ecosystem=rec.ecosystem, name=name,
                                          manifest=rec.manifest))
        elif status != 200:
            return RegistryCheck(False, [], f"deps.dev answered HTTP {status}")
    notes = [f"{eco} not checked: {NOT_CHECKED.get(eco, 'deps.dev does not index it')}"
             for eco in sorted(unsupported)]
    if len(todo) > MAX_LOOKUPS:
        notes.append(f"{len(todo) - MAX_LOOKUPS} declared packages over the {MAX_LOOKUPS}-lookup "
                     f"limit not checked")
    return RegistryCheck(True, missing, "; ".join(notes) or None)
