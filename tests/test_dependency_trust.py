"""Dependency trust (UNVAR-134): dependencies that resolve outside the package registry, npm
packages that run install scripts, lockfile entries without an integrity hash (all offline),
and, online, declared packages deps.dev does not know.

Every fixture is written inline; no test touches the network: the deps.dev lookup is given a
stub, and the offline tests refuse every socket."""

from __future__ import annotations

import json
import re
import socket
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from unvarnish.analysis import provenance, registry
from unvarnish.analysis.languages import LOCKFILES, Classification
from unvarnish.artifacts import read_artifact
from unvarnish.phases.base import PhaseRunner, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.dependencies import RULES, DependenciesScanner
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.schemas.finding import Effort, Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import (
    Census,
    CensusTotals,
    Dependencies,
    DependencyRecord,
    FileRecord,
    Metrics,
    MissingPackage,
)
from unvarnish.schemas.scan import ScannerFindings

SECRET = "tok3n" + "Zq81"  # built from fragments: no tracked file holds a whole credential
SOURCES = "Dependencies from outside the package registry"
SCRIPTS = "npm packages that run install scripts"
INTEGRITY = "Lockfile entries without an integrity hash"
MISSING = "Declared package not found on the registry"


# --- helpers ------------------------------------------------------------------------------------

def _records(root: Path, files: dict[str, str]) -> list[FileRecord]:
    out = []
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        lock = Path(rel).name in LOCKFILES
        out.append(FileRecord(path=rel, bytes=path.stat().st_size, lines=text.count("\n"),
                              language=None, classification=Classification.config,
                              excluded=lock, exclusion_reason="lockfile" if lock else None))
    return out


def _ctx(root: Path, files: dict[str, str], deps: Dependencies | None = None,
         **options) -> ScanContext:
    census = Census(tool="t", totals=CensusTotals(), files=_records(root, files))
    return ScanContext(tool="t", source_root=root, census=census,
                       metrics=Metrics(tool="t", files=[]),
                       git=GitStats(tool="t", available=False),
                       dependencies=deps or Dependencies(tool="t", dependencies=[]),
                       options=options)


def _scan(root: Path, files: dict[str, str], deps: Dependencies | None = None, **options):
    scanner = DependenciesScanner()
    findings = scanner.run(_ctx(root, files, deps, **options))
    return {f.title: f for f in findings}, scanner.notes


def _line(text: str, needle: str) -> int:
    return next(n for n, ln in enumerate(text.splitlines(), start=1) if needle in ln)


def _where(finding) -> set[tuple[str, int | None]]:
    return {(e.path, e.line_start) for e in finding.evidence}


def _no_network(monkeypatch):
    def refuse(*a, **kw):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


# --- fixtures -----------------------------------------------------------------------------------

REQUIREMENTS = f"""\
# pinned from the registry: trusted
requests==2.31.0
--extra-index-url https://ci:{SECRET}@pypi.corp.example/simple
git+https://deploy:{SECRET}@git.corp.example/team/helpers.git#egg=helpers
pkg @ https://files.corp.example/pkg-1.0.tar.gz
-e git+ssh://git@github.com/acme/tooling.git#egg=tooling
-e ./local-lib
--index-url https://pypi.org/simple
"""

PACKAGE_JSON = json.dumps({
    "name": "app",
    "dependencies": {
        "lodash": "^4.17.0",
        "left-pad": f"git+https://bot:{SECRET}@git.corp.example/left-pad.git",
        "widgets": "acme/widgets#v2",
        "blob": "https://cdn.corp.example/blob-1.0.0.tgz",
        "local": "file:../local",
        "aliased": "npm:lodash@4.17.21",
    },
    "devDependencies": {"jest": "^29.0.0"},
}, indent=2)

NPMRC = f"""\
registry=https://npm.corp.example/
@acme:registry=https://npm.acme.example/
//npm.corp.example/:_authToken={SECRET}
"""

PYPROJECT = """\
[project]
name = "app"
dependencies = ["httpx==0.27.0", "tool @ git+https://github.com/acme/tool.git@v1"]

[tool.poetry.dependencies]
python = "^3.12"
internal = { version = "1.0", source = "corp" }
vendored = { git = "https://github.com/acme/vendored.git", rev = "abc1234" }
sibling = { path = "../sibling" }

[[tool.poetry.source]]
name = "corp"
url = "https://pypi.corp.example/simple"

[tool.uv.sources]
fromurl = { url = "https://files.corp.example/fromurl-1.0.whl" }
"""

CARGO_TOML = """\
[package]
name = "app"
version = "0.1.0"

[dependencies]
serde = "1.0"
private-crate = { git = "https://git.corp.example/crate.git" }
corp-crate = { version = "1.0", registry = "corp" }
"""


def _lock(packages: dict) -> str:
    return json.dumps({"name": "app", "lockfileVersion": 3, "requires": True,
                       "packages": packages}, indent=2)


NPM_LOCK = _lock({
    "": {"name": "app", "dependencies": {"esbuild": "^0.20.0", "lodash": "^4.17.0"}},
    "node_modules/esbuild": {"version": "0.20.2", "hasInstallScript": True,
                             "resolved": "https://registry.npmjs.org/esbuild/-/esbuild-0.20.2.tgz",
                             "integrity": "sha512-a"},
    "node_modules/lodash": {"version": "4.17.21",
                            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                            "integrity": "sha512-b"},
    "node_modules/fsevents": {"version": "2.3.3", "hasInstallScript": True,
                              "resolved": f"https://ci:{SECRET}@npm.corp.example/repo/fsevents/"
                                          "-/fsevents-2.3.3.tgz",
                              "integrity": "sha512-c"},
    "node_modules/core-js": {"version": "3.36.0", "hasInstallScript": True,
                             "resolved": f"https://ci:{SECRET}@npm.corp.example/repo/core-js/"
                                         "-/core-js-3.36.0.tgz"},
    "node_modules/from-git": {"version": "1.0.0",
                              "resolved": "git+ssh://git@github.com/acme/from-git.git#"
                                          "0123456789abcdef0123456789abcdef01234567"},
    "packages/local": {"version": "0.0.1"},
    "node_modules/local": {"resolved": "packages/local", "link": True},
})


# --- criterion 1: dependencies from outside the registry ----------------------------------------

def test_manifest_sources_are_listed_with_file_line_and_masked_credentials(tmp_path):
    files = {"requirements.txt": REQUIREMENTS, "package.json": PACKAGE_JSON, ".npmrc": NPMRC,
             "pyproject.toml": PYPROJECT, "Cargo.toml": CARGO_TOML}
    found, _ = _scan(tmp_path, files)
    f = found[SOURCES]
    assert f.severity == Severity.medium and "sources" in f.tags
    assert _where(f) == {
        ("requirements.txt", _line(REQUIREMENTS, "--extra-index-url")),
        ("requirements.txt", _line(REQUIREMENTS, "helpers.git")),
        ("requirements.txt", _line(REQUIREMENTS, "pkg @")),
        ("requirements.txt", _line(REQUIREMENTS, "tooling.git")),
        ("package.json", _line(PACKAGE_JSON, '"left-pad"')),
        ("package.json", _line(PACKAGE_JSON, '"widgets"')),
        ("package.json", _line(PACKAGE_JSON, '"blob"')),
        (".npmrc", 1), (".npmrc", 2),
        ("pyproject.toml", _line(PYPROJECT, "tool @")),
        ("pyproject.toml", _line(PYPROJECT, "internal =")),
        ("pyproject.toml", _line(PYPROJECT, "vendored =")),
        ("pyproject.toml", _line(PYPROJECT, 'url = "https://pypi.corp')),
        ("pyproject.toml", _line(PYPROJECT, "fromurl =")),
        ("Cargo.toml", _line(CARGO_TOML, "private-crate")),
        ("Cargo.toml", _line(CARGO_TOML, "corp-crate")),
    }
    text = f.model_dump_json()
    assert SECRET not in text and "_authToken" not in text
    notes = {(e.path, e.line_start): e.note for e in f.evidence}
    helpers = notes[("requirements.txt", _line(REQUIREMENTS, "helpers.git"))]
    assert "git" in helpers and "***@git.corp.example" in helpers
    assert "registry" in notes[(".npmrc", 1)]
    assert re.search(r"https://npm\.corp\.example\b", notes[(".npmrc", 1)])
    assert "@acme" in notes[(".npmrc", 2)]
    assert "URL" in notes[("package.json", _line(PACKAGE_JSON, '"blob"'))]


def test_default_registries_and_local_paths_are_not_sources(tmp_path):
    files = {
        "requirements.txt": "--index-url https://pypi.org/simple\nflask==3.0.0\n-e .\n",
        ".npmrc": "registry=https://registry.npmjs.org/\n",
        "package.json": json.dumps({"dependencies": {"a": "^1.0.0", "b": "file:../b",
                                                     "c": "workspace:*", "d": "latest"}}),
        "package-lock.json": _lock({
            "": {"name": "app", "dependencies": {"a": "^1.0.0"}},
            "node_modules/a": {"version": "1.0.0", "integrity": "sha512-x",
                               "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}),
    }
    found, _ = _scan(tmp_path, files)
    assert SOURCES not in found


def test_lockfile_sources_are_grouped_by_host_without_path_or_credentials(tmp_path):
    found, _ = _scan(tmp_path, {"package-lock.json": NPM_LOCK})
    f = found[SOURCES]
    rows = {e.note: e.line_start for e in f.evidence}
    corp = next(n for n in rows if "npm.corp.example" in n)
    assert "2 packages" in corp and "registry" in corp
    assert rows[corp] == _line(NPM_LOCK, '"node_modules/fsevents"')
    git = next(n for n in rows if re.search(r"\bgithub\.com\b", n))
    assert "1 package" in git and "git" in git
    text = f.model_dump_json()
    assert SECRET not in text and "/repo/" not in text and "acme/from-git" not in text


def test_yarn_pnpm_poetry_uv_and_cargo_lockfile_sources(tmp_path):
    files = {
        "yarn.lock": ('lodash@^4.17.0:\n  version "4.17.21"\n'
                      f'  resolved "https://ci:{SECRET}@npm.corp.example/lodash-4.17.21.tgz"\n'
                      '  integrity sha512-x\n'),
        "web/pnpm-lock.yaml": ("lockfileVersion: '6.0'\npackages:\n"
                               "  /blob@1.0.0:\n    resolution: {tarball: "
                               "https://cdn.corp.example/blob-1.0.0.tgz}\n"),
        "py/uv.lock": ('version = 1\n\n[[package]]\nname = "corp"\nversion = "1.0"\n'
                       'source = { registry = "https://pypi.corp.example/simple" }\n'
                       'sdist = { url = "https://pypi.corp.example/corp-1.0.tar.gz", '
                       'hash = "sha256:aa" }\n'),
        "po/poetry.lock": ('[[package]]\nname = "vendored"\nversion = "1.0"\n'
                           'files = []\n\n[package.source]\ntype = "git"\n'
                           f'url = "https://bot:{SECRET}@git.corp.example/vendored.git"\n'
                           'reference = "main"\nresolved_reference = "abc"\n'),
        "rs/Cargo.lock": ('version = 3\n\n[[package]]\nname = "private-crate"\n'
                          'version = "0.1.0"\n'
                          'source = "git+https://git.corp.example/crate.git#abc"\n'),
    }
    found, _ = _scan(tmp_path, files)
    paths = {e.path for e in found[SOURCES].evidence}
    assert paths == {"yarn.lock", "web/pnpm-lock.yaml", "py/uv.lock", "po/poetry.lock",
                     "rs/Cargo.lock"}
    assert SECRET not in found[SOURCES].model_dump_json()


# --- criterion 2: install scripts ---------------------------------------------------------------

def test_install_scripts_list_direct_packages_first_capped_by_max_evidence(tmp_path):
    packages = {"": {"name": "app", "dependencies": {"zeta": "^1.0.0"},
                     "devDependencies": {"alpha": "^1.0.0"}}}
    for name in ("aaa", "bbb", "ccc", "zeta", "alpha"):
        packages[f"node_modules/{name}"] = {"version": "1.0.0", "hasInstallScript": True,
                                            "integrity": "sha512-x"}
    packages["node_modules/quiet"] = {"version": "1.0.0", "integrity": "sha512-x"}
    lock = _lock(packages)
    found, _ = _scan(tmp_path, {"package-lock.json": lock}, max_evidence=3)
    f = found[SCRIPTS]
    assert f.severity == Severity.low
    assert [e.note.split(" ")[0] for e in f.evidence] == ["`alpha`", "`zeta`", "`aaa`"]
    assert "direct" in f.evidence[0].note and "transitive" in f.evidence[2].note
    assert f.evidence[0].line_start == _line(lock, '"node_modules/alpha"')
    assert "5 npm packages" in f.summary and "2 declared" in f.summary
    assert "first 3 of 5" in f.summary
    assert "quiet" not in f.model_dump_json()


def test_pnpm_requires_build_is_an_install_script(tmp_path):
    lock = ("lockfileVersion: '6.0'\n"
            "dependencies:\n  sharp:\n    specifier: ^0.33.0\n    version: 0.33.2\n"
            "packages:\n"
            "  /sharp@0.33.2:\n    resolution: {integrity: sha512-x}\n    requiresBuild: true\n"
            "  /color@4.2.3:\n    resolution: {integrity: sha512-y}\n")
    found, _ = _scan(tmp_path, {"pnpm-lock.yaml": lock})
    f = found[SCRIPTS]
    assert [e.note.split(" ")[0] for e in f.evidence] == ["`sharp`"]
    assert "direct" in f.evidence[0].note
    assert f.evidence[0].line_start == _line(lock, "/sharp@0.33.2:")


# --- criterion 3: integrity hashes --------------------------------------------------------------

def test_lockfile_entries_without_an_integrity_hash_are_counted(tmp_path):
    files = {
        "package-lock.json": NPM_LOCK,
        "yarn.lock": ('a@^1.0.0:\n  version "1.0.0"\n'
                      '  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"\n'
                      '  integrity sha512-x\n\n'
                      'b@^1.0.0:\n  version "1.0.0"\n'
                      '  resolved "https://registry.yarnpkg.com/b/-/b-1.0.0.tgz#'
                      '0123456789abcdef0123456789abcdef01234567"\n\n'
                      'c@^1.0.0:\n  version "1.0.0"\n'
                      '  resolved "https://registry.yarnpkg.com/c/-/c-1.0.0.tgz"\n'),
        "py/poetry.lock": ('[[package]]\nname = "hashed"\nversion = "1.0"\n'
                           'files = [{file = "hashed-1.0.tar.gz", hash = "sha256:aa"}]\n\n'
                           '[[package]]\nname = "bare"\nversion = "2.0"\nfiles = []\n'),
        "uv/uv.lock": ('version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n'
                       'source = { editable = "." }\n\n'
                       '[[package]]\nname = "nohash"\nversion = "1.0"\n'
                       'source = { registry = "https://pypi.org/simple" }\n'
                       'sdist = { url = "https://files.pythonhosted.org/nohash-1.0.tar.gz" }\n'),
        "rs/Cargo.lock": ('version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
                          '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
                          'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                          'checksum = "abc"\n\n'
                          '[[package]]\nname = "nosum"\nversion = "1.0.0"\n'
                          'source = "registry+https://github.com/rust-lang/crates.io-index"\n'),
    }
    found, _ = _scan(tmp_path, files)
    f = found[INTEGRITY]
    assert f.severity == Severity.low
    notes = {e.path: e.note for e in f.evidence}
    # package-lock: core-js and the git package have no integrity; the link is not counted
    assert notes["package-lock.json"].startswith("2 of 5 entries")
    assert "`core-js` `3.36.0`" in notes["package-lock.json"]
    assert (notes["yarn.lock"].startswith("1 of 3 entries")
            and "`c` `1.0.0`" in notes["yarn.lock"])
    assert (notes["py/poetry.lock"].startswith("1 of 2")
            and "`bare` `2.0`" in notes["py/poetry.lock"])
    assert notes["uv/uv.lock"].startswith("1 of 1") and "nohash" in notes["uv/uv.lock"]
    assert notes["rs/Cargo.lock"].startswith("1 of 2") and "nosum" in notes["rs/Cargo.lock"]
    assert "6 of 13" in f.summary and "5 lockfiles" in f.summary
    by_path = {e.path: e.line_start for e in f.evidence}
    assert by_path["package-lock.json"] == _line(NPM_LOCK, '"node_modules/core-js"')


BUN_LOCK = f"""\
{{
  "lockfileVersion": 1,
  "workspaces": {{
    "": {{
      "dependencies": {{
        "lodash": "^4.17.0",
      }},
    }},
  }},
  "packages": {{
    "forked": ["forked@github:org/forked#abc1234", {{}}, "org-forked-abc1234", "sha512-f"],

    "lib": ["lib@file:../lib", {{}}],

    "lodash": ["lodash@4.17.21", "", {{}}, "sha512-x"],

    "ms": ["ms@2.1.3", "", {{}}, ""],

    "private": ["private@git+https://u:{SECRET}@git.example/p.git#abc1234", {{}}, "abc1234"],

    "tar": ["tar@https://u:{SECRET}@files.example/t.tgz?token={SECRET}", {{}}, "sha512-t"],

    "ui": ["@acme/ui@1.2.3", "https://u:{SECRET}@npm.corp.example/a/", {{}}, "sha512-y"],

    "web": ["web@workspace:packages/web"],
  }}
}}
"""


def test_bun_lock_entries_have_lines_hashes_and_origins():
    entries = {e.name: e for e in provenance._bun_lock(BUN_LOCK)}
    assert set(entries) == {"forked", "lodash", "ms", "private", "tar", "@acme/ui"}
    for name, key in (("lodash", '"lodash": ['), ("@acme/ui", '"ui": ['), ("ms", '"ms": [')):
        assert entries[name].line == _line(BUN_LOCK, key)
    assert {n: e.source for n, e in entries.items() if e.source} == {
        "forked": ("vcs", "github"), "private": ("vcs", "git+https://git.example"),
        "tar": ("url", "https://files.example"),
        "@acme/ui": ("registry", "https://npm.corp.example")}
    assert {n for n, e in entries.items() if not e.hashed} == {"ms", "private"}
    assert {n for n, e in entries.items() if e.direct} == {"lodash"}


def test_bun_lock_findings_show_hosts_only(tmp_path):
    found, notes = _scan(tmp_path, {"bun.lock": BUN_LOCK})
    assert INTEGRITY in found
    assert any("npm.corp.example" in e.note for f in found.values() for e in f.evidence if e.note)
    assert _leaks(found, notes, SECRET) == []


@pytest.mark.parametrize("entry", [
    f"https://u:{SECRET}@files.example/t.tgz", f"git@host:u:{SECRET}@1.0.0",
    f"u:{SECRET}@1.0.0"])
def test_a_bun_lock_entry_that_is_a_bare_url_never_shows_its_password(tmp_path, entry):
    """Cut at the userinfo's "@", a URL's password would read as part of a package name."""
    lock = json.dumps({"lockfileVersion": 1, "packages": {"t": [entry, "", {}, ""]}})
    assert SECRET not in repr(provenance._bun_lock(lock))
    found, notes = _scan(tmp_path, {"bun.lock": lock})
    assert _leaks(found, notes, SECRET) == []


def test_npm_shrinkwrap_is_checked_as_a_package_lock(tmp_path):
    lock, _ = _scan(tmp_path, {"package-lock.json": NPM_LOCK})
    (tmp_path / "package-lock.json").unlink()
    shrinkwrap, _ = _scan(tmp_path, {"npm-shrinkwrap.json": NPM_LOCK})
    assert set(shrinkwrap) == set(lock) and SCRIPTS in shrinkwrap
    assert {line for f in shrinkwrap.values() for _, line in _where(f)} == {
        line for f in lock.values() for _, line in _where(f)}


def test_every_entry_hashed_gives_no_integrity_finding(tmp_path):
    lock = _lock({"": {"name": "app"},
                  "node_modules/a": {"version": "1.0.0", "integrity": "sha512-x"}})
    found, _ = _scan(tmp_path, {"package-lock.json": lock})
    assert INTEGRITY not in found and SCRIPTS not in found and SOURCES not in found


def test_an_unreadable_lockfile_is_skipped(tmp_path):
    found, _ = _scan(tmp_path, {"package-lock.json": "{not json", "yarn.lock": "x\n  y\n",
                                "poetry.lock": "[[package]]\nversion = 1\n"})
    assert found == {}


def test_the_offline_checks_make_no_network_call(tmp_path, monkeypatch):
    _no_network(monkeypatch)
    found, _ = _scan(tmp_path, {"requirements.txt": REQUIREMENTS, "package-lock.json": NPM_LOCK})
    assert {SOURCES, SCRIPTS, INTEGRITY} <= set(found)


# --- criterion 4: the registry check, online ----------------------------------------------------

def dep(eco: str, name: str, constraint: str | None = "==1.0",
        manifest: str = "requirements.txt", **kw) -> DependencyRecord:
    return DependencyRecord(ecosystem=eco, name=name, constraint=constraint, manifest=manifest,
                            **kw)


class FakeDepsDev:
    """deps.dev's GetPackage: 200 for a known package, 404 for one it does not know."""

    def __init__(self, unknown: set[str] = frozenset(), status: int | None = None,
                 error: Exception | None = None):
        self.unknown, self.status, self.error = set(unknown), status, error
        self.urls: list[str] = []

    def __call__(self, url: str) -> int:
        self.urls.append(url)
        if self.error is not None:
            raise self.error
        if self.status is not None:
            return self.status
        return 404 if url.rsplit("/", 1)[1] in self.unknown else 200


ONLINE = {"offline": False}


def test_check_registry_flags_only_what_deps_dev_does_not_know(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev(unknown={"reqeusts", "%40acme%2Fmade-up"})
    records = [dep("pypi", "requests"), dep("pypi", "reqeusts"),
               dep("npm", "@acme/made-up", "^1.0.0", "package.json"),
               dep("npm", "lodash", "^4.0.0", "package.json"),
               dep("pypi", "ms", None, "package-lock.json", direct=False)]  # transitive
    result = registry.check_registry(records, ONLINE, fetch=fake)
    assert result.checked and result.note is None
    assert result.missing == [MissingPackage(ecosystem="pypi", name="reqeusts",
                                             manifest="requirements.txt"),
                              MissingPackage(ecosystem="npm", name="@acme/made-up",
                                             manifest="package.json")]
    assert fake.urls[0] == "https://api.deps.dev/v3/systems/pypi/packages/requests"
    assert "https://api.deps.dev/v3/systems/npm/packages/%40acme%2Fmade-up" in fake.urls
    assert not any(u.endswith("/ms") for u in fake.urls)


def test_git_url_and_local_dependencies_are_not_looked_up(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev()
    records = [dep("pypi", "tool", "@ git+https://github.com/acme/tool.git"),
               dep("pypi", "pkg", "@ https://files.example/pkg-1.0.tar.gz"),
               dep("pypi", "sibling", "path:../sibling", "pyproject.toml"),
               dep("npm", "left-pad", "git+https://git.example/left-pad.git", "package.json"),
               dep("npm", "widgets", "acme/widgets#v2", "package.json"),
               dep("npm", "local", "file:../local", "package.json"),
               dep("cargo", "member", "workspace", "Cargo.toml"),
               dep("pypi", "internal", "1.0", "pyproject.toml")]
    registry.check_registry(records, ONLINE, fetch=fake,
                            skip={("pypi", "internal")})
    assert fake.urls == []


@pytest.mark.parametrize("fake", [
    FakeDepsDev(error=OSError("connection refused")),
    FakeDepsDev(error=TimeoutError("timed out")),
    FakeDepsDev(status=503),
    FakeDepsDev(status=429),
])
def test_a_network_failure_means_not_checked_never_a_finding(fake, monkeypatch, tmp_path):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    result = registry.check_registry([dep("pypi", "requests"), dep("pypi", "reqeusts")],
                                     ONLINE, fetch=fake)
    assert not result.checked and result.missing == [] and result.note
    assert "deps.dev" in result.note
    deps = Dependencies(tool="t", dependencies=[dep("pypi", "requests")],
                        registry_checked=result.checked, registry_note=result.note)
    found, notes = _scan(tmp_path, {"requirements.txt": "requests==1.0\n"}, deps, offline=False)
    assert MISSING not in found
    assert any(n.startswith("dependencies: registry check: not checked (deps.dev") for n in notes)


def test_check_registry_is_off_offline_disabled_or_by_environment(monkeypatch):
    fake = FakeDepsDev()
    records = [dep("pypi", "requests")]
    assert registry.check_registry(records, {}, fetch=fake) == (False, [], None)
    off = registry.check_registry(records, {"offline": False, "enabled": False}, fetch=fake)
    assert not off.checked and "disabled" in off.note
    monkeypatch.setenv(registry.DISABLE_ENV, "1")
    env = registry.check_registry(records, ONLINE, fetch=fake)
    assert not env.checked and registry.DISABLE_ENV in env.note
    assert fake.urls == []


def test_unsupported_ecosystems_are_named_in_the_note(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev()
    result = registry.check_registry(
        [dep("pypi", "requests"), dep("packagist", "acme/lib", "^1.0", "composer.json")],
        ONLINE, fetch=fake)
    assert result.checked and "packagist" in result.note
    assert len(fake.urls) == 1


def test_missing_package_is_a_high_finding_naming_the_ecosystem(tmp_path):
    reqs = "requests==2.31.0\nreqeusts==2.31.0\n"
    deps = Dependencies(tool="t", dependencies=[dep("pypi", "requests"), dep("pypi", "reqeusts")],
                        registry_checked=True,
                        registry_missing=[MissingPackage(ecosystem="pypi", name="reqeusts",
                                                         manifest="requirements.txt")])
    found, notes = _scan(tmp_path, {"requirements.txt": reqs}, deps, offline=False)
    f = found[MISSING]
    assert f.severity == Severity.high
    assert "PyPI" in f.summary and "`reqeusts`" in f.summary and "requests" not in \
        f.summary.replace("reqeusts", "")
    assert _where(f) == {("requirements.txt", 2)}
    assert "internal_packages" in f.remediation
    assert not any("registry check" in n for n in notes)


def test_inventory_runs_the_registry_check_online_only(engagement, tmp_path, monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "requirements.txt").write_text("requests==2.31.0\nreqeusts==2.31.0\n",
                                           encoding="utf-8")
    (pile / "app.py").write_text("print(1)\n", encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    fake = FakeDepsDev(unknown={"reqeusts"})
    monkeypatch.setattr(registry, "fetch_status", fake)

    ctx = build_context(engagement, "pile")
    offline_hash = InventoryPhase().inputs_hash(ctx)
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    assert fake.urls == []  # offline: no request
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    assert any(n.startswith("dependencies: registry check: not checked (offline mode)")
               for n in scan.notes)

    engagement.config.scanners["dependencies"]["offline"] = False
    ctx = build_context(engagement, "pile")
    assert InventoryPhase().inputs_hash(ctx) != offline_hash
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    deps = read_artifact(ctx.paths.dependencies, Dependencies).data
    assert deps.registry_checked
    assert [m.name for m in deps.registry_missing] == ["reqeusts"]
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    assert [f.title for f in scan.findings if f.title == MISSING] == [MISSING]


def test_an_offline_inventory_writes_no_registry_fields(engagement, tmp_path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile")
    InventoryPhase().run(ctx)
    raw = ctx.paths.dependencies.read_text(encoding="utf-8")
    assert "registry_" not in raw


# --- criterion 5: offline, "not checked" under "Not analysed" -----------------------------------

def test_offline_lists_the_registry_check_as_not_checked(tmp_path):
    deps = Dependencies(tool="t", dependencies=[dep("pypi", "requests")])
    _, notes = _scan(tmp_path, {"requirements.txt": "requests==1.0\n"}, deps)
    note = next(n for n in notes if n.startswith("dependencies: registry check:"))
    assert "not checked (offline mode)" in note
    assert "scanners.dependencies.offline: false" in note


def test_no_dependencies_no_registry_note(tmp_path):
    _, notes = _scan(tmp_path, {})
    assert not any("registry check" in n for n in notes)


# --- criterion 6: internal packages -------------------------------------------------------------

def test_internal_packages_are_neither_queried_nor_flagged(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev(unknown={"acme-billing", "%40acme%2Fui", "acme_auth", "made-up"})
    records = [dep("pypi", "acme-billing"), dep("pypi", "Acme_Auth"),
               dep("npm", "@acme/ui", "^1.0.0", "package.json"),
               dep("pypi", "made-up")]
    options = {"offline": False, "internal_packages": ["acme-billing", "@acme/*", "acme-auth"]}
    result = registry.check_registry(records, options, fetch=fake)
    assert fake.urls == ["https://api.deps.dev/v3/systems/pypi/packages/made-up"]
    assert [m.name for m in result.missing] == ["made-up"]


def test_internal_packages_must_be_a_list_of_names(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev()
    result = registry.check_registry([dep("pypi", "requests")],
                                     {"offline": False, "internal_packages": "acme-*"},
                                     fetch=fake)
    assert not result.checked and "internal_packages" in result.note and fake.urls == []


def test_internal_package_option_is_a_list_of_strings_in_the_configuration():
    from unvarnish.config import scanner_option_problems

    problems = scanner_option_problems({"dependencies": {"internal_packages": "acme-*"}})
    assert problems and problems[0][0] == "scanners.dependencies.internal_packages"


# --- criterion 7: rules, effort bands, scanners list, ignore_rules ------------------------------

NEW_RULES = ("sources", "install_scripts", "integrity", "registry")


def test_each_new_rule_has_an_effort_band_and_a_rule_entry():
    for rule in NEW_RULES:
        assert isinstance(EFFORT_RULES["dependencies"][rule][0], Effort)
        assert rule in RULES
    assert set(RULES) == set(EFFORT_RULES["dependencies"])


def test_findings_carry_their_rule_band(tmp_path):
    found, _ = _scan(tmp_path, {"requirements.txt": REQUIREMENTS, "package-lock.json": NPM_LOCK})
    for title, rule in ((SOURCES, "sources"), (SCRIPTS, "install_scripts"),
                        (INTEGRITY, "integrity")):
        assert found[title].effort == EFFORT_RULES["dependencies"][rule][0]
        assert f"dependencies.{rule}" in found[title].effort_note


def test_ignore_rules_turn_rules_off(tmp_path):
    found, _ = _scan(tmp_path, {"requirements.txt": REQUIREMENTS, "package-lock.json": NPM_LOCK},
                     ignore_rules=["sources", "integrity"])
    assert SCRIPTS in found and SOURCES not in found and INTEGRITY not in found


def test_an_unknown_ignored_rule_fails_the_scanner(tmp_path):
    with pytest.raises(ValueError, match="ignore_rules"):
        _scan(tmp_path, {}, ignore_rules=["no_such_rule"])


def test_scanners_list_shows_the_dependencies_rules(tmp_path, monkeypatch):
    from unvarnish.cli import app

    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    assert "dependencies rules" in r.output
    line = next(ln for ln in r.output.splitlines() if " dependencies " in ln)
    assert "internal_packages=[]" in line and "ignore_rules=[]" in line
    for rule in RULES.values():
        row = next(ln for ln in r.output.splitlines() if f" {rule.id} " in ln
                   and rule.family in ln)
        assert str(EFFORT_RULES["dependencies"][rule.id][0]) in row


# --- linear-time matchers -----------------------------------------------------------------------

@pytest.mark.parametrize(("name", "text"), [
    ("requirements.txt", "a @ " + "@" * 200_000 + "\n"),
    ("requirements.txt", "--index-url " + "a" * 200_000 + "\n"),
    ("requirements.txt", "#" + " #" * 100_000 + "\n"),
    ("requirements.txt", "x\\\n" * 50_000),
    (".npmrc", "=" * 200_000 + "\n" + ":registry" * 20_000 + "\n"),
    ("package.json", json.dumps({"dependencies": {"a" * 1000: "/" * 200_000}})),
])
def test_source_readers_are_linear_on_adversarial_input(tmp_path, name, text):
    start = time.perf_counter()
    _scan(tmp_path, {name: text})
    assert time.perf_counter() - start < 2.0


def test_declaration_line_is_linear_when_every_start_fails_late():
    text = ("a" * 200_000 + "\n") * 5
    start = time.perf_counter()
    assert provenance.declaration_line(text, "a" * 300 + "b") is None
    assert provenance.declaration_line(text + "-aab\n", "aab") is None
    assert time.perf_counter() - start < 2.0


def test_declaration_line_finds_the_name_as_a_whole_word():
    text = 'flask-login==0.6\nflask==3.0\n  "flask": "1"\n'
    assert provenance.declaration_line(text, "flask") == 2
    assert provenance.declaration_line('"@acme/ui": "1"\n', "@acme/ui") == 1
    assert provenance.declaration_line("nothing\n", "flask") is None


def test_scanner_text_version_is_bumped_for_the_trust_findings():
    from unvarnish.phases.scan import SCANNER_TEXT_VERSION

    assert SCANNER_TEXT_VERSION == "2027-01-01.1"


# --- the other readers ---------------------------------------------------------------------------

def test_registry_settings_in_pip_conf_and_yarnrc(tmp_path):
    files = {"pip.conf": ("[global]\nindex-url = https://pypi.corp.example/simple\n"
                          "timeout = 60\n"),
             "pip.ini": "[global]\nextra-index-url: https://pypi.org/simple\n",
             ".yarnrc.yml": 'npmRegistryServer: "https://npm.corp.example"\nnodeLinker: pnp\n'}
    found, _ = _scan(tmp_path, files)
    assert _where(found[SOURCES]) == {("pip.conf", 2), (".yarnrc.yml", 1)}


def test_package_lock_v1_yarn_berry_and_pnpm_git_entries(tmp_path):
    v1 = json.dumps({"name": "app", "lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "integrity": "sha512-x",
              "dependencies": {"b": {"version": "2.0.0"}}},
        "priv": {"version": f"git+https://u:{SECRET}@git.corp.example/p.git#abc1234"},
        "local": {"version": "file:../local"},
        "bundled": {"version": "1.0.0", "bundled": True}}}, indent=2)
    berry = ('__metadata:\n  version: 8\n\n'
             '"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n\n'
             '"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n'
             '  checksum: 10c0/abc\n\n'
             '"blob@https://cdn.corp.example/blob.tgz":\n  version: 1.0.0\n'
             '  resolution: "blob@https://cdn.corp.example/blob.tgz"\n')
    pnpm = ("lockfileVersion: '9.0'\npackages:\n"
            "  gitdep@https://codeload.github.com/acme/gitdep/tar.gz/abc:\n"
            "    resolution: {type: git, repo: 'https://github.com/acme/gitdep.git', "
            "commit: abc}\n"
            "  local@file:../local:\n    resolution: {directory: ../local, type: directory}\n")
    found, _ = _scan(tmp_path, {"a/package-lock.json": v1, "b/yarn.lock": berry,
                                "c/pnpm-lock.yaml": pnpm})
    notes = {e.path: e.note for e in found[INTEGRITY].evidence}
    assert notes["a/package-lock.json"].startswith("2 of 3 entries")  # b and priv
    assert notes["b/yarn.lock"].startswith("1 of 2 entries")  # blob
    assert notes["c/pnpm-lock.yaml"].startswith("1 of 1 entry")
    sources = {(e.path, e.note) for e in found[SOURCES].evidence}
    assert ("a/package-lock.json", "1 package from git or another version-control repository: "
            "`git+https://git.corp.example`") in sources
    assert ("b/yarn.lock", "1 package from a URL: `https://cdn.corp.example`") in sources
    assert ("c/pnpm-lock.yaml", "1 package from git or another version-control repository: "
            "`https://github.com`") in sources
    assert SECRET not in found[SOURCES].model_dump_json()


def test_cargo_lock_v1_checksums_and_poetry_metadata_files(tmp_path):
    cargo = ('[[package]]\nname = "serde"\nversion = "1.0.0"\n'
             'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
             '[[package]]\nname = "corp"\nversion = "0.1.0"\n'
             'source = "sparse+https://crates.corp.example/index/"\n\n'
             '[metadata]\n"checksum serde 1.0.0 (registry+https://github.com/rust-lang/'
             'crates.io-index)" = "abc"\n')
    poetry = ('[[package]]\nname = "old"\nversion = "1.0"\n\n'
              '[[package]]\nname = "mirrored"\nversion = "2.0"\n'
              'files = [{file = "m.whl", hash = "sha256:aa"}]\n\n'
              '[package.source]\ntype = "legacy"\nurl = "https://pypi.corp.example/simple"\n'
              'reference = "corp"\n\n'
              '[metadata.files]\nold = [{file = "old.tar.gz", hash = "sha256:bb"}]\n')
    found, _ = _scan(tmp_path, {"Cargo.lock": cargo, "py/poetry.lock": poetry})
    notes = {e.path: e.note for e in found[INTEGRITY].evidence}
    assert set(notes) == {"Cargo.lock"} and notes["Cargo.lock"].startswith("1 of 2")
    sources = {(e.path, e.note) for e in found[SOURCES].evidence}
    assert ("Cargo.lock", "1 package from a registry other than the default: "
            "`https://crates.corp.example`") in sources
    assert ("py/poetry.lock", "1 package from a registry other than the default: "
            "`https://pypi.corp.example`") in sources


def test_unreadable_and_oversized_manifests_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(provenance, "MAX_FILE_BYTES", 100)
    found, _ = _scan(tmp_path, {"package.json": "{not json", "pyproject.toml": "[[x",
                                "requirements.txt": "git+https://git.example/a.git\n" * 10})
    assert found == {}


# --- the deps.dev request -----------------------------------------------------------------------

def test_fetch_status_returns_the_http_status(monkeypatch):
    import io
    import urllib.error
    import urllib.request

    seen = []

    class Resp(io.BytesIO):
        status = 200

    def ok(req, timeout):
        seen.append((req.full_url, req.get_header("User-agent"), timeout))
        return Resp(b"{}")

    monkeypatch.setattr(urllib.request, "urlopen", ok)
    assert registry.fetch_status("https://api.deps.dev/v3/systems/pypi/packages/x") == 200
    assert seen[0][1].startswith("unvarnish/") and seen[0][2] == registry.TIMEOUT

    def missing(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", missing)
    assert registry.fetch_status("https://api.deps.dev/v3/systems/pypi/packages/x") == 404


def test_lookups_stop_at_the_limit_with_a_note(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    monkeypatch.setattr(registry, "MAX_LOOKUPS", 2)
    fake = FakeDepsDev()
    result = registry.check_registry([dep("pypi", f"p{i}") for i in range(5)], ONLINE,
                                     fetch=fake)
    assert result.checked and len(fake.urls) == 2 and "3 declared packages" in result.note


def test_a_registry_note_shows_when_checked(tmp_path):
    deps = Dependencies(tool="t", dependencies=[dep("pypi", "requests")], registry_checked=True,
                        registry_note="packagist not checked: deps.dev does not index it")
    _, notes = _scan(tmp_path, {}, deps, offline=False)
    assert "dependencies: registry check: packagist not checked: deps.dev does not index it" \
        in notes


def test_a_maven_package_is_found_by_its_artifact_line(tmp_path):
    pom = ("<project><dependencies>\n<dependency>\n<groupId>com.acme</groupId>\n"
           "<artifactId>made-up</artifactId>\n</dependency>\n</dependencies></project>\n")
    deps = Dependencies(tool="t", dependencies=[dep("maven", "com.acme:made-up", None, "pom.xml")],
                        registry_checked=True,
                        registry_missing=[MissingPackage(ecosystem="maven",
                                                         name="com.acme:made-up",
                                                         manifest="pom.xml")])
    found, _ = _scan(tmp_path, {"pom.xml": pom}, deps, offline=False)
    assert _where(found[MISSING]) == {("pom.xml", 4)}
    assert "Maven Central" in found[MISSING].summary


def test_inventory_hash_ignores_scanner_only_options(ingested):
    eng, tool = ingested
    ctx = build_context(eng, tool)
    before = InventoryPhase().inputs_hash(ctx)
    options = eng.config.scanners["dependencies"]
    options.update(ignore_rules=["integrity"], max_evidence=5, internal_packages=[])
    assert InventoryPhase().inputs_hash(ctx) == before
    options["internal_packages"] = ["acme-*"]
    assert InventoryPhase().inputs_hash(ctx) != before


def test_more_manifest_shapes(tmp_path):
    pyproject = """\
[project]
name = "app"
dependencies = [1]
[project.optional-dependencies]
extra = ["opt @ https://files.corp.example/opt.whl"]
[dependency-groups]
dev = ["grp @ git+https://github.com/acme/grp.git", {include-group = "x"}]
[tool.poetry.group.test.dependencies]
multi = [{ git = "https://github.com/acme/multi.git", markers = "x" }, { version = "1" }]
"""
    cargo = ('[dependencies]\n'
             'idx = { version = "1", registry-index = "https://crates.corp.example/" }\n')
    files = {"pyproject.toml": pyproject, "Cargo.toml": cargo,
             "requirements-dev.txt": "-e\n--find-links ./wheels\n-r other.txt\n",
             "web/package.json": "[1, 2]",
             "yarn.lock": ('local@file:../local:\n  version "1.0.0"\n\n'
                           'a@^1:\n  version "1.0.0"\n  integrity sha512-x\n')}
    found, _ = _scan(tmp_path, files)
    assert _where(found[SOURCES]) == {
        ("pyproject.toml", _line(pyproject, "opt @")),
        ("pyproject.toml", _line(pyproject, "grp @")),
        ("pyproject.toml", _line(pyproject, "multi =")), ("Cargo.toml", 2)}
    assert INTEGRITY not in found


@pytest.mark.parametrize("text", ["  indented first:\n", 'a@^1:\n  resolved "x"\n'])
def test_a_malformed_yarn_lock_is_skipped(tmp_path, text):
    found, _ = _scan(tmp_path, {"yarn.lock": text})
    assert found == {}


def test_spec_helpers():
    assert provenance.origin("no scheme") is None
    assert provenance._origin_text("git@github.com:acme/x.git") == "github.com"
    assert provenance._origin_text("github:acme/x") == "github"
    assert provenance.declaration_line("flask\n", "") is None
    assert provenance.spec_kind("https://github.com/a/b.git#v1") == "vcs"
    assert provenance.from_registry(dep("pypi", "x", "@ file:///tmp/x")) is False
    assert provenance.from_registry(dep("pypi", "x", None)) is True


# --- review fixes -------------------------------------------------------------------------------

def test_urls_of_every_scheme_drop_query_fragment_and_token_like_path(tmp_path):
    token = "ghp_" + "aB3dE5fG7hJ9" + "kL1mN2pQ4rS6"  # token-like: long, high entropy
    files = {
        "requirements.txt": (f"git+ssh://git.corp.example/o/r.git?token={SECRET}#egg=bar\n"
                             f"git+ssh://git@git.corp.example/{token}/r.git#egg=baz\n"
                             f"svn+svn://svn.corp.example/repo?auth={SECRET}#egg=qux\n"),
        "package.json": json.dumps({"dependencies": {
            "c": f"git+ssh://git@github.com/o/c.git#{SECRET}",
            "d": f"git://git.corp.example/d.git?private_token={SECRET}"}}, indent=2),
        "Cargo.toml": ("[dependencies]\n"
                       f'z = {{ git = "ssh://git.corp.example/z?token={SECRET}" }}\n'),
    }
    found, _ = _scan(tmp_path, files)
    f = found[SOURCES]
    assert len(f.evidence) == 6
    text = f.model_dump_json()
    assert SECRET not in text and token not in text
    assert any("git+ssh://git.corp.example/o/r.git" in e.note for e in f.evidence)


def test_a_lockfile_version_that_is_a_url_never_shows_its_credentials(tmp_path):
    v1 = json.dumps({"name": "app", "lockfileVersion": 1, "dependencies": {
        "a": {"version": f"git+https://ci:{SECRET}@git.corp.example/a.git#"
                         "0123456789abcdef0123456789abcdef01234567"},
        "b": {"version": f"https://ci:{SECRET}@cdn.corp.example/b.tgz?sig={SECRET}"},
    }}, indent=2)
    v3 = _lock({
        "": {"name": "app", "dependencies": {"c": "x"}},
        "node_modules/c": {"version": f"https://ci:{SECRET}@cdn.corp.example/c.tgz",
                           "hasInstallScript": True,
                           "resolved": f"https://ci:{SECRET}@cdn.corp.example/c.tgz"},
    })
    found, _ = _scan(tmp_path, {"package-lock.json": v1, "web/package-lock.json": v3})
    assert INTEGRITY in found and SCRIPTS in found
    for f in found.values():
        assert SECRET not in f.model_dump_json()


def _timed(fn, *args) -> float:
    start = time.perf_counter()
    fn(*args)
    return time.perf_counter() - start


def test_large_lockfiles_and_manifests_are_read_in_linear_time():
    n = 6000
    pnpm = ["lockfileVersion: '9.0'", "", "packages:", ""]
    for i in range(n):
        pnpm += [f"  pkg{i}@1.0.{i}:", "    resolution: {integrity: sha512-x}", ""]
    berry = ["__metadata:", "  version: 6", ""]
    for i in range(n):
        berry += [f'"pkg{i}@npm:^1.0.0":', f"  version: 1.0.{i}",
                  f'  resolution: "pkg{i}@npm:1.0.{i}"', "  checksum: abc", ""]
    toml_lock = "\n".join(f'[[package]]\nname="p{i}"\nversion="1.0"\n' for i in range(n))
    reqs = ",\n".join(f'"p{i} @ git+https://h.example/o/p{i}.git"' for i in range(n))
    cargo = "[dependencies]\n" + "\n".join(f'c{i} = {{ git = "https://h.example/c{i}" }}'
                                           for i in range(n))
    pkg = json.dumps({"dependencies": {f"d{i}": f"git+https://h.example/o/d{i}.git"
                                       for i in range(n)}}, indent=2)
    pnpm_text = "\n".join(pnpm)
    bun = ('{"lockfileVersion": 1,\n"packages": {\n' + "\n\n".join(
        f'    "pkg{i}": ["pkg{i}@1.0.{i}", "", {{}}, "sha512-x"],' for i in range(n)) + "\n}}\n")
    assert _timed(provenance._bun_lock, bun) < 2.0
    parse = _timed(lockfiles_parse_pnpm, pnpm_text)
    assert _timed(provenance._pnpm_lock, pnpm_text) < 3 * parse + 1.0
    assert _timed(provenance._yarn_lock, "\n".join(berry)) < 3.0
    assert _timed(provenance._poetry_lock, toml_lock) < 2.0
    assert _timed(provenance._uv_lock, toml_lock) < 2.0
    assert _timed(provenance._cargo_lock, toml_lock.replace("version", "source = \"git+"
                                                            "https://h.example/x\"\nversion")) < 2.0
    assert _timed(provenance._pyproject, "pyproject.toml",
                  f"[project]\nname = 'x'\ndependencies = [\n{reqs}\n]\n") < 2.0
    assert _timed(provenance._cargo_toml, "Cargo.toml", cargo) < 2.0
    assert _timed(provenance._package_json, "package.json", pkg) < 2.0


def lockfiles_parse_pnpm(text: str) -> None:
    from unvarnish.analysis import lockfiles

    lockfiles.parse_pnpm_lock(text)


def test_lines_are_still_found_for_dotted_and_quoted_keys():
    cargo = ('[dependencies]\nserde = "1"\n"quoted" = { git = "https://h.example/q" }\n\n'
             '[dependencies.dotted]\ngit = "https://h.example/d"\n')
    hits = {h.name: h.line for h in provenance._cargo_toml("Cargo.toml", cargo)}
    assert hits == {"quoted": 3, "dotted": 5}
    pnpm = ("lockfileVersion: '6.0'\n\npackages:\n\n  '/@scope/a@1.0.0':\n"
            "    resolution: {integrity: sha512-x}\n\n  /b@2.0.0:\n    resolution: {}\n")
    assert [(e.name, e.line) for e in provenance._pnpm_lock(pnpm)] == [("@scope/a", 5),
                                                                        ("b", 8)]


def test_ignoring_the_registry_rule_sends_no_request(ingested, monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev()
    result = registry.check_registry([dep("pypi", "requests")],
                                     {"offline": False, "ignore_rules": ["registry"]},
                                     fetch=fake)
    assert fake.urls == [] and not result.checked and "ignore_rules" in result.note
    eng, tool = ingested
    options = eng.config.scanners["dependencies"]
    options["offline"] = False
    ctx = build_context(eng, tool)
    before = InventoryPhase().inputs_hash(ctx)
    options["ignore_rules"] = ["integrity"]
    assert InventoryPhase().inputs_hash(ctx) == before
    options["ignore_rules"] = ["registry"]
    assert InventoryPhase().inputs_hash(ctx) != before


def test_a_scope_npmrc_sends_to_another_registry_is_not_looked_up(tmp_path, monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    files = {".npmrc": "@acme:registry=https://npm.acme.example/\n",
             "package.json": json.dumps({"dependencies": {"@acme/ui": "^1.0.0",
                                                          "left-pad": "^1.0.0"}})}
    records = _records(tmp_path, files)
    skip = provenance.source_names(provenance.manifest_sources(tmp_path, records))
    fake = FakeDepsDev()
    registry.check_registry([dep("npm", "@acme/ui", "^1.0.0", "package.json"),
                             dep("npm", "@Acme/Forms", "^1.0.0", "package.json"),
                             dep("npm", "left-pad", "^1.0.0", "package.json")],
                            ONLINE, skip=skip, fetch=fake)
    assert fake.urls == ["https://api.deps.dev/v3/systems/npm/packages/left-pad"]


def test_any_error_or_a_slow_network_means_not_checked(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    records = [dep("pypi", "requests"), dep("pypi", "reqeusts")]
    result = registry.check_registry(records, ONLINE,
                                     fetch=FakeDepsDev(error=RuntimeError("boom")))
    assert not result.checked and result.missing == [] and "deps.dev" in result.note
    monkeypatch.setattr(registry, "MAX_SECONDS", 0)
    fake = FakeDepsDev(unknown={"reqeusts"})
    result = registry.check_registry(records, ONLINE, fetch=fake)
    assert not result.checked and result.missing == [] and "seconds" in result.note


def test_a_minified_package_json_still_cites_its_line(tmp_path):
    text = json.dumps({"dependencies": {"a": "git+https://h.example/o/a.git"}})
    assert [h.line for h in provenance._package_json("package.json", text)] == [1]


def test_a_long_minified_line_of_quoted_strings_is_read_in_linear_time():
    text = json.dumps({"dependencies": {f"d{i}": "^1.0.0" for i in range(200_000)}
                       | {"z": "git+https://h.example/o/z.git"}})
    assert provenance._quoted('a "b" \'c\' "d') == ["b", "c"]
    assert _timed(provenance._package_json, "package.json", text) < 4.0  # quadratic: ~11s


# --- QC fixes: credentials in scheme-less git specs, and a linear registry check ---------------

# a password with a raw "/", "?" or "#": each part on its own is a secret
PART_A, PART_B = "s3cr" + "3tXq", "PASS" + "w0rdZ"


def _leaks(found: dict, notes: list[str], *secrets: str) -> list[str]:
    """Every secret that shows in a finding, a note, the SARIF or the CSV export."""
    from unvarnish.export.findings_data import csv_text, sarif_documents

    findings = list(found.values())
    texts = [f.model_dump_json() for f in findings] + notes
    texts += [json.dumps(sarif_documents("t", findings)), csv_text(findings)]
    return [s for s in secrets if any(s in t for t in texts)]


def test_scheme_less_git_specs_never_show_their_credentials(tmp_path):
    pkg = json.dumps({"dependencies": {
        "a": f"github:user:{SECRET}@org/repo",
        "b": f"bitbucket:u:{SECRET}@org/repo#main",
        "c": f"gitlab:u:{SECRET}@o/r",
        "d": f"gist:u:{SECRET}@11081aaa",
        "e": f"github:u:{PART_A}/{PART_B}@org/e",
        "f": f"gitlab:u:{PART_A}#{PART_B}@o/f",
        "g": f"github:{SECRET}@org/g",
        "h": "git@github.com:org/h.git",
    }}, indent=2)
    found, notes = _scan(tmp_path, {"package.json": pkg})
    assert _leaks(found, notes, SECRET, PART_A, PART_B) == []
    shown = {e.note for e in found[SOURCES].evidence}
    assert ("`a`: from git or another version-control repository: `github:***@org/repo`"
            in shown)
    assert any("bitbucket:***@org/repo#main" in n for n in shown)
    assert any("git@github.com:org/h.git" in n for n in shown)  # a fixed user, no secret
    assert provenance.shown("gitlab:u:p@o/r") == "gitlab:***@o/r"
    assert provenance.shown("git:u:p@h.example:o/r") == "git:***@h.example:o/r"


def test_lockfile_versions_and_origins_never_show_part_of_a_password(tmp_path):
    v1 = json.dumps({"name": "app", "lockfileVersion": 1, "dependencies": {
        "a": {"version": f"github:user:{SECRET}@org/a#0123456789abcdef0123456789abcdef01234567"},
        "b": {"version": f"bitbucket:u:{PART_A}/{PART_B}@org/b#main"},
    }}, indent=2)
    v3 = _lock({
        "": {"name": "app", "dependencies": {"c": "x", "d": "x", "e": "x"}},
        "node_modules/c": {"version": f"gitlab:u:{SECRET}@o/c"},
        "node_modules/d": {"version": "1.0.0",
                           "resolved": f"https://u:{PART_A}/{PART_B}@npm.corp.example/d/-/d.tgz"},
        "node_modules/e": {"version": "1.0.0",
                           "resolved": f"https://u:{PART_A}?{PART_B}@cdn.corp.example/e.tgz"},
    })
    yarn = (f'"https://user:{SECRET}@cdn.corp.example/x.tgz":\n  version "1.0.0"\n\n'
            f'"github:u:{PART_A}/{PART_B}@org/y":\n  version "2.0.0"\n')
    found, notes = _scan(tmp_path, {"package-lock.json": v1, "web/package-lock.json": v3,
                                    "yarn.lock": yarn})
    assert INTEGRITY in found and SOURCES in found
    assert _leaks(found, notes, SECRET, PART_A, PART_B) == []
    rows = {e.note for e in found[SOURCES].evidence}
    assert any(re.search(r"https://npm\.corp\.example\b", n) for n in rows)
    assert any(re.search(r"https://cdn\.corp\.example\b", n) for n in rows)


def test_origin_and_yarn_names_take_a_password_with_a_raw_slash_whole():
    from unvarnish.analysis import lockfiles

    assert provenance.origin(f"https://u:{PART_A}/{PART_B}@h.example/x") == ("https",
                                                                             "h.example")
    assert provenance.origin(f"https://u:{PART_A}#{PART_B}@h.example/x") == ("https",
                                                                             "h.example")
    assert provenance._origin_text(f"git+https://u:{PART_A}/{PART_B}@h.example/x") == \
        "git+https://h.example"
    assert provenance._origin_text(f"u:{PART_A}/{PART_B}@h.example:o/r") == "h.example"
    assert provenance._origin_text(f"github:u:{SECRET}@o/r") == "github"
    bare = f"https://user:{SECRET}@cdn.corp.example/x.tgz"
    assert lockfiles._spec_name(bare) == bare  # whole, for the caller to mask, never cut
    assert lockfiles._spec_name("@scope/ui@^1.2") == "@scope/ui"
    assert lockfiles._spec_name("x@npm:real@^1") == "real"
    yarn = (f'"{bare}":\n  version "1.0.0"\n\n'
            f'"github:u:{SECRET}@org/y":\n  version "2.0.0"\n\nok@^1:\n  version "1.0.0"\n')
    locked = lockfiles.parse_yarn_lock(yarn)
    assert [e.name for e in locked] == ["ok"]
    assert not any(SECRET in repr(e) for e in locked)


def test_internal_prefixes_and_npm_scopes_keep_their_meaning(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev()
    records = [dep("pypi", "Acme_Tools"), dep("pypi", "acme"), dep("pypi", "requests"),
               dep("npm", "@Corp/ui", "^1", "package.json"),
               dep("npm", "@corpx/ui", "^1", "package.json"),
               dep("npm", "corp-widgets", "^1", "package.json"),
               dep("npm", "@other/x", "^1", "package.json")]
    registry.check_registry(records, {"offline": False, "internal_packages": ["acme.*"]},
                            skip={("npm", "@corp/*"), ("npm", "corp-*")}, fetch=fake)
    assert [u.rsplit("/", 1)[1] for u in fake.urls] == ["acme", "requests", "%40corpx%2Fui",
                                                       "%40other%2Fx"]
    fake = FakeDepsDev()
    registry.check_registry(records, {"offline": False, "internal_packages": ["*"]},
                            fetch=fake)
    assert fake.urls == []


def test_the_registry_check_is_linear_in_records_and_scopes(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    n = 20_000
    records = [dep("npm", f"@team{i}/pkg{i}", "^1", "package.json") for i in range(n)]
    skip = {("npm", f"@scope{i}/*") for i in range(n)} | {("npm", f"exact{i}")
                                                           for i in range(n)}
    options = {"offline": False,
               "internal_packages": [f"@int{i}/*" for i in range(n)]
               + [f"int-{i}-*" for i in range(n)] + [f"name{i}" for i in range(n)]}
    fake = FakeDepsDev()
    took = _timed(lambda: registry.check_registry(records, options, skip=skip, fetch=fake))
    assert len(fake.urls) == registry.MAX_LOOKUPS
    assert took < 3.0  # quadratic: minutes


def test_a_scheme_less_git_constraint_is_masked_in_the_records_and_unpinned(tmp_path):
    from unvarnish.analysis import lockfiles
    from unvarnish.analysis.dependencies import parse_manifests

    pkg = json.dumps({"dependencies": {"a": f"github:u:{PART_A}/{PART_B}@org/a",
                                       "b": f"gitlab:{SECRET}@o/b"}}, indent=2)
    deps, _, failures = parse_manifests(tmp_path, _records(tmp_path, {"package.json": pkg}))
    assert failures == []
    assert sorted(d.constraint for d in deps) == ["github:***@org/a", "gitlab:***@o/b"]
    found, notes = _scan(tmp_path, {"package.json": pkg},
                         Dependencies(tool="t", dependencies=[d.model_copy(
                             update={"direct": True}) for d in deps]))
    assert any(e.note.startswith("unpinned:") for f in found.values() for e in f.evidence)
    assert _leaks(found, notes, SECRET, PART_A, PART_B) == []
    locked = lockfiles._entry("c", f"bitbucket:u:{SECRET}@org/c#main")
    assert locked is not None and locked.constraint == "bitbucket:***@org/c#main"


# --- second QC fixes: pnpm v9 URL and git keys, npm aliases, scp-style specs --------------------

# a password with a raw "_" or "(", which pnpm's peer-suffix stripping would cut at
PART_C, PART_D = "Uv9w" + "Xy7z", "Kq2r" + "Mn4p"


def _pnpm_v9(with_name: bool) -> str:
    """A pnpm v9 lockfile whose keys are URL and git specs carrying credentials."""
    keys = [
        (f"blob@https://ci:{SECRET}@cdn.corp.example/blob-1.0.0.tgz", "blob",
         f"{{tarball: 'https://ci:{SECRET}@cdn.corp.example/blob-1.0.0.tgz'}}", True),
        (f"under@https://ci:{PART_C}_{PART_D}@cdn.corp.example/under-1.0.0.tgz", "under",
         f"{{tarball: 'https://ci:{PART_C}_{PART_D}@cdn.corp.example/under-1.0.0.tgz'}}",
         False),
        (f"paren@https://ci:{PART_C}({PART_D}@cdn.corp.example/paren-1.0.0.tgz(react@18.2.0)",
         "paren", f"{{tarball: 'https://ci:{PART_C}({PART_D}@cdn.corp.example/p.tgz'}}", False),
        (f"gitssh@git+ssh://u:{SECRET}@git.corp.example/o/gitssh.git#0123abc", "gitssh",
         f"{{type: git, repo: 'ssh://u:{SECRET}@git.corp.example/o/gitssh.git', "
         "commit: 0123abc}", True),
        (f"gitplain@git://u:{PART_A}/{PART_B}@git.corp.example/o/gitplain.git#0123abc",
         "gitplain", "{type: git, repo: 'git://git.corp.example/o/gitplain.git', "
         "commit: 0123abc}", False),
        (f"gh@github:u:{SECRET}@org/gh#0123abc", "gh",
         "{type: git, repo: 'https://github.com/org/gh.git', commit: 0123abc}", True),
        (f"@scope/scoped@https://ci:{SECRET}@cdn.corp.example/scoped-2.0.0.tgz",
         "@scope/scoped", f"{{tarball: 'https://ci:{SECRET}@cdn.corp.example/s.tgz'}}", False),
    ]
    lines = ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:"]
    for key, name, _, _ in keys:
        lines += [f"      '{name}':", "        specifier: x",
                  f"        version: '{key.partition(name + '@')[2]}'"]
    lines += ["", "packages:", ""]
    for key, name, resolution, build in keys:
        lines.append(f"  '{key}':")
        lines.append(f"    resolution: {resolution}")
        if with_name:
            lines += [f"    name: '{name}'", "    version: 1.0.0"]
        if build:
            lines.append("    requiresBuild: true")
        lines.append("")
    return "\n".join(lines)


@pytest.mark.parametrize("with_name", [False, True])
def test_pnpm_v9_url_and_git_keys_never_show_their_credentials(tmp_path, with_name):
    from unvarnish.analysis import lockfiles

    text = _pnpm_v9(with_name)
    found, notes = _scan(tmp_path, {"pnpm-lock.yaml": text})
    assert {SOURCES, SCRIPTS, INTEGRITY} <= set(found)
    secrets = (SECRET, PART_A, PART_B, PART_C, PART_D)
    assert _leaks(found, notes, *secrets) == []
    scripts = {e.note.split(" ")[0] for e in found[SCRIPTS].evidence}
    assert scripts == {"`blob`", "`gitssh`", "`gh`"}
    entries = provenance._pnpm_lock(text)
    assert sorted(e.name for e in entries) == sorted(
        ["blob", "under", "paren", "gitssh", "gitplain", "gh", "@scope/scoped"])
    assert not any(s in repr(entries) for s in secrets)
    locked = lockfiles.parse_pnpm_lock(text)
    assert not any(s in repr(locked) for s in secrets)
    assert {e.name for e in locked if e.direct} == {e.name for e in locked}


def test_pnpm_keys_split_at_the_first_at_after_a_scope():
    from unvarnish.analysis import lockfiles

    key = lockfiles._pnpm_key
    assert key("@scope/a@1.0.0", 9) == ("@scope/a", "1.0.0")
    assert key("/@scope/a@1.0.0(react@18.2.0)", 6) == ("@scope/a", "1.0.0")
    assert key("a@1.0.0(b@2.0.0)(c@3.0.0)", 9) == ("a", "1.0.0")
    assert key("/a/1.0.0_react@18.2.0", 5) == ("a", "1.0.0")
    assert key(f"blob@https://ci:{SECRET}@cdn.example/blob-1.0.0.tgz", 9) == (
        "blob", "https://***@cdn.example/blob-1.0.0.tgz")
    assert key(f"gh@github:u:{SECRET}@org/gh#abc", 9) == ("gh", "github:***@org/gh#abc")
    assert key(f"x@https://ci:{PART_C}({PART_D}@h.example/x.tgz(react@18)", 9) == (
        "x", "https://***@h.example/x.tgz")
    # a key with no name in front of its spec is no name, never a cut credential
    name, version = key(f"https://ci:{SECRET}@cdn.example/blob-1.0.0.tgz", 9)
    assert name is None and SECRET not in (version or "")
    name, version = key(f"github.com/org/repo/{SECRET[:3]}", 6)
    assert name is None


def test_an_npm_alias_looks_up_the_package_it_names(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev(unknown={"lodahs"})
    records = [dep("npm", "aliased", "npm:lodash@4.17.21", "package.json"),
               dep("npm", "scoped-alias", "npm:@acme/real@^1.0.0", "package.json"),
               dep("npm", "bare-alias", "npm:left-pad", "package.json"),
               dep("npm", "typo", "npm:lodahs@^4", "package.json"),
               dep("npm", "from-jsr", "jsr:@std/path@^1", "package.json"),
               dep("npm", "member", "workspace:*", "package.json"),
               dep("npm", "here", "file:../here", "package.json"),
               dep("npm", "linked", "link:../linked", "package.json"),
               dep("npm", "portal", "portal:../portal", "package.json"),
               dep("npm", "patched", "patch:lodash@npm%3A4.17.21#./p.patch", "package.json"),
               dep("npm", "catalogued", "catalog:", "package.json"),
               dep("npm", "bad-alias", "npm:", "package.json")]
    result = registry.check_registry(records, ONLINE, fetch=fake)
    assert [u.rsplit("/", 1)[1] for u in fake.urls] == ["lodash", "%40acme%2Freal",
                                                       "left-pad", "lodahs"]
    assert result.checked
    assert result.missing == [MissingPackage(ecosystem="npm", name="lodahs",
                                             manifest="package.json")]
    assert provenance.registry_name(dep("npm", "aliased", "npm:lodash@4.17.21")) == "lodash"
    assert provenance.registry_name(dep("npm", "x", "jsr:@std/path@^1")) is None
    assert provenance.registry_name(dep("npm", "x", "^1.0.0")) == "x"
    assert provenance.registry_name(dep("pypi", "x", "==1.0")) == "x"


def test_an_internal_or_scoped_alias_target_is_not_looked_up(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    fake = FakeDepsDev()
    records = [dep("npm", "ui", "npm:@corp/ui@^1", "package.json"),
               dep("npm", "tools", "npm:corp-tools@^1", "package.json")]
    registry.check_registry(records, {"offline": False, "internal_packages": ["corp-*"]},
                            skip={("npm", "@corp/*")}, fetch=fake)
    assert fake.urls == []


def test_scp_style_specs_with_a_password_are_masked_whole(tmp_path):
    from unvarnish.scanners.secrets import mask_spec

    assert mask_spec(f"u:{SECRET}@h.example:o/r.git") == "***@h.example:o/r.git"
    assert mask_spec(f"u:{PART_A}/{PART_B}@h.example:o/r.git") == "***@h.example:o/r.git"
    assert mask_spec(f"u:{PART_A}@{PART_B}@h.example:o/r") == "***@h.example:o/r"
    assert mask_spec("git@h.example:o/r.git") == "git@h.example:o/r.git"  # a fixed user
    assert mask_spec("npm:lodash@4.17.21") == "npm:lodash@4.17.21"  # an alias, not scp
    assert mask_spec("1.0.0(react@18.2.0)") == "1.0.0(react@18.2.0)"
    assert mask_spec("patch:lodash@npm:4.17.21#./p.patch") == \
        "patch:lodash@npm:4.17.21#./p.patch"  # yarn's patch protocol, not scp
    pkg = json.dumps({"dependencies": {"b": f"u:{SECRET}@h.example:o/r.git",
                                       "c": f"u:{PART_A}/{PART_B}@h.example:o/c.git"}},
                     indent=2)
    cargo = ("[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n"
             f'z = {{ git = "u:{SECRET}@h.example:o/r.git" }}\n')
    files = {"package.json": pkg, "rs/Cargo.toml": cargo}
    from unvarnish.analysis.dependencies import parse_manifests

    deps, _, _ = parse_manifests(tmp_path, _records(tmp_path, files))
    assert not any(s in repr(deps) for s in (SECRET, PART_A, PART_B))
    found, notes = _scan(tmp_path, files, Dependencies(tool="t", dependencies=[
        d.model_copy(update={"direct": True}) for d in deps]))
    assert _leaks(found, notes, SECRET, PART_A, PART_B) == []
    rows = {(e.path, e.note) for e in found[SOURCES].evidence}
    assert ("package.json", "`b`: from git or another version-control repository: "
            "`***@h.example:o/r.git`") in rows  # npm reads git over ssh from the scp form
    assert any(p == "rs/Cargo.toml" and "***@h.example:o/r.git" in n for p, n in rows)
    assert provenance.shown(f"u:{SECRET}@h.example:o/r.git") == "***@h.example:o/r.git"
    assert provenance.spec_kind("npm:lodash@4.17.21", "npm") is None
    from unvarnish.analysis import lockfiles

    locked = lockfiles._entry("d", f"u:{SECRET}@h.example:o/d.git")
    assert locked is not None and locked.version is None
    assert locked.constraint == "***@h.example:o/d.git"
    assert provenance.spec_kind("@scope/x@1", "npm") is None


# --- UNVAR-167: pnpm peer suffixes with two file: specs, and multi-spec values ---------------

# a peer suffix of two local specs: the ":" of the first and the "@" of the second once read
# as an scp-style `user:password@host:path`, so the version was masked into garbage
TWO_FILE_PEERS = "(b@file:../b)(c@file:../c)"


def _pnpm_two_file_peers(major: int) -> str:
    if major >= 9:
        return ("lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n"
                "      react-dom:\n        specifier: ^18.2.0\n"
                f"        version: 18.2.0{TWO_FILE_PEERS}\n"
                "      a:\n        specifier: file:../a\n"
                f"        version: file:../a{TWO_FILE_PEERS}\n\n"
                "packages:\n\n  react-dom@18.2.0:\n    resolution: {integrity: sha512-x}\n"
                "    requiresBuild: true\n\n"
                "  a@file:../a:\n    resolution: {directory: ../a, type: directory}\n\n"
                f"snapshots:\n\n  react-dom@18.2.0{TWO_FILE_PEERS}: {{}}\n\n"
                f"  a@file:../a{TWO_FILE_PEERS}: {{}}\n")
    return ("lockfileVersion: '6.0'\n\ndependencies:\n  react-dom:\n"
            f"    specifier: ^18.2.0\n    version: 18.2.0{TWO_FILE_PEERS}\n\n"
            f"packages:\n\n  /react-dom@18.2.0{TWO_FILE_PEERS}:\n"
            "    resolution: {integrity: sha512-x}\n    requiresBuild: true\n    dev: false\n")


@pytest.mark.parametrize("major", [6, 9])
def test_a_pnpm_peer_suffix_of_two_file_specs_keeps_the_version_and_direct_flag(major):
    from unvarnish.analysis import lockfiles

    text = _pnpm_two_file_peers(major)
    locked = lockfiles.parse_pnpm_lock(text)
    assert [(e.name, e.version, e.constraint, e.direct, e.dev) for e in locked] == [
        ("react-dom", "18.2.0", None, True, False)]  # the local package `a` is no record
    entries = provenance._pnpm_lock(text)
    assert [(e.name, e.version, e.direct, e.install_script) for e in entries] == [
        ("react-dom", "18.2.0", True, True)]


def test_a_pnpm_key_or_version_with_two_file_peers_is_cut_at_its_peer_suffix():
    from unvarnish.analysis import lockfiles

    assert lockfiles._pnpm_key(f"a@file:../a{TWO_FILE_PEERS}", 9) == ("a", "file:../a")
    assert lockfiles._pnpm_key(f"/react-dom@18.2.0{TWO_FILE_PEERS}", 6) == (
        "react-dom", "18.2.0")
    assert lockfiles._pnpm_key("x@1.0.0(b@file:../b(d@file:../d))(c@file:../c)", 9) == (
        "x", "1.0.0")  # a peer's own peers nest inside its group
    assert lockfiles._pnpm_version(f"18.2.0{TWO_FILE_PEERS}") == "18.2.0"
    assert lockfiles._pnpm_version(f"file:../a{TWO_FILE_PEERS}") == "file:../a"
    assert lockfiles._pnpm_version(f"link:../a{TWO_FILE_PEERS}") == "link:../a"
    assert lockfiles._pnpm_alias(f"@acme/real@1.2.3{TWO_FILE_PEERS}", 9) == (
        "@acme/real", "1.2.3")
    # a spec that can hold a credential is still masked whole before it is cut
    assert lockfiles._pnpm_version(
        f"https://ci:{PART_C}({PART_D}@h.example/x.tgz{TWO_FILE_PEERS}") == \
        "https://***@h.example/x.tgz"
    assert lockfiles._pnpm_version(f"github:u:{PART_C}({PART_D}@org/r#abc") == \
        "github:***@org/r#abc"
    assert lockfiles._pnpm_version(f"u:{PART_C}({PART_D}@h.example:o/r") == \
        "***@h.example:o/r"


@pytest.mark.parametrize("value, masked", [
    # read as one spec, a value that starts with a git or scp spec hides up to its last "@",
    # as it did before UNVAR-167: the first spec's repository goes with it
    (f"github:u:{PART_A}@o/r github:u:{PART_B}@o/s", "github:***@o/s"),
    (f"github:u:{PART_A}@o/r || github:u:{PART_B}@o/s", "github:***@o/s"),
    (f"git:{PART_A}@h.example:o/r git:{PART_B}@h.example:o/s", "git:***@h.example:o/s"),
    (f"u:{PART_A}@h.example:o/r\tv:{PART_B}@h.example:o/s", "***@h.example:o/s"),
    (f"^1.0.0 || u:{PART_A}@h.example:o/r", "***@h.example:o/r"),
    (f"^1.0.0 || github:u:{PART_A}@o/r || github:u:{PART_B}@o/s",
     "^1.0.0 || github:***@o/r || github:***@o/s"),
    (f"^1.0.0||github:u:{PART_A}@o/r", "^1.0.0||github:***@o/r"),
    (f"github:u:{PART_A}@o/r||^2.0.0", "github:***@o/r||^2.0.0"),
    (f"https://u:{PART_A}@h.example/a.tgz || github:u:{PART_B}@o/r",
     "https://***@h.example/a.tgz || github:***@o/r"),
    (f"github:u:{PART_A}@o/r  https://u:{PART_B}@h.example/a.tgz",
     "github:***@o/r  https://***@h.example/a.tgz"),
    ("^1.0.0 || ^2.0.0", "^1.0.0 || ^2.0.0"),
    ("npm:a@1 || git@h.example:o/r.git", "npm:a@1 || git@h.example:o/r.git"),
])
def test_every_spec_of_a_multi_spec_value_is_masked(value, masked):
    from unvarnish.scanners.secrets import mask_spec, mask_userinfo

    assert mask_spec(mask_userinfo(value)) == masked


@pytest.mark.parametrize("value", [
    f"github:u:{PART_A}@o/r||github:u:{PART_B}@o/s",  # both, with no space at the "||"
    f"github:u:{PART_A}||{PART_B}@o/r",  # a password holding "||" stays hidden whole
    f"u:{PART_A}||{PART_B}@h.example:o/r",
    f"^1||u:{PART_A}||{PART_B}@h.example:o/r || ^2",
    f"u:{PART_A} {PART_B}@h.example:o/r",  # a password holding a space stays hidden whole
    f"^1.0.0 || github:u:{PART_A}\t{PART_B}@o/r",
    f"git:{PART_A} x {PART_B}@h.example:o/r",
    f"github:o/r github:u:{PART_A}@o/s",  # a spec with no "@" may join the next: hidden too
])
def test_a_password_holding_a_space_or_a_bare_double_bar_never_shows(value):
    from unvarnish.scanners.secrets import mask_spec

    shown = mask_spec(value)
    assert PART_A not in shown and PART_B not in shown
    assert provenance.shown(value).count(PART_A) == 0


@pytest.mark.parametrize("value", [
    # a credential-capable word with no "@" joined to the next spec never unmasks that spec
    f"https://h.example/a.tgz github:u:{PART_A}@o/r",
    f"git+ssh://h.example/x u:{PART_A}@h.example:o/r",
    f"file:a:b u:{PART_A}@h.example:o/r",
    f"https://h.example/a.tgz ^1 || github:u:{PART_A}@o/r",
    # a password holding an "@" then a space stays hidden whole, as it was before UNVAR-167
    f"github:u:x@{PART_A} {PART_B}@o/r",
    f"u:x@{PART_A} {PART_B}@h.example:o/r",
    f"github:u:x@{PART_A} y {PART_B}@o/r",
])
def test_no_credential_shows_where_one_spec_runs_into_the_next(value):
    from unvarnish.scanners.secrets import mask_spec, mask_userinfo

    for shown in (mask_spec(mask_userinfo(value)), provenance.shown(value)):
        assert PART_A not in shown and PART_B not in shown, shown


@pytest.mark.parametrize("value, masked", [
    # whatever the value read as one spec hid before UNVAR-167 is still hidden
    (f"github:u:p@{PART_A} || word@o/r", "github:***@o/r"),
    (f"github:u:p@{PART_A} git@h:o/r", "github:***@h:o/r"),
    (f"github:u:p@{PART_A} x:y@h:r", "github:***@h:r"),
    (f"my {PART_A}:x@h.example:o/r", "***@h.example:o/r"),
    (f"git@{PART_A} || x@1", "***@1"),
    # a password holding a space after a bare "||"
    (f"^1||github:u:{PART_A} {PART_B}@o/r", "^1||github:***@o/r"),
    (f"^1||github:u:pa@{PART_A} {PART_B}@o/r", "^1||github:***@o/r"),
])
def test_what_a_value_read_as_one_spec_hid_stays_hidden(value, masked):
    from unvarnish.scanners.secrets import mask_spec, mask_userinfo

    assert mask_spec(mask_userinfo(value)) == masked
    shown = provenance.shown(value)
    assert PART_A not in shown and PART_B not in shown, shown


def test_a_pnpm_version_is_cut_early_only_before_a_well_formed_peer_suffix():
    from unvarnish.analysis import lockfiles

    # "(" then no package name: not a peer suffix, so masked whole as before UNVAR-167
    assert PART_A not in lockfiles._pnpm_version(f"{PART_A}(x:y@h.example:o/r")
    assert PART_A not in lockfiles._pnpm_version(f"{PART_A}(x:y@h.example:o/r)")
    assert lockfiles._pnpm_version(
        f"github:u:p@{PART_A} word@o/r{TWO_FILE_PEERS}") == "github:***@file:../c)"
    assert lockfiles._pnpm_version("1.0.0(@types/node@20.1.0)(b@file:../b)") == "1.0.0"


@pytest.mark.parametrize("version", [
    f" git:(@{PART_A}",  # a wider mask that swallows the "(" never moves the cut past it
    f"x gitlab:(@{PART_A}",
    f"(u:@{PART_A}git:: || git@",
    f" git@(npm:{PART_B}@{PART_A}",
])
def test_a_pnpm_version_is_never_cut_later_than_before(version):
    from unvarnish.analysis import lockfiles

    shown = lockfiles._pnpm_version(version)
    assert PART_A not in shown and PART_B not in shown, shown


def test_a_url_is_made_safe_before_a_spec_mask_can_swallow_its_fragment():
    shown = provenance.shown(f"git+@_github:#git@||{PART_A}h:https://^1.0.0")
    assert PART_A not in shown, shown


def test_a_v5_alias_never_reads_a_paren_as_a_peer_suffix():
    from unvarnish.analysis import lockfiles

    assert lockfiles._pnpm_alias("/react@18.2.0(b@file:../b)", 5) is None
    assert lockfiles._pnpm_alias("/react/18.2.0", 5) == ("react", "18.2.0")


def test_masking_a_line_of_ten_thousand_specs_is_linear():
    """Compared, not timed against a bound (UNVAR-97, UNVAR-207): masking n and 4n specs on
    one line, best of five each, grows about 4x when linear and about 16x when quadratic."""
    from unvarnish.analysis import lockfiles
    from unvarnish.scanners.secrets import mask_spec, mask_userinfo

    def spec(i: int) -> str:
        if i % 3 == 0:
            return f"github:u:p{i}@o/r{i}||u:q{i}@h.example:o/s{i}"
        return f"https://u:p{i}@h.example/a{i}.tgz" if i % 3 == 1 else f"^{i}.0.0"

    def line(n: int) -> tuple[str, str]:
        specs = (spec(i) for i in range(n))
        peers = "".join(f"(b{i}@file:../b{i})" for i in range(n))
        tail = " ".join(f"u:w{i}" for i in range(n))  # words with no "@" after the last one
        return (" || ".join(specs) + " " + "||".join(f"git:t{i}@h:o" for i in range(n))
                + " " + tail, peers)

    def cost(n: int) -> float:
        value, peers = line(n)
        best = float("inf")
        for _ in range(5):
            started = time.perf_counter()
            shown = mask_spec(mask_userinfo(value))
            version = lockfiles._pnpm_version("18.2.0" + peers)
            best = min(best, time.perf_counter() - started)
        assert "p1@" not in shown and "q0@" not in shown and "t5@" not in shown
        assert version == "18.2.0"
        return best

    small, large = cost(2_500), cost(10_000)
    assert large / small < 9, f"n: {small:.4f} s, 4n: {large:.4f} s"


def test_an_inventory_from_before_multi_spec_masking_reruns_once():
    from unvarnish.phases import inventory

    assert "multi-spec" in inventory.DEPENDENCY_RECORDS
