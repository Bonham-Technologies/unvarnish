from pathlib import Path

import pytest

from unvarnish.analysis.languages import Classification
from unvarnish.artifacts import read_artifact
from unvarnish.phases.base import build_context
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.scanners import builtin_scanners
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.dependencies import DependenciesScanner, is_pinned
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import (
    Census,
    CensusTotals,
    Dependencies,
    DependencyRecord,
    FileRecord,
    Metrics,
)


def dep(eco: str, name: str, constraint: str | None, manifest="requirements.txt", dev=False):
    return DependencyRecord(ecosystem=eco, name=name, constraint=constraint, manifest=manifest,
                            dev=dev)


def ctx_with(deps: Dependencies, files: tuple[str, ...] = ()) -> ScanContext:
    census = Census(tool="t", totals=CensusTotals(), files=[
        FileRecord(path=p, bytes=10, lines=1, language=None,
                   classification=Classification.config, excluded=p.endswith(".lock"),
                   exclusion_reason="lockfile" if p.endswith(".lock") else None)
        for p in files])
    return ScanContext(tool="t", source_root=Path("."), census=census,
                       metrics=Metrics(tool="t", files=[]), git=GitStats(tool="t", available=False),
                       dependencies=deps)


@pytest.mark.parametrize("rec,pinned", [
    (dep("pypi", "a", "==1.2"), True), (dep("pypi", "a", "===1.2"), True),
    (dep("pypi", "a", ">=1.2"), False), (dep("pypi", "a", None), False),
    (dep("pypi", "a", "==1.*"), False),
    (dep("npm", "a", "1.2.3"), True), (dep("npm", "a", "^1.2.3"), False),
    (dep("npm", "a", "latest"), False), (dep("npm", "a", "1.x"), False),
    (dep("go", "a", "v1.2.3"), True), (dep("go", "a", None), True),
    (dep("cargo", "a", "1.2"), False), (dep("cargo", "a", "=1.2.0"), True),
    (dep("maven", "a", "1.2.3"), True), (dep("maven", "a", "[1.0,2.0)"), False),
    (dep("maven", "a", "LATEST"), False), (dep("maven", "a", "${lib.version}"), True),
])
def test_is_pinned(rec, pinned):
    assert is_pinned(rec) is pinned


def test_advisories_are_grouped_per_package():
    deps = Dependencies(tool="t", dependencies=[], advisories_checked=True, advisories=[
        {"id": "GHSA-1", "ids": ["GHSA-1"], "package": "flask", "version": "2.3.2",
         "ecosystem": "PyPI", "manifest": "requirements.txt", "summary": "Leak",
         "severity": "high"},
        {"id": "GHSA-2", "ids": ["GHSA-2"], "package": "flask", "version": "2.3.2",
         "ecosystem": "PyPI", "manifest": "requirements.txt", "summary": "DoS",
         "severity": "medium"}])
    findings = DependenciesScanner().run(ctx_with(deps))
    assert len(findings) == 1
    f = findings[0]
    assert f.title == "Known vulnerabilities in `flask` `2.3.2`" and f.severity == Severity.high
    assert "GHSA-1" in f.summary and "GHSA-2" in f.summary
    assert f.evidence[0].path == "requirements.txt" and "GHSA-2" in f.evidence[0].note


def test_no_advisory_findings_when_unchecked():
    deps = Dependencies(tool="t", dependencies=[], advisories_checked=False,
                        advisories=[{"id": "X", "package": "p", "severity": "high"}])
    assert DependenciesScanner().run(ctx_with(deps)) == []


def test_unpinned_without_lockfile_on_synthetic_repo(ingested):
    eng, tool = ingested
    ctx = build_context(eng, tool)
    InventoryPhase().run(ctx)
    deps = read_artifact(ctx.paths.dependencies, Dependencies).data
    census = read_artifact(ctx.paths.census, Census).data
    sctx = ScanContext(tool=tool, source_root=ctx.source_root, census=census,
                       metrics=Metrics(tool=tool, files=[]),
                       git=GitStats(tool=tool, available=False), dependencies=deps)
    findings = DependenciesScanner().run(sctx)
    assert [f.title for f in findings] == ["Unpinned dependencies without a lockfile"]
    f = findings[0]
    assert f.severity == Severity.medium and f.evidence[0].path == "requirements.txt"
    assert "requests" in f.evidence[0].note and "flask" not in f.evidence[0].note


def test_lockfile_suppresses_unpinned_for_its_ecosystem():
    deps = Dependencies(tool="t", dependencies=[dep("pypi", "requests", ">=2"),
                                                dep("npm", "left-pad", "^1.0",
                                                    manifest="package.json")])
    findings = DependenciesScanner().run(ctx_with(deps, files=("poetry.lock",)))
    assert len(findings) == 1 and "left-pad" in findings[0].evidence[0].note
    assert all("requests" not in e.note for e in findings[0].evidence)


@pytest.mark.parametrize("lockfile", ["bun.lock", "npm-shrinkwrap.json"])
def test_an_npm_tool_with_this_lockfile_has_no_unpinned_finding(engagement, tmp_path, lockfile):
    """The whole path: the census, the inventory and the scanner each know the file."""
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "package.json").write_text('{"dependencies": {"left-pad": "^1.0.0"}}',
                                       encoding="utf-8")
    (pile / lockfile).write_text({
        "bun.lock": '{"lockfileVersion": 1,\n "workspaces": {"": {"dependencies": '
                    '{"left-pad": "^1.0.0",},},},\n "packages": {\n'
                    '  "left-pad": ["left-pad@1.3.0", "", {}, "sha512-x"],\n }\n}\n',
        "npm-shrinkwrap.json": '{"lockfileVersion": 3, "packages": {"": {"dependencies": '
                               '{"left-pad": "^1.0.0"}}, "node_modules/left-pad": '
                               '{"version": "1.3.0", "integrity": "sha512-x"}}}',
    }[lockfile], encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile")
    InventoryPhase().run(ctx)
    deps = read_artifact(ctx.paths.dependencies, Dependencies).data
    census = read_artifact(ctx.paths.census, Census).data
    [rec] = [r for r in census.files if r.path == lockfile]
    assert rec.excluded and rec.exclusion_reason == "lockfile"
    assert deps.lockfiles == [lockfile] and census.notes == []
    assert [(d.name, d.version) for d in deps.dependencies] == [("left-pad", "1.3.0")]
    assert DependenciesScanner().run(ScanContext(
        tool="pile", source_root=ctx.source_root, census=census,
        metrics=Metrics(tool="pile", files=[]), git=GitStats(tool="pile", available=False),
        dependencies=deps)) == []


@pytest.mark.parametrize("field", ["name", "version", "registry"])
@pytest.mark.parametrize("lockfile", ["bun.lock", "npm-shrinkwrap.json"])
def test_a_lockfile_with_a_lone_surrogate_is_a_note(engagement, tmp_path, lockfile, field):
    """JSON may escape half a character, which no artifact can be written with."""
    at = {"name": "a", "version": "1", "registry": "h"} | {
        field: {"name": "a", "version": "1", "registry": "h"}[field] + r"\ud800"}
    url = f"https://{at['registry']}/-/a.tgz"
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "package.json").write_text('{"dependencies": {"a": "^1"}}', encoding="utf-8")
    (pile / lockfile).write_text({
        "bun.lock": f'{{"packages": {{"a": ["{at["name"]}@{at["version"]}", "{url}", {{}}]}}}}',
        "npm-shrinkwrap.json": f'{{"packages": {{"node_modules/{at["name"]}": '
                               f'{{"version": "{at["version"]}", "resolved": "{url}"}}}}}}',
    }[lockfile], encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile")
    InventoryPhase().run(ctx)
    deps = read_artifact(ctx.paths.dependencies, Dependencies).data
    census = read_artifact(ctx.paths.census, Census).data
    if field != "registry":  # the inventory never reads a registry
        assert any(f"{lockfile}: lockfile not analysed" in n
                   for n in [*census.notes, *getattr(deps, "notes", [])])
    for finding in DependenciesScanner().run(ScanContext(
            tool="pile", source_root=ctx.source_root, census=census,
            metrics=Metrics(tool="pile", files=[]), git=GitStats(tool="pile", available=False),
            dependencies=deps)):
        finding.model_dump_json()


@pytest.mark.parametrize("lockfile", ["npm-shrinkwrap.json", "yarn.lock"])
def test_a_vendored_packages_lockfile_does_not_lock_the_tool(lockfile):
    """npm publishes npm-shrinkwrap.json inside a package, so a committed node_modules holds
    some: they say nothing about what the tool itself installs."""
    deps = Dependencies(tool="t", dependencies=[dep("npm", "left-pad", "^1.0",
                                                    manifest="package.json")])
    ctx = ctx_with(deps, files=("package.json", f"node_modules/a/{lockfile}"))
    ctx.census.files[1].classification = Classification.vendored
    [finding] = DependenciesScanner().run(ctx)
    assert finding.title == "Unpinned dependencies without a lockfile"


def test_dev_dependencies_are_ignored():
    deps = Dependencies(tool="t", dependencies=[dep("pypi", "pytest", ">=8", dev=True)])
    assert DependenciesScanner().run(ctx_with(deps)) == []


def test_registered():
    assert "dependencies" in {s.name for s in builtin_scanners()}


@pytest.mark.parametrize(("line", "name", "constraint", "pinned", "exact"), [
    ("celery[redis,msgpack]==5.3.4", "celery", "==5.3.4", True, "5.3.4"),
    ("celery[redis]==5.3.4", "celery", "==5.3.4", True, "5.3.4"),
    ("pydantic[email, dotenv]==1.10.2", "pydantic", "==1.10.2", True, "1.10.2"),
    ("fastapi [all] >= 0.100", "fastapi", ">= 0.100", False, None),
    ("pkg (>=1.0)", "pkg", ">=1.0", False, None),
])
def test_python_requirement_extras_list_is_not_the_constraint(line, name, constraint, pinned,
                                                              exact):
    from unvarnish.analysis.dependencies import _py_requirement
    from unvarnish.export.sbom import exact_version

    rec = _py_requirement(line, "requirements.txt")
    assert rec is not None
    assert (rec.name, rec.constraint) == (name, constraint)
    assert is_pinned(rec) is pinned
    assert exact_version(rec) == exact


def test_inventory_records_version_names_the_extras_fix():
    from unvarnish.phases.inventory import DEPENDENCY_RECORDS

    assert "extras-list" in DEPENDENCY_RECORDS


@pytest.mark.parametrize("req", [
    "a" + " " * 1500 + "x\\ny",
    "a" + " " * 1500 + "[]" + " " * 1500 + "x\\ny",
])
def test_python_requirement_split_is_linear_on_a_multiline_pyproject_string(req):
    """A pyproject.toml string may hold a newline; the extras split must not backtrack on it."""
    import time

    from unvarnish.analysis.dependencies import _parse_pyproject

    text = f'[project]\ndependencies = ["{req}"]\n'
    start = time.perf_counter()
    _parse_pyproject(text, "pyproject.toml")
    assert time.perf_counter() - start < 2.0
