"""NuGet packages read offline from .NET project files (UNVAR-289). Every fixture is written
inline, so the repository carries no project file that dependency tooling would pick up."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.test_sbom_licences import schema_errors
from unvarnish.analysis import lockfiles, nuget, registry
from unvarnish.analysis.dependencies import parse_manifests
from unvarnish.analysis.languages import Classification
from unvarnish.artifacts import read_artifact
from unvarnish.export.sbom import cyclonedx_document, exact_version
from unvarnish.phases import inventory
from unvarnish.phases.base import build_context
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.dependencies import DependenciesScanner, is_pinned
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import (
    Census,
    Dependencies,
    DependencyRecord,
    FileRecord,
    Metrics,
)

UNPINNED = "Unpinned dependencies without a lockfile"


def project(*items: str, props: str = "", sdk: str = ' Sdk="Microsoft.NET.Sdk"') -> str:
    return (f"<Project{sdk}>\n<PropertyGroup>{props}</PropertyGroup>\n<ItemGroup>\n"
            + "\n".join(items) + "\n</ItemGroup>\n</Project>\n")


def ref(name: str, version: str | None = None, extra: str = "") -> str:
    at = f' Version="{version}"' if version is not None else ""
    return f'<PackageReference Include="{name}"{at}{extra} />'


def central(*items: str, before: str = "") -> str:
    return project(*items, props="<ManagePackageVersionsCentrally>true"
                   "</ManagePackageVersionsCentrally>", sdk="").replace("<Project>",
                                                                       f"<Project>{before}")


def pin(name: str, version: str, extra: str = "") -> str:
    return f'<PackageVersion Include="{name}" Version="{version}"{extra} />'


def write(root: Path, files: dict[str, str | bytes]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return root


def read(root: Path, files: dict[str, str | bytes]) -> tuple[list[DependencyRecord], list[str]]:
    write(root, files)
    records = [FileRecord(path=rel, bytes=(root / rel).stat().st_size, lines=1, language=None,
                          classification=Classification.data, excluded=False,
                          exclusion_reason=None) for rel in files]
    deps, _, failures = parse_manifests(root, records)
    return deps, failures


def rows(deps: list[DependencyRecord]) -> list[tuple]:
    return [(d.manifest, d.name, d.constraint) for d in deps]


def take_in(engagement, tmp_path: Path, files: dict[str, str | bytes], name: str = "t"):
    """The whole path: census, inventory and the dependencies scanner."""
    ingest_tool(engagement, name, str(write(tmp_path / f"{name}-src", files)), "files")
    ctx = build_context(engagement, name)
    InventoryPhase().run(ctx)
    census = read_artifact(ctx.paths.census, Census).data
    deps = read_artifact(ctx.paths.dependencies, Dependencies).data
    findings = DependenciesScanner().run(ScanContext(
        tool=name, source_root=ctx.source_root, census=census, metrics=Metrics(tool=name, files=[]),
        git=GitStats(tool=name, available=False), dependencies=deps))
    return census, deps, findings


# --- what is read -------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["App.csproj", "App.fsproj", "App.vbproj", "APP.CSPROJ"])
def test_package_references_by_attribute_and_by_child_element(tmp_path, name):
    deps, failures = read(tmp_path, {name: project(
        ref("Serilog", "3.1.1"),
        '<PackageReference Include="Dapper"><Version> 2.1.35 </Version></PackageReference>',
        '<PackageReference Include="A.B; C" Version="1.0.0" />')})
    assert failures == []
    assert rows(deps) == [(name, "Serilog", "3.1.1"), (name, "Dapper", "2.1.35"),
                          (name, "A.B", "1.0.0"), (name, "C", "1.0.0")]
    assert {d.ecosystem for d in deps} == {"nuget"} and all(d.direct for d in deps)


@pytest.mark.parametrize("name", ["packages.config", "Packages.App.config"])
def test_packages_config(tmp_path, name):
    deps, failures = read(tmp_path, {name: (
        '<?xml version="1.0" encoding="utf-8"?>\n<packages>\n'
        '  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" />\n'
        '  <package id="StyleCop" version="6.0.0" developmentDependency="true" />\n'
        '</packages>\n')})
    assert failures == []
    assert [(d.name, d.constraint, d.dev) for d in deps] == [
        ("Newtonsoft.Json", "13.0.3", False), ("StyleCop", "6.0.0", True)]


def test_the_old_namespace_a_byte_order_mark_and_an_encoding_declaration(tmp_path):
    text = ('\ufeff<?xml version="1.0" encoding="utf-16"?>\n'
            '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><ItemGroup>'
            '<PackageReference Include="Serilog"><Version>3.1.1</Version></PackageReference>'
            '<!-- <PackageReference Include="Old" Version="1.0.0" /> --></ItemGroup></Project>')
    deps, failures = read(tmp_path, {"App.csproj": text})
    assert (rows(deps), failures) == ([("App.csproj", "Serilog", "3.1.1")], [])


def test_central_versions_come_from_the_nearest_file(tmp_path):
    deps, _ = read(tmp_path, {
        "Directory.Packages.props": central(pin("Serilog", "3.1.1"), pin("Dapper", "2.0.0")),
        "src/Directory.Packages.props": central(pin("serilog", "4.0.0")),
        "src/App/App.csproj": project(ref("Serilog"), ref("Dapper"),
                                      ref("Polly", "8.0.0"),
                                      '<PackageReference Include="Moq" VersionOverride="4.1.0" />'),
        "tools/T.csproj": project(ref("Serilog"))})
    assert rows(deps) == [("src/App/App.csproj", "Serilog", "4.0.0"),
                          ("src/App/App.csproj", "Dapper", None),
                          ("src/App/App.csproj", "Polly", "8.0.0"),
                          ("src/App/App.csproj", "Moq", "4.1.0"),
                          ("tools/T.csproj", "Serilog", "3.1.1")]


def test_a_central_file_that_imports_the_one_above_adds_its_versions(tmp_path):
    up = ("<Import Project=\"$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, "
          "$(MSBuildThisFileDirectory)..))\" />")
    deps, _ = read(tmp_path, {
        "Directory.Packages.props": central(pin("Serilog", "3.1.1"), pin("Dapper", "2.0.0")),
        "src/Directory.Packages.props": central(pin("Serilog", "4.0.0"), before=up),
        "src/App.csproj": project(ref("Serilog"), ref("Dapper"))})
    assert rows(deps) == [("src/App.csproj", "Serilog", "4.0.0"),
                          ("src/App.csproj", "Dapper", "2.0.0")]


def test_a_central_version_set_outside_the_central_file_wins(tmp_path):
    """MSBuild reads the project, and then Directory.Build.targets, after the central file."""
    deps, _ = read(tmp_path, {
        "Directory.Packages.props": central(pin("A", "1.0.0"), pin("B", "1.0.0")),
        "Directory.Build.props": project(pin("C", "3.0.0"), sdk=""),
        "Directory.Build.targets": project('<PackageVersion Update="B" Version="2.0.0" />', sdk=""),
        "App.csproj": project('<PackageVersion Update="A" Version="2.0.0" />',
                              ref("A"), ref("B"), ref("C"))})
    assert [(d.name, d.constraint) for d in deps] == [("A", "2.0.0"), ("B", "2.0.0"),
                                                      ("C", "3.0.0")]


def test_conditions_that_give_two_central_versions_list_both(tmp_path):
    deps, _ = read(tmp_path, {
        "Directory.Packages.props": central(
            pin("EF", "6.0.1", " Condition=\"'$(TargetFramework)' == 'net6.0'\""),
            pin("EF", "8.0.1", " Condition=\"'$(TargetFramework)' == 'net8.0'\"")),
        "App.csproj": project(ref("EF"))})
    assert rows(deps) == [("App.csproj", "EF", "6.0.1"), ("App.csproj", "EF", "8.0.1")]


def test_a_shared_file_declares_packages_of_its_own(tmp_path):
    deps, _ = read(tmp_path, {
        "Directory.Packages.props": central(
            pin("Serilog", "3.1.1"),
            '<GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.133" />'),
        "Directory.Build.props": project(ref("Serilog"), sdk="")})
    assert [(d.manifest, d.name, d.constraint, d.dev) for d in deps] == [
        ("Directory.Packages.props", "Nerdbank.GitVersioning", "3.6.133", True),
        ("Directory.Build.props", "Serilog", "3.1.1", False)]


def test_update_items_give_a_version(tmp_path):
    def update(name: str, version: str, extra: str = "") -> str:
        return f'<PackageReference Update="{name}" Version="{version}"{extra} />'
    deps, _ = read(tmp_path, {
        "Directory.Build.targets": project(update("A", "2.0.0"),
                                           update("B", "9.0.0", ' Condition="x"'),
                                           update("C", "3.0.0", ' Condition="x"'), sdk=""),
        "App.csproj": project(ref("A", "1.0.0"), ref("B", "1.0.0"), ref("C"), ref("D"),
                              update("D", "4.0.0"))})
    assert rows(deps) == [("App.csproj", "A", "2.0.0"), ("App.csproj", "B", "1.0.0"),
                          ("App.csproj", "C", "3.0.0"), ("App.csproj", "D", "4.0.0")]


def test_properties_are_filled_in_only_with_one_literal_value(tmp_path):
    deps, _ = read(tmp_path, {
        "Directory.Build.props": project(props="<EfVersion>8.0.1</EfVersion><N>$(X)</N>"
                                               "<Two>1</Two><Two>2</Two>"
                                               f"<L>{'1' * 99}</L>", sdk=""),
        "App.csproj": project(ref("Ef", "$(EFVERSION)"), ref("Own", "$(Mine).0"),
                              ref("Nested", "$(N)"), ref("Long", "$(L)$(L)$(L)"),
                              ref("Twice", "$(Two)"), ref("None", "$(Z)"),
                              props="<Mine>7.1</Mine>")})
    assert [(d.name, d.constraint) for d in deps] == [
        ("Ef", "8.0.1"), ("Own", "7.1.0"), ("Nested", "$(N)"), ("Long", "$(L)$(L)$(L)"),
        ("Twice", "$(Two)"), ("None", "$(Z)")]
    assert all(is_pinned(d) for d in deps)


def test_one_record_for_a_package_named_twice(tmp_path):
    deps, _ = read(tmp_path, {"App.csproj": project(
        ref("Serilog", "3.1.1"), ref("serilog", "3.1.1", ' Condition="x"'),
        ref("Serilog", "2.0.0", ' Condition="y"'))})
    assert [(d.name, d.constraint) for d in deps] == [("Serilog", "3.1.1"), ("Serilog", "2.0.0")]


def test_a_file_the_census_excludes_is_not_used(tmp_path):
    write(tmp_path, {"Directory.Packages.props": central(pin("Serilog", "3.1.1")),
                     "App.csproj": project(ref("Serilog"))})
    records = [FileRecord(path=p, bytes=1, lines=1, language=None,
                          classification=Classification.data, excluded=p.startswith("D"),
                          exclusion_reason="gitignore" if p.startswith("D") else None)
               for p in ("Directory.Packages.props", "App.csproj")]
    assert rows(parse_manifests(tmp_path, records)[0]) == [("App.csproj", "Serilog", None)]


def test_an_import_outside_the_tool_is_never_opened(tmp_path):
    write(tmp_path, {"Directory.Packages.props": central(pin("Serilog", "6.6.6"))})
    deps, failures = read(tmp_path / "tool", {"App.csproj": project(ref("Serilog")).replace(
        "<ItemGroup>", '<Import Project="../Directory.Packages.props" /><ItemGroup>')})
    assert (rows(deps), failures) == ([("App.csproj", "Serilog", None)], [])


def test_a_credential_in_a_version_is_masked(tmp_path):
    secret = "s3cretpass" + "word"
    deps, _ = read(tmp_path, {"App.csproj": project(
        ref("A", f"https://user:{secret}@feed.example/a"))})
    assert secret not in (deps[0].constraint or "")


# --- pinning ------------------------------------------------------------------------------------

@pytest.mark.parametrize("constraint, pinned, exact", [
    ("1.2.3", True, "1.2.3"), ("1.2.3.4", True, "1.2.3.4"), ("1.2", True, "1.2"),
    ("1.0.0-preview-123", True, "1.0.0-preview-123"), ("[1.2.3]", True, "1.2.3"),
    ("1.0.0-rc.1+build.5", True, "1.0.0-rc.1+build.5"),
    ("$(V)", True, None), (None, True, None),
    ("$(V).*", False, None), ("$(V)-*", False, None),
    ("*", False, None), ("1.*", False, None), ("1.0.0-*", False, None), ("1.2.*-*", False, None),
    ("[1.0,2.0)", False, None), ("(1.0,)", False, None), ("[1.0,]", False, None)])
def test_which_nuget_versions_are_pinned(constraint, pinned, exact):
    rec = DependencyRecord(ecosystem="nuget", name="A", constraint=constraint, manifest="A.csproj")
    assert (is_pinned(rec), exact_version(rec)) == (pinned, exact)


def nuget_lock(**packages: tuple[str, str]) -> str:
    return json.dumps({"version": 1, "dependencies": {"net8.0": {
        name.replace("_", "."): {"type": kind, "resolved": version, "contentHash": "x"}
        for name, (kind, version) in packages.items()}
        | {"core": {"type": "Project"}}}})


def test_a_floating_version_is_reported_until_a_lockfile_pins_it(engagement, tmp_path):
    files = {"App.csproj": project(ref("Serilog", "3.*"), ref("Dapper", "2.1.35"))}
    _, _, findings = take_in(engagement, tmp_path, files)
    [found] = [f for f in findings if f.title == UNPINNED]
    assert "`Serilog` `3.*`" in found.evidence[0].note and "Dapper" not in found.evidence[0].note
    for n, lock in enumerate(("packages.lock.json", "packages.App.lock.json")):
        census, deps, findings = take_in(engagement, tmp_path, files | {
            lock: nuget_lock(Serilog=("Direct", "3.1.1"), Dapper=("Direct", "2.1.35"))}, f"t{n}")
        assert UNPINNED not in [f.title for f in findings]
        assert {r.path: r.exclusion_reason for r in census.files}[lock] == "lockfile"


def test_the_lockfile_gives_exact_versions_and_transitive_packages(engagement, tmp_path):
    _, deps, _ = take_in(engagement, tmp_path, {
        "App.csproj": project(ref("Serilog", "3.*"), ref("Dapper", "2.1"), ref("Bumped", "1.0.0"),
                              ref("Hard", "[1.0.0]")),
        "packages.lock.json": nuget_lock(
            serilog=("Direct", "3.1.1"), Dapper=("Direct", "2.1.0"), Bumped=("Direct", "1.0.1"),
            Hard=("Direct", "2.0.0"), System_Memory=("Transitive", "4.5.5"))})
    got = {(d.name, d.constraint, d.version, d.direct) for d in deps.dependencies}
    assert got >= {("Serilog", "3.*", "3.1.1", True), ("Dapper", "2.1", "2.1.0", True),
                   ("Bumped", "1.0.0", "1.0.1", True), ("Hard", "[1.0.0]", None, True),
                   ("System.Memory", None, "4.5.5", False)}
    assert "core" not in {d.name for d in deps.dependencies}
    assert deps.lockfiles == ["packages.lock.json"]


@pytest.mark.parametrize("text", ["[]", "{", '{"dependencies": []}', '{"dependencies": {"n": 1}}'])
def test_a_broken_lockfile_is_a_note(engagement, tmp_path, text):
    census, deps, _ = take_in(engagement, tmp_path, {
        "App.csproj": project(ref("Serilog", "3.1.1")), "packages.lock.json": text})
    assert [n for n in census.notes if n.startswith("packages.lock.json: lockfile not analysed")]
    assert [(d.name, d.version) for d in deps.dependencies] == [("Serilog", None)]


def test_the_sbom_lists_the_packages(engagement, tmp_path):
    _, deps, _ = take_in(engagement, tmp_path, {
        "App.csproj": project(ref("Serilog", "3.1.1"), ref("Floats", "1.*"),
                              ref("Preview", "1.0.0-preview-1"))})
    doc = cyclonedx_document("t", deps, timestamp=datetime.now(UTC))
    assert schema_errors(doc) == []
    assert {c["purl"] for c in doc["components"]} == {
        "pkg:nuget/Serilog@3.1.1", "pkg:nuget/Floats", "pkg:nuget/Preview@1.0.0-preview-1"}


# --- hostile and broken files -------------------------------------------------------------------

BOMB = ('<?xml version="1.0"?>\n<!DOCTYPE p [<!ENTITY a "aaaaaaaaaa">'
        + "".join(f'<!ENTITY {chr(98 + i)} "{f"&{chr(97 + i)};" * 10}">' for i in range(9))
        + ']>\n' + project(ref("&j;", "1.0.0")))
LEAK = ('<?xml version="1.0"?>\n<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/hostname">]>\n'
        + project('<PackageReference Include="A"><Version>&x;</Version></PackageReference>'))


@pytest.mark.parametrize("name", ["App.csproj", "packages.config", "Directory.Packages.props"])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-7"])
@pytest.mark.parametrize("text", [BOMB, LEAK])
def test_no_entity_is_ever_declared(tmp_path, name, encoding, text):
    """In UTF-16 the document type is invisible to a search of the bytes, so the string that is
    searched must be the one parsed."""
    text = text.replace('version="1.0"', f'version="1.0" encoding="{encoding}"')
    began = time.monotonic()
    deps, failures = read(tmp_path, {name: text.encode(encoding)})
    assert time.monotonic() - began < 2
    assert deps == []
    assert len(failures) == 1 and failures[0].startswith(f"{name}: could not parse manifest (")


def test_a_broken_file_is_a_note_without_its_text_and_the_others_are_read(tmp_path):
    secret = "hunter2" + "hunter2"
    deps, failures = read(tmp_path, {
        "Bad.csproj": f"<Project>\n<{secret} =</Project>",
        "Good.csproj": project(ref("Serilog", "3.1.1"))})
    assert rows(deps) == [("Good.csproj", "Serilog", "3.1.1")]
    assert failures == ["Bad.csproj: could not parse manifest (not well-formed XML, line 2)"]


def test_a_file_over_the_limit_is_a_note(tmp_path, monkeypatch):
    monkeypatch.setattr(nuget, "MAX_XML_BYTES", 1 << 20)
    deps, failures = read(tmp_path, {
        "Big.csproj": project(ref("A", "1.0.0")) + " " * (2 << 20)})
    assert deps == []
    assert failures == ["Big.csproj: could not parse manifest (2 MB, over the 1 MB limit)"]


def test_an_odd_root_or_id_declares_nothing(tmp_path):
    deps, failures = read(tmp_path, {
        "packages.config": "<configuration><package id='A' version='1' /></configuration>",
        "App.csproj": project(ref("../../etc/passwd", "1.0.0"), ref("a b", "1.0.0"),
                              ref("x" * 101, "1.0.0"), ref("", "1.0.0"))})
    assert (deps, failures) == ([], [])


HOSTILE = {
    "deep nesting": {"A.csproj": "<a>" * 300_000 + "</a>" * 300_000},
    "many references and a deep chain": {
        "/".join(["d"] * 200) + "/A.csproj": project(*(ref(f"P{i}") for i in range(20_000))),
        **{"/".join(["d"] * n) + "/Directory.Packages.props": central(
            pin("X", "1.0.0"), before='<Import Project="../Directory.Packages.props" />')
           for n in range(1, 200)}},
    "one package, many versions, many projects": {
        "Directory.Packages.props": central(*(pin("P", f"1.0.{i}") for i in range(15_000))),
        **{f"p{i}/A.csproj": project(ref("P")) for i in range(300)}},
    "one package, many updates and references": {
        "A.csproj": project(*(ref("P", f"1.0.{i}") for i in range(8_000)),
                            *(f'<PackageReference Update="P" Version="2.0.{i}" />'
                              for i in range(8_000)))},
    "many values for one property": {
        "A.csproj": project(*(ref(f"P{i}", "$(V)") for i in range(8_000)),
                            props="".join(f"<V>{i}</V>" for i in range(40_000)))},
    "a long namespace": {
        "A.csproj": f'<a xmlns="{"n" * 1_000_000}">' + "<b/>" * 300_000 + "</a>",
        "B.csproj": f'<a xmlns:{"p" * 300}="{"n" * 1_000_000}">' + "<b/>" * 300_000 + "</a>",
        "C.csproj": f"<a\nxmlns:p = '{'n' * 1_000_000}'>" + "<p:b/>" * 300_000 + "</a>",
        "D.csproj": "<a " + "xmlns:" * 200_000 + "/>",
        "E.csproj": "<a " + "xmlns =" * 200_000 + "/>"},
    "a long namespace broken up by the other quote": {
        "A.csproj": f'<a xmlns="{("n" * 299 + "'") * 1_000}">' + "<b/>" * 90_000 + "</a>",
        "B.csproj": f"<a xmlns='{('n' * 299 + '"') * 1_000}'>" + "<b/>" * 90_000 + "</a>"},
    "many properties in one version": {
        "Directory.Build.props": project(sdk=""), "Directory.Packages.props": central(),
        "A.csproj": project(ref(";".join(f"P{i}" for i in range(200_000)), "$(a)" * 50))},
    "a long list of names": {"A.csproj": project(
        f'<PackageReference Include="{";".join(f"P{i}" for i in range(100_000))}" Version="1" />')},
    "a long open property": {"A.csproj": project(ref("A", "$(" * 500_000))},
    "many imports": {
        "Directory.Packages.props": central(
            before='<Import Project="x/Directory.Packages.props" />' * 20_000),
        **{f"p{i}/A.csproj": project(ref("P")) for i in range(300)}},
}


@pytest.mark.parametrize("case", HOSTILE)
def test_a_hostile_tool_is_read_in_linear_time(tmp_path, case):
    write(tmp_path, HOSTILE[case])
    records = [FileRecord(path=rel, bytes=len(text), lines=1, language=None,
                          classification=Classification.data, excluded=False,
                          exclusion_reason=None) for rel, text in HOSTILE[case].items()]
    began = time.process_time()
    nuget.read_manifests(tmp_path, records)
    nuget.unread_note(tmp_path, records)
    assert time.process_time() - began < 5


def test_a_project_in_a_very_deep_folder_costs_little():
    files = nuget._Files(Path(), [])
    began = time.process_time()
    for i in range(300):
        assert files.chain("d/" * 2_000 + f"{i}/A.csproj", nuget.CENTRAL) == []
    assert time.process_time() - began < 2


def test_a_chain_of_shared_files_has_an_end(tmp_path):
    up = '<Import Project="../Directory.Packages.props" />'
    deps, _ = read(tmp_path, {
        "Directory.Packages.props": central(pin("Far", "1.0.0")),
        **{"d/" * n + "Directory.Packages.props": central(pin(f"P{n}", "1.0.0"), before=up)
           for n in range(1, 40)},
        "d/" * 39 + "A.csproj": project(ref("P39"), ref("P25"), ref("Far"))})
    assert [(d.name, d.constraint) for d in deps] == [
        ("P39", "1.0.0"), ("P25", "1.0.0"), ("Far", None)]


def test_one_package_in_very_many_versions_is_linear_to_lock_and_to_export():
    loose = [DependencyRecord(ecosystem="nuget", name="P", constraint=f"1.0.{i}",
                              manifest="A.csproj") for i in range(8_000)]
    locked = [lockfiles.Locked("P", f"2.0.{i}", direct=True) for i in range(8_000)]
    began = time.process_time()
    lockfiles._merge(loose, lockfiles._by_folder(loose), "nuget", "packages.lock.json", locked,
                     set())
    assert all(d.version is None for d in loose[:8_000])
    doc = cyclonedx_document("t", Dependencies(tool="t", dependencies=loose),
                             timestamp=datetime.now(UTC))
    assert time.process_time() - began < 5
    refs = [c["bom-ref"] for c in doc["components"]]
    assert refs[:3] == ["pkg:nuget/P?manifest=A.csproj", "pkg:nuget/P?manifest=A.csproj#2",
                        "pkg:nuget/P?manifest=A.csproj#3"]
    assert len(set(refs)) == len(refs)


@pytest.mark.parametrize("a, b, same", [
    ("1.0.0", "1", True), ("10.0", "10.0.0", True), ("1.00", "1", False), ("1.0.1", "1.0", False),
    ("1" + ".0" * 40_000 + "x", "1.0", False)])
def test_trailing_zeros_are_compared_in_linear_time(a, b, same):
    began = time.process_time()
    assert lockfiles._same_version("nuget", a, b) is same
    assert time.process_time() - began < 1


def test_a_solution_with_a_lockfile_per_project_is_resolved_quickly(tmp_path):
    """NuGet writes one lockfile per project, so many of them is the normal case."""
    lock = nuget_lock(**{f"P{j}": ("Direct" if j < 30 else "Transitive", "1.0.0")
                         for j in range(60)})
    declared = [DependencyRecord(ecosystem="nuget", name=f"P{j}", constraint="1.0.0",
                                 manifest=f"p{i}/A.csproj") for i in range(400) for j in range(30)]
    write(tmp_path, {f"p{i}/packages.lock.json": lock for i in range(400)})
    records = [FileRecord(path=f"p{i}/packages.lock.json", bytes=len(lock), lines=1, language=None,
                          classification=Classification.data, excluded=True,
                          exclusion_reason="lockfile") for i in range(400)]
    began = time.process_time()
    deps, read_, notes = lockfiles.apply_lockfiles(tmp_path, records, declared)
    assert time.process_time() - began < 5
    assert (len(deps), len(read_), notes) == (400 * 60, 400, [])
    assert all(d.version == "1.0.0" for d in deps)


def test_a_very_long_version_in_packages_config_is_dropped_and_named(engagement, tmp_path):
    census, deps, _ = take_in(engagement, tmp_path, {"packages.config": (
        f'<packages><package id="A" version="{"1" * 5_000}" /></packages>')})
    assert [(d.name, d.constraint) for d in deps.dependencies] == [("A", None)]
    assert [n for n in census.notes if "NuGet" in n and "`packages.config`" in n]


# --- what is seen and not read ------------------------------------------------------------------

@pytest.mark.parametrize("name, text", [
    ("paket.dependencies", "source https://api.nuget.org/v3/index.json\nnuget Serilog\n"),
    ("packages.App.lock.json", nuget_lock(Serilog=("Direct", "3.1.1"))),
    ("props/Common.props", project(ref("Serilog", "3.1.1"), sdk="")),
    ("props/Global.props", project(
        '<GlobalPackageReference Include="Serilog" Version="3.1.1" />', sdk="")),
    ("eng/Versions.targets", project(pin("Serilog", "3.1.1"), sdk="")),
    ("Db.sqlproj", project(ref("Serilog", "3.1.1"))),
    ("App.csproj", project(ref("$(Prefix).Core", "3.1.1"))),
    ("App.csproj", project(ref("Serilog", "1" * 201))),
    ("run.cs", "#!/usr/bin/env dotnet\n#:package Serilog@3.1.1\nusing Serilog;\n"),
    ("bom.cs", "\ufeff#:package Serilog@3.1.1\nusing Serilog;\n"),
    ("run.fsx", '  #r "nuget: Serilog, 3.1.1"\n'),
    ("run.csx", '#r "nuget:Serilog/3.1.1"\n'),
    ("global.json", '{"msbuild-sdks": {"MSTest.Sdk": "3.6.4"}}')])
def test_a_form_that_is_not_read_is_named(engagement, tmp_path, name, text):
    census, _, _ = take_in(engagement, tmp_path, {"src/main.cs": "class A {}\n", name: text})
    [note] = [n for n in census.notes if "NuGet" in n]
    assert note == (f"NuGet packages declared in a form that is not read, in 1 file: `{name}`. "
                    "The dependency count and the SBOM may miss them.")


def test_the_note_is_capped_and_absent_where_nothing_is_missed(engagement, tmp_path):
    census, _, _ = take_in(engagement, tmp_path, {
        f"d{i}/paket.dependencies": "nuget A\n" for i in range(7)})
    [note] = [n for n in census.notes if "NuGet" in n]
    assert "in 7 files: " in note and note.count("`") == 10 and " and 2 more. " in note
    census, _, _ = take_in(engagement, tmp_path, {
        "App.csproj": project(ref("Serilog", "3.1.1")), "global.json": '{"sdk": {}}',
        "Common.props": project(sdk=""), "a.cs": 'var s = "x";\n// see #:package\n',
        "packages.lock.json": nuget_lock(Serilog=("Direct", "3.1.1")),
        "node_modules/x/paket.dependencies": "nuget A\n"}, "clean")
    assert [n for n in census.notes if "NuGet" in n] == []


# --- the rest of the run ------------------------------------------------------------------------

def test_only_a_tool_that_may_name_nuget_packages_reruns(engagement, tmp_path, monkeypatch):
    for name, files in {"net": {"a.cs": "class A {}\n"}, "py": {"a.py": "x = 1\n"},
                        "xml": {"web.config": "<configuration/>\n"},
                        "ios": {"App.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n{}\n"}}.items():
        ingest_tool(engagement, name, str(write(tmp_path / name, files)), "files")

    def hashes() -> dict[str, str]:
        return {t: InventoryPhase().inputs_hash(build_context(engagement, t))
                for t in ("net", "py", "xml", "ios")}
    before = hashes()
    monkeypatch.setattr(inventory, "NUGET", "changed")
    after = hashes()
    assert [t for t in before if before[t] != after[t]] == ["net"]


def test_the_registry_check_says_why_nuget_is_left_out(monkeypatch):
    monkeypatch.delenv(registry.DISABLE_ENV, raising=False)
    found = registry.check_registry(
        [DependencyRecord(ecosystem="nuget", name="A", constraint="1.0.0", manifest="A.csproj")],
        {"offline": False, "registry_check": True})
    assert found.note and "nuget not checked: its private feeds" in found.note
    assert found.missing == []
