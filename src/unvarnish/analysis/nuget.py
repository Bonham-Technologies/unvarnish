"""NuGet dependencies, read offline from .NET project files (UNVAR-289).

A project file (`.csproj`, `.fsproj`, `.vbproj`) names its packages in `PackageReference` items,
an older one in the `packages.config` beside it. A version may be kept away from the reference: in
the nearest `Directory.Packages.props` at or above the project (central package management), in
an `Update` item, or in a property. MSBuild is not run: items are read as written, conditions are
not evaluated, and a version is filled in only where the files say one thing.

Every file is the vetted repository's, so none is trusted. Shared files are looked up among the
census's own records, never on the disk, so the search ends at the source root and no `Import` is
followed. The text that is checked for a document type is the text that is parsed: a document
with one is refused, so no entity is ever declared, let alone expanded."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

from unvarnish.analysis.languages import NUGET_LOCK_RE, Classification
from unvarnish.schemas.inventory import DependencyRecord, FileRecord
from unvarnish.util.plural import plural

PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
CENTRAL = "directory.packages.props"
BUILD_PROPS = "directory.build.props"
BUILD_TARGETS = "directory.build.targets"
SHARED = frozenset({CENTRAL, BUILD_PROPS, BUILD_TARGETS})
CONFIG_RE = re.compile(r"packages(?:\..{1,200})?\.config")  # packages.<project>.config too
SCRIPT_SUFFIXES = (".csx", ".fsx")
MAX_XML_BYTES = 5 * 1024 * 1024
MAX_HEAD_BYTES = 64 * 1024  # `#:package` stands before a file's first line of code
MAX_VERSION_CHARS = 200
MAX_PROPERTY_CHARS = 100
MAX_CENTRAL = 10  # versions one central file may give one package
MAX_CHAIN = 20  # shared files of one name, each importing the next, that a project uses
MAX_NAMED = 5  # files one note names
ID_RE = re.compile(r"\w[\w.-]{0,99}")  # NuGet's own limit is 100 characters
PROPERTY_RE = re.compile(r"\$\(([\w.-]{1,100})\)")
# The parser writes a namespace out again for every tag in it, so a long one on a file of small
# tags would take hours. MSBuild's own has 51 characters. Either quote may hold the other one.
NAMESPACE_RE = re.compile(
    r"""xmlns(?::[^\s=]{200}|(?::[^\s=]{0,199}+)?+\s*+=\s*+(?:"[^"]{300}|'[^']{300}))""")
DIRECTIVE_RE = re.compile(r"(?m)^#:package\b")
SCRIPT_RE = re.compile(r'(?mi)^[ \t]*+#r[ \t]++"nuget:')


class Refused(ValueError):
    """A file this module will not parse; its message is written here, never by the file."""


@dataclass
class Reference:
    """One `PackageReference`, `GlobalPackageReference` or `packages.config` entry."""
    names: list[str]
    version: str | None
    dev: bool = False


@dataclass
class Document:
    """What one MSBuild file says about packages. Names are compared without case."""
    references: list[Reference] = field(default_factory=list)
    updates: dict[str, str] = field(default_factory=dict)  # name -> the last `Update` version
    guarded: dict[str, str] = field(default_factory=dict)  # the first under a condition
    central: dict[str, list[str]] = field(default_factory=dict)  # name -> distinct versions
    properties: dict[str, set[str]] = field(default_factory=dict)
    imports: set[str] = field(default_factory=set)  # the SHARED names an Import mentions
    unread: bool = False  # it names a package or a version this module cannot make out


def _basename(path: str) -> str:
    return PurePosixPath(path).name.lower()


def is_manifest(path: str) -> bool:
    """Whether the inventory reads NuGet packages from a file of this name."""
    name = _basename(path)
    return (name in SHARED or name.endswith(PROJECT_SUFFIXES)
            or CONFIG_RE.fullmatch(name) is not None)


def _other_msbuild(name: str) -> bool:
    return (name.endswith((".props", ".targets", "proj"))
            and not name.endswith(".pbxproj"))  # Xcode's, in most iOS tools


def may_hold_nuget(path: str) -> bool:
    """Whether a file of this name can change what this module reads or notes, which decides
    whether a tool is inventoried again."""
    name = _basename(path)
    return (is_manifest(path) or _other_msbuild(name) or name.endswith((".cs", *SCRIPT_SUFFIXES))
            or name in ("paket.dependencies", "global.json")
            or NUGET_LOCK_RE.fullmatch(name) is not None)


# --- XML ----------------------------------------------------------------------------------------

def _root(text: str) -> ElementTree.Element:
    """The document's root. The string checked is the string parsed: given bytes, the parser
    would follow an encoding declaration or a byte order mark the check never saw."""
    if "<!DOCTYPE" in text:
        raise Refused("it declares a document type, which no project file needs")
    if NAMESPACE_RE.search(text):
        raise Refused("it declares a namespace over 300 characters long")
    try:
        return ElementTree.fromstring(text.removeprefix("\ufeff"))
    except ElementTree.ParseError as exc:  # its message can quote the file
        raise Refused(f"not well-formed XML, line {exc.position[0]}") from None


def _local(tag: object) -> str:
    """A tag without its namespace, lower case; "" for a comment or an instruction."""
    return tag.rpartition("}")[2].lower() if isinstance(tag, str) else ""


def _walk(root: ElementTree.Element) -> Iterator[tuple[ElementTree.Element, str, bool]]:
    """(element, its parent's name, whether a Condition guards it or an ancestor), in document
    order and without recursion, however deep the file nests."""
    stack = [(root, "", False)]
    while stack:
        el, parent, guarded = stack.pop()
        guarded = guarded or _local(el.tag) in ("when", "otherwise") or any(
            _local(k) == "condition" for k in el.attrib)
        yield el, parent, guarded
        here = _local(el.tag)
        stack += [(child, here, guarded) for child in reversed(el)]


def _metadata(el: ElementTree.Element, name: str) -> str | None:
    """An item's metadata, written as an attribute or as a child element."""
    for key, value in el.attrib.items():
        if _local(key) == name and value.strip():
            return value.strip()
    for child in el:
        if _local(child.tag) == name and (child.text or "").strip():
            return (child.text or "").strip()
    return None


def _msbuild(text: str) -> Document:
    doc = Document()
    for el, parent, guarded in _walk(_root(text)):
        tag = _local(el.tag)
        if parent == "propertygroup":
            value = (el.text or "").strip()
            doc.properties.setdefault(tag, set()).add(value[:MAX_PROPERTY_CHARS + 1])
        elif tag == "import":
            target = (_metadata(el, "project") or "").lower()
            doc.imports |= {name for name in SHARED if name in target}
        elif tag in ("packagereference", "globalpackagereference", "packageversion"):
            _item(doc, el, tag, guarded)
    return doc


def _item(doc: Document, el: ElementTree.Element, tag: str, guarded: bool) -> None:
    version = _metadata(el, "versionoverride") or _metadata(el, "version")
    if version and len(version) > MAX_VERSION_CHARS:
        version, doc.unread = None, True
    include = _metadata(el, "include")
    names = [n for n in (p.strip() for p in (include or _metadata(el, "update") or "").split(";"))
             if n]
    if tag == "packageversion":
        for n in names:
            versions = doc.central.setdefault(n.lower(), [])
            if version and not guarded and not include:
                versions[:] = [version]  # an Update replaces what was there
            elif version and version not in versions:
                if len(versions) < MAX_CENTRAL:
                    versions.append(version)
                else:
                    doc.unread = True
    elif include:
        doc.references.append(Reference(names, version, dev=tag == "globalpackagereference"))
    elif version:
        for n in names:
            if guarded:
                doc.guarded.setdefault(n.lower(), version)
            else:
                doc.updates[n.lower()] = version


def _packages_config(text: str) -> Document:
    root = _root(text)
    if _local(root.tag) != "packages":
        return Document()
    doc = Document()
    for el in root:
        if _local(el.tag) != "package" or not (name := _metadata(el, "id")):
            continue
        version = _metadata(el, "version")
        if version and len(version) > MAX_VERSION_CHARS:
            version, doc.unread = None, True
        doc.references.append(Reference(
            [name], version, dev=(_metadata(el, "developmentdependency") or "").lower() == "true"))
    return doc


def _parse(name: str, text: str) -> Document:
    return (_packages_config if CONFIG_RE.fullmatch(name) else _msbuild)(text)


# --- versions kept in another file --------------------------------------------------------------

class _Files:
    """The census's MSBuild files, each parsed once, and the shared ones a folder uses."""

    def __init__(self, source_root: Path, files: Iterable[FileRecord]) -> None:
        self.failures: list[str] = []
        self.documents: dict[str, Document] = {}
        self._shared: dict[tuple[str, str], Document] = {}
        for rec in files:
            if rec.excluded or not is_manifest(rec.path):
                continue
            name = _basename(rec.path)
            try:
                if rec.bytes > MAX_XML_BYTES:
                    raise Refused(f"{rec.bytes / 1_048_576:.0f} MB, over the "
                                  f"{MAX_XML_BYTES // 1_048_576} MB limit")
                text = (source_root / rec.path).read_text(encoding="utf-8", errors="replace")
                doc = _parse(name, text)
            except Exception as exc:  # one bad manifest never kills a run
                why = str(exc) if isinstance(exc, Refused) else type(exc).__name__
                self.failures.append(f"{rec.path}: could not parse manifest ({why})")
                continue
            self.documents[rec.path] = doc
            if name in SHARED:
                self._shared.setdefault((PurePosixPath(rec.path).parent.as_posix(), name), doc)

    def chain(self, path: str, name: str) -> list[Document]:
        """The shared file MSBuild uses for a project: the nearest one at or above its folder,
        then the next one up for as long as each imports a file of its own name."""
        out: list[Document] = []
        folder = path
        while folder != "." and len(out) < MAX_CHAIN:
            folder = folder.rpartition("/")[0] or "."
            doc = self._shared.get((folder, name))
            if doc is not None:
                out.append(doc)
                if name not in doc.imports:
                    break
        return out


def _resolved(version: str, scopes: list[Document]) -> str:
    """The version with each `$(Name)` replaced by the one literal value the nearest file that
    sets the property gives it; one that has none, or several, stays as written."""
    def value(m: re.Match) -> str:
        for doc in scopes:
            if values := doc.properties.get(m[1].lower()):
                first = next(iter(values))
                literal = first and "$(" not in first and len(first) <= MAX_PROPERTY_CHARS
                return first if literal and len(values) == 1 else m[0]
        return m[0]
    filled = PROPERTY_RE.sub(value, version)
    return filled if len(filled) <= MAX_VERSION_CHARS else version


@dataclass
class _Scope:
    """The files that can give one manifest's references their version, nearest first."""
    props: list[Document]
    targets: list[Document]
    central: list[Document]
    # each version as written -> resolved, so one that many packages share is resolved once
    own: dict[str, str] = field(default_factory=dict)
    shared: dict[str, str] = field(default_factory=dict)


def _versions(name: str, written: str | None, doc: Document, scope: _Scope) -> list[str | None]:
    """The version a reference resolves to: its own, as the project's and then
    Directory.Build.targets's `Update` items leave it, else the central one. An `Update` under a
    condition only fills in a missing version. MSBuild reads a central version the project or
    Directory.Build.targets sets after the central file, so theirs wins. More than one
    where conditions pick between central versions, [None] where no file states one."""
    key = name.lower()
    version = written
    for source in (doc, *reversed(scope.targets)):  # MSBuild reads the nearest targets last
        version = source.updates.get(key) or version or source.guarded.get(key)
    if version:
        if version not in scope.own:
            scope.own[version] = _resolved(version, [doc, *scope.central, *scope.props])
        return [scope.own[version]]
    for source in (*scope.targets, doc, *scope.central, *scope.props):
        if stated := source.central.get(key):
            # a shared file cannot see a property the project sets after it
            known, files = ((scope.own, [doc]) if source is doc else (scope.shared, []))
            for v in stated:
                if v not in known:
                    known[v] = _resolved(v, [*files, *scope.central, *scope.props])
            return list(dict.fromkeys(known[v] for v in stated))
    return [None]


def read_manifests(source_root: Path, files: list[FileRecord],
                   ) -> tuple[list[DependencyRecord], list[str]]:
    """(the packages every NuGet manifest declares, failures): one record per manifest, package
    and version. Never raises."""
    parsed = _Files(source_root, files)
    out: list[DependencyRecord] = []
    for path, doc in parsed.documents.items():
        if not doc.references:
            continue
        scope = _Scope(props=parsed.chain(path, BUILD_PROPS),
                       targets=parsed.chain(path, BUILD_TARGETS),
                       central=parsed.chain(path, CENTRAL))
        seen: set[tuple[str, str | None, bool]] = set()
        for ref in doc.references:
            for name in ref.names:
                key = (name.lower(), ref.version, ref.dev)
                if key in seen or not ID_RE.fullmatch(name):
                    continue
                seen.add(key)
                out += [DependencyRecord(ecosystem="nuget", name=name, constraint=version,
                                         manifest=path, dev=ref.dev)
                        for version in _versions(name, ref.version, doc, scope)]
    return _distinct(out), parsed.failures


def _distinct(records: list[DependencyRecord]) -> list[DependencyRecord]:
    """One record per manifest, package and version; a dev one only where every one is."""
    out: dict[tuple, DependencyRecord] = {}
    for rec in records:
        have = out.setdefault((rec.manifest, rec.name.lower(), rec.constraint), rec)
        have.dev = have.dev and rec.dev
    return list(out.values())


# --- forms seen but not read --------------------------------------------------------------------

def _unread(source_root: Path, rec: FileRecord) -> bool:
    """Whether a file declares NuGet packages in a form this module does not read."""
    name = _basename(rec.path)
    if name == "paket.dependencies" or (name != "packages.lock.json"
                                        and NUGET_LOCK_RE.fullmatch(name)):
        return True
    path = source_root / rec.path
    if is_manifest(rec.path):
        if rec.bytes > MAX_XML_BYTES:
            return False  # a failure already says so
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            doc = _parse(name, text)
        except Exception:  # read_manifests has noted it
            return False
        return doc.unread or any(not ID_RE.fullmatch(n) for r in doc.references for n in r.names)
    if not (_other_msbuild(name) or name.endswith((".cs", *SCRIPT_SUFFIXES))
            or name == "global.json"):
        return False
    with path.open("rb") as fh:
        text = fh.read(MAX_HEAD_BYTES if name.endswith(".cs")
                       else MAX_XML_BYTES).decode("utf-8-sig", "replace")
    if name.endswith(".cs"):
        return DIRECTIVE_RE.search(text) is not None
    if name.endswith(SCRIPT_SUFFIXES):
        return SCRIPT_RE.search(text) is not None
    if name == "global.json":
        return '"msbuild-sdks"' in text
    low = text.lower()
    return any(tag in low for tag in ("<packagereference", "<globalpackagereference",
                                      "<packageversion"))


def unread_note(source_root: Path, files: Iterable[FileRecord]) -> str | None:
    """One "Not analysed" line naming the tool's files that declare NuGet packages in a form
    left out, or None."""
    from unvarnish.render.markdown import code_span

    found = []
    for rec in files:
        lock = rec.exclusion_reason == "lockfile"
        if (rec.excluded and not lock) or rec.classification in (Classification.vendored,
                                                                 Classification.binary):
            continue
        try:
            if may_hold_nuget(rec.path) and _unread(source_root, rec):
                found.append(rec.path)
        except OSError:
            continue
    if not found:
        return None
    more = len(found) - MAX_NAMED
    names = ", ".join(code_span(p) for p in found[:MAX_NAMED])
    return (f"NuGet packages declared in a form that is not read, in "
            f"{plural(len(found), 'file')}: {names}{f' and {more} more' if more > 0 else ''}. "
            "The dependency count and the SBOM may miss them.")
