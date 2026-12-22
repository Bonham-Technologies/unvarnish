"""Macro workbooks read module by module (UNVAR-181), with olefile and the standard library.

An Excel macro workbook (`.xlsm`, `.xlsb`, `.xls`) or a Word macro document (`.docm`) holds
its VBA project beside the cells or text it stores: in an OOXML package (a zip) as the part
`xl/vbaProject.bin` or `word/vbaProject.bin`, in a legacy `.xls` as the storage
`_VBA_PROJECT_CUR`. Either way the project is an OLE compound file whose `VBA/dir` stream
lists the modules, and each module's source is stored compressed (MS-OVBA 2.4.1) in its own
stream. olefile reads the compound file; this module decompresses and parses the rest.

`load_workbook` reads one into a `Workbook`. Its *view* is the source of every non-blank
module, in the project's order, each ending in a newline: VBA code only, never a cell, a
document's text, a form's controls or compiled p-code. `Attribute` lines, which the VBA
editor hides, are left out, so line N of a module is the line N the editor shows. Split,
metrics, extract, verify, ask and every text scanner read the view instead of the file, so a
unit's byte and line numbers are offsets into the view; a place in the view maps to a module
and a line within it, which evidence records (`Evidence.vba_module`).

Cell contents never reach a reader: for the four suffixes, `read_file_text` and
`read_file_bytes` return the view, or nothing at all, never the file's own bytes (a raw
`.xls` holds its cell strings in clear). A workbook whose VBA project cannot be read stays
binary, and the inventory lists it under "Not analysed" with the reason; so is a file of
another format (HTML, CSV) saved under one of the suffixes. Nothing is executed and nothing
is fetched."""

from __future__ import annotations

import bisect
import codecs
import io
import re
import struct
import threading
import unicodedata
import zipfile
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import olefile

from unvarnish.analysis.workflows import is_workflow_name, load_workflow
from unvarnish.schemas.finding import Evidence

SUFFIXES = (".xlsm", ".xlsb", ".xls", ".docm")
LANGUAGE = "vba"
# One set of limits for every workbook, each refusing the whole workbook with a note:
MAX_WORKBOOK_BYTES = 64_000_000  # the file on disk, as for notebooks
MAX_VBA_PART_BYTES = 64_000_000  # vbaProject.bin read out of a zip, however it is declared
MAX_CONTENT_TYPES_BYTES = 1_000_000  # [Content_Types].xml, read only to spot a VBA part
MAX_DIR_BYTES = 1_000_000  # the decompressed `dir` stream
MAX_MODULE_BYTES = 1_000_000  # one module's decompressed source
MAX_PROJECT_BYTES = 5_000_000  # every module's source together (split's own file limit)
MAX_MODULES = 10_000  # modules in one project (real ones have tens, at most hundreds)
# Compressed stream bytes one project may read, the `dir` stream's included: at most what its
# compound file holds (each stream is read once, from its own sectors), and never more than
# this. The reader lowers it to the container's own size.
MAX_STREAM_READ_BYTES = MAX_VBA_PART_BYTES
MAX_NAME_CHARS = 31  # the VBA editor's limit on a module name
CHUNK_BYTES = 4096  # MS-OVBA: what one compressed chunk decompresses to, at most
# The canonical VBA part of an OOXML package, by suffix.
OOXML_PARTS = {".docm": "word/vbaProject.bin"}
DEFAULT_OOXML_PART = "xl/vbaProject.bin"
OLE_ROOT = "_VBA_PROJECT_CUR"  # the VBA storage of a legacy .xls
ZIP_MAGIC = b"PK\x03\x04"
# Code pages Python knows by another name than cpNNNN.
CODEPAGES = {1200: "utf-16-le", 10000: "mac_roman", 10006: "mac_greek", 10007: "mac_cyrillic",
             10029: "mac_latin2", 10079: "mac_iceland", 10081: "mac_turkish", 65001: "utf-8"}
DEFAULT_CODEPAGE = 1252
# A line the VBA editor never shows (`Attribute VB_Name = "Module1"`), wherever it is.
ATTRIBUTE_RE = re.compile(r"^Attribute\s+[\w.]+\s*=")
# Characters a module name may hold after its first, which must be a letter (VBA identifiers,
# in any script, as localised sheet names are): letters, marks, digits and connectors.
NAME_CATEGORIES = {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd", "Nl", "Pc"}

# `dir` stream record ids (MS-OVBA 2.3.4.2).
PROJECTCODEPAGE = 0x0003
PROJECTVERSION = 0x0009  # its size field says 4, but 6 bytes follow it
DIR_TERMINATOR = 0x0010
MODULENAME = 0x0019
MODULESTREAMNAME = 0x001A
MODULETYPE_PROCEDURAL = 0x0021
MODULETYPE_OTHER = 0x0022  # a document, class or form module
MODULE_TERMINATOR = 0x002B
MODULEOFFSET = 0x0031
MODULESTREAMNAME_UNICODE = 0x0032
MODULENAME_UNICODE = 0x0047


class WorkbookError(ValueError):
    """Why a workbook's VBA project is not read."""


class MisnamedError(WorkbookError):
    """The file has a workbook's name but neither container a workbook comes in."""


@dataclass(frozen=True)
class Module:
    name: str
    kind: str  # "standard", or "document" for a document, class or form module
    source: str  # ends with a newline unless empty; no Attribute lines
    first_line: int = 0  # the view line of its first line; 0 when blank (not in the view)
    byte_start: int = 0  # its bytes in the view
    byte_end: int = 0

    @property
    def lines(self) -> int:
        return self.source.count("\n")


@dataclass(frozen=True)
class Workbook:
    modules: tuple[Module, ...]
    view: str
    _starts: tuple[int, ...] = field(default=(), repr=False)  # first view line of each module
    _names: tuple[str, ...] = field(default=(), repr=False)  # those modules' names

    @property
    def view_bytes(self) -> bytes:
        return self.view.encode("utf-8")

    @property
    def code_modules(self) -> list[Module]:
        return [m for m in self.modules if m.first_line]

    def module(self, name: str) -> Module | None:
        folded = name.casefold()
        return next((m for m in self.modules if m.name.casefold() == folded), None)

    def locate(self, view_line: int) -> tuple[str, int] | None:
        """(module name, line in the module) of a view line, or None outside the view."""
        i = bisect.bisect_right(self._starts, view_line) - 1
        if i < 0:
            return None
        module = self.module(self._names[i])
        if module is None or view_line >= module.first_line + module.lines:
            return None
        return module.name, view_line - module.first_line + 1

    def view_line(self, name: str, line: int) -> int | None:
        module = self.module(name)
        if module is None or not module.first_line or not 1 <= line <= module.lines:
            return None
        return module.first_line + line - 1

    def spans(self, line_start: int, line_end: int | None = None) -> list[tuple[str, int, int]]:
        """View lines as (module, first line, last line) in each module they cover, in view
        order (UNVAR-240); the lines of the spans add up to the view range. Empty when the
        first line is outside the view."""
        out: list[tuple[str, int, int]] = []
        end = line_end if line_end is not None and line_end > line_start else line_start
        line = line_start
        while line <= end and (where := self.locate(line)) is not None:
            name, first = where
            module = self.module(name)
            last = min(first + end - line, module.lines if module else first)
            out.append((name, first, last))
            line += last - first + 1
        return out

    def evidence(self, path: str, line_start: int, line_end: int | None = None,
                 **fields: object) -> Evidence | None:
        """Evidence for view lines, as a module and lines within it; None outside the view.
        A range that runs past its first module stops at that module's last line (`spans`
        gives the rest)."""
        spans = self.spans(line_start, line_end)
        if not spans:
            return None
        name, first, last = spans[0]
        return Evidence(path=path, vba_module=name, line_start=first, line_end=last,
                        **fields)  # type: ignore[arg-type]


def is_workbook(path: str | PurePosixPath | Path) -> bool:
    """Whether a path has one of the four macro workbook suffixes, in any case."""
    return str(path).lower().endswith(SUFFIXES)


# --- MS-OVBA decompression and the dir stream ----------------------------------------------

def decompress(data: bytes, limit: int) -> bytes:
    """An MS-OVBA CompressedContainer's bytes. Raises WorkbookError when it is malformed or
    decompresses to more than `limit` bytes. Each chunk decompresses to at most 4,096 bytes,
    and a copy is a slice, so the work is bounded by the limit."""
    if not data or data[0] != 1:
        raise WorkbookError("bad compressed container signature")
    out = bytearray()
    pos = 1
    while pos < len(data):
        if pos + 2 > len(data):
            raise WorkbookError("truncated compressed chunk")
        header = struct.unpack_from("<H", data, pos)[0]
        if (header >> 12) & 0b111 != 0b011:
            raise WorkbookError("bad compressed chunk signature")
        size = (header & 0x0FFF) + 3
        chunk = data[pos + 2:pos + size]
        pos += size
        start = len(out)
        if not header >> 15:  # stored uncompressed
            out += chunk[:CHUNK_BYTES]
        else:
            i = 0
            while i < len(chunk):
                flags = chunk[i]
                i += 1
                for bit in range(8):
                    if i >= len(chunk):
                        break
                    if not flags >> bit & 1:
                        out.append(chunk[i])
                        i += 1
                        continue
                    if i + 2 > len(chunk):
                        raise WorkbookError("truncated copy token")
                    token = struct.unpack_from("<H", chunk, i)[0]
                    i += 2
                    done = len(out) - start
                    bits = max((done - 1).bit_length(), 4)
                    offset = (token >> (16 - bits)) + 1
                    length = (token & (0xFFFF >> bits)) + 3
                    if offset > done:
                        raise WorkbookError("copy token before its chunk")
                    if done + length > CHUNK_BYTES:
                        raise WorkbookError("compressed chunk larger than 4,096 bytes")
                    source = out[len(out) - offset:len(out) - offset + length]
                    if offset < length:  # overlapping: the copied run repeats
                        source = (source * (length // offset + 1))[:length]
                    out += source
        if len(out) > limit:
            raise WorkbookError(f"over {limit:,} bytes decompressed")
    return bytes(out)


@dataclass
class _Entry:
    name: bytes = b""
    name_unicode: bytes = b""
    stream: bytes = b""
    stream_unicode: bytes = b""
    offset: int = 0
    kind: str = "standard"


def parse_dir(data: bytes) -> tuple[int, list[_Entry]]:
    """(code page, modules) of a decompressed `dir` stream (MS-OVBA 2.3.4.2)."""
    pos = 0
    codepage = DEFAULT_CODEPAGE
    modules: list[_Entry] = []
    current: _Entry | None = None
    while pos + 6 <= len(data):
        rid, size = struct.unpack_from("<HI", data, pos)
        pos += 6
        if rid == PROJECTVERSION:
            size = 6
        if pos + size > len(data):
            raise WorkbookError("truncated dir record")
        value = data[pos:pos + size]
        pos += size
        if rid == PROJECTCODEPAGE and size >= 2:
            codepage = struct.unpack_from("<H", value)[0]
        elif rid == MODULENAME:
            current = _Entry(name=value)
            modules.append(current)
        elif current is None:
            if rid == DIR_TERMINATOR:
                break
            continue
        elif rid == MODULENAME_UNICODE:
            current.name_unicode = value
        elif rid == MODULESTREAMNAME:
            current.stream = value
        elif rid == MODULESTREAMNAME_UNICODE:
            current.stream_unicode = value
        elif rid == MODULEOFFSET and size >= 4:
            current.offset = struct.unpack_from("<I", value)[0]
        elif rid == MODULETYPE_OTHER:
            current.kind = "document"
        elif rid == MODULE_TERMINATOR:
            current = None
        elif rid == DIR_TERMINATOR:
            break
    return codepage, modules


def _codec(codepage: int) -> str:
    name = CODEPAGES.get(codepage, f"cp{codepage}")
    try:
        return codecs.lookup(name).name
    except LookupError:
        return f"cp{DEFAULT_CODEPAGE}"


def _name(entry: _Entry, codec: str) -> str:
    """The module's name, validated: a VBA identifier of at most 31 characters, in any
    script, never a control, bidi or zero-width character (it reaches every document)."""
    name = (entry.name_unicode.decode("utf-16-le", "replace") if entry.name_unicode
            else entry.name.decode(codec, "replace"))
    if (not name or len(name) > MAX_NAME_CHARS
            or not unicodedata.category(name[0]).startswith("L")
            or any(unicodedata.category(c) not in NAME_CATEGORIES for c in name)):
        raise WorkbookError("a module name that is not a VBA identifier")
    return name


def module_source(raw: str) -> str:
    """A module's source as the VBA editor shows it: LF line ends, Attribute lines left out,
    ending with a newline unless empty."""
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    kept = [line for line in lines if not ATTRIBUTE_RE.match(line)]
    return "".join(line + "\n" for line in kept)


class _Budget:
    """Compressed stream bytes a project may still read (`MAX_STREAM_READ_BYTES`)."""

    def __init__(self, limit: int) -> None:
        self.limit = self.left = limit

    def read(self, ole: OleFile, path: list[str]) -> bytes:
        size = ole.get_size(path)  # as declared
        if size > ole.capacity:
            raise WorkbookError(STREAM_TOO_LARGE)
        if size > self.left:
            raise WorkbookError(f"VBA project streams over {self.limit:,} bytes")
        self.left -= size
        with ole.openstream(path) as fh:
            return fh.read(size)


def read_project(ole: OleFile, root: list[str]) -> list[tuple[str, str, str]]:
    """(name, kind, source) of each module of the VBA project under `root`, in order."""
    budget = _Budget(min(MAX_STREAM_READ_BYTES, ole.container_bytes))
    codepage, entries = parse_dir(decompress(budget.read(ole, [*root, "VBA", "dir"]),
                                             MAX_DIR_BYTES))
    if len(entries) > MAX_MODULES:
        raise WorkbookError(f"more than {MAX_MODULES:,} modules")
    codec = _codec(codepage)
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    streams: set[str] = set()
    total = decompressed = 0
    for entry in entries:
        name = _name(entry, codec)
        if name.casefold() in seen:
            raise WorkbookError("two modules with the same name")
        seen.add(name.casefold())
        stream = (entry.stream_unicode.decode("utf-16-le", "replace") if entry.stream_unicode
                  else entry.stream.decode(codec, "replace")) or name
        # compound file names compare without case: one stream read for two modules would
        # cost its reading twice for nothing (a source offset at its end reads as empty)
        if stream.casefold() in streams:
            raise WorkbookError("two modules with one stream")
        streams.add(stream.casefold())
        path = [*root, "VBA", stream]
        if not ole.exists(path):
            raise WorkbookError("a module's stream is missing")
        data = budget.read(ole, path)
        if entry.offset > len(data):
            raise WorkbookError("a module's source offset is past its stream")
        raw = decompress(data[entry.offset:], MAX_MODULE_BYTES)
        # Every decompressed byte counts, Attribute lines included: modules of nothing but
        # Attribute lines leave an empty view, yet each costs its decompression.
        decompressed += len(raw)
        source = module_source(raw.decode(codec, "replace"))
        total += len(source.encode("utf-8"))
        if max(total, decompressed) > MAX_PROJECT_BYTES:
            raise WorkbookError(f"VBA source over {MAX_PROJECT_BYTES:,} bytes")
        out.append((name, entry.kind, source))
    return out


# --- containers -----------------------------------------------------------------------------

class OleFile(olefile.OleFileIO):
    """olefile, refusing a stream whose declared size is more than the compound file holds.

    olefile only logs that defect, then reads as many sectors as the size says, following
    the sector chain round a loop if it has one: a small crafted file could claim gigabytes.
    Every stream olefile opens (the directory, the MiniFAT, the mini stream, each module's)
    goes through `_open`, so none is read past its file. `open_ole` also checks the header's
    FAT size before olefile reads the FAT."""

    container_bytes: int = 0

    @property
    def capacity(self) -> int:
        """The most a stream can hold: every sector the file has (olefile keeps the FAT to
        the sectors in the file)."""
        return len(self.fat) * self.sectorsize

    def _open(self, start, size=olefile.olefile.UNKNOWN_SIZE, force_FAT=False):  # noqa: N803
        if size != olefile.olefile.UNKNOWN_SIZE and size > self.capacity:
            raise WorkbookError(STREAM_TOO_LARGE)
        return super()._open(start, size, force_FAT)


HEADER_BYTES = 512
STREAM_TOO_LARGE = "corrupt (a stream larger than the file)"


def open_ole(source: Path | bytes) -> OleFile:
    """A compound file, from a path or from bytes, once its header's FAT fits in it: olefile
    reads and concatenates every FAT sector the header names, a DIFAT loop included."""
    if isinstance(source, bytes):
        head, size = source[:HEADER_BYTES], len(source)
    else:
        with source.open("rb") as fh:
            head = fh.read(HEADER_BYTES)
        size = source.stat().st_size
    if len(head) < HEADER_BYTES:
        raise WorkbookError("corrupt (truncated header)")
    shift = struct.unpack_from("<H", head, 0x1E)[0]
    fat_sectors = struct.unpack_from("<I", head, 0x2C)[0]
    if shift not in (9, 12):
        raise WorkbookError("corrupt (bad sector size)")
    if fat_sectors > max(size - HEADER_BYTES, 0) // (1 << shift) + 1:
        raise WorkbookError("corrupt (FAT larger than the file)")
    ole = OleFile(io.BytesIO(source) if isinstance(source, bytes) else str(source))
    ole.container_bytes = size
    return ole


def _from_ole(ole: OleFile, root: list[str]) -> list[tuple[str, str, str]] | None:
    """The modules of an OLE container's VBA project at `root`; None without one."""
    if ole.exists("EncryptedPackage"):
        raise WorkbookError("encrypted")
    if ole.exists([*root, "VBA", "dir"]):
        return read_project(ole, root)
    if any(len(e) >= 2 and [p.lower() for p in e[-2:]] == ["vba", "dir"]
           for e in ole.listdir(streams=True, storages=False)):
        raise WorkbookError("a VBA project at a place this reader does not read")
    return None


def _from_zip(path: Path) -> list[tuple[str, str, str]] | None:
    """The modules of an OOXML package's VBA part; None without one."""
    canonical = OOXML_PARTS.get(path.suffix.lower(), DEFAULT_OOXML_PART)
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        # Office writes one VBA part. With two, whatever the case or slashes of their names,
        # Excel may run one and this reader show the other, so neither is read (UNVAR-216).
        projects = [i for i in infos if i.filename.lower().endswith("vbaproject.bin")]
        if len(projects) > 1:
            raise WorkbookError("more than one VBA project part")
        part = next((i for i in projects if i.filename.lower() == canonical.lower()), None)
        if part is None:
            types = next((i for i in infos if i.filename == "[Content_Types].xml"), None)
            declared = False
            if types is not None:
                with z.open(types) as fh:
                    declared = b"vbaproject" in fh.read(MAX_CONTENT_TYPES_BYTES).lower()
            if projects or declared:
                raise WorkbookError("a VBA project at a place this reader does not read")
            return None
        if part.file_size > MAX_VBA_PART_BYTES:
            raise WorkbookError(f"VBA project over {MAX_VBA_PART_BYTES:,} bytes")
        with z.open(part) as fh:
            data = fh.read(MAX_VBA_PART_BYTES + 1)  # a declared size can lie
        if len(data) > MAX_VBA_PART_BYTES:
            raise WorkbookError(f"VBA project over {MAX_VBA_PART_BYTES:,} bytes")
    if not data.startswith(olefile.MAGIC):
        raise WorkbookError("the VBA project is not an OLE file")
    with open_ole(data) as ole:
        return _from_ole(ole, [])


def parse_workbook(path: Path) -> Workbook | None:
    """The workbook at `path`, or None when it holds no VBA project. Raises WorkbookError
    when it holds one that cannot be read (MisnamedError when the file is neither a zip nor
    an OLE file), and OSError when the file cannot be opened at all; any error while its
    container is parsed is a WorkbookError."""
    with path.open("rb") as fh:
        head = fh.read(8)
    try:
        if head.startswith(ZIP_MAGIC):
            modules = _from_zip(path)
        elif head == olefile.MAGIC:
            with open_ole(path) as ole:
                modules = _from_ole(ole, [OLE_ROOT])
        else:
            if not head:
                return None  # an empty file holds nothing to miss
            raise MisnamedError("neither a zip package nor an OLE file")
    except WorkbookError:
        raise
    except Exception as exc:  # olefile, zipfile and struct on a corrupt file, a deep tree;
        # olefile's own errors are OSError subclasses, so an OSError here is a corrupt
        # container, not a file that cannot be opened (that failed above)
        raise WorkbookError(f"corrupt ({type(exc).__name__})") from exc
    if modules is None:
        return None
    return _build(modules)


def _build(modules: list[tuple[str, str, str]]) -> Workbook:
    built: list[Module] = []
    view: list[str] = []
    line = 1
    offset = 0
    starts: list[int] = []
    names: list[str] = []
    for name, kind, source in modules:
        if not source.strip():
            built.append(Module(name=name, kind=kind, source=source))
            continue
        size = len(source.encode("utf-8"))
        built.append(Module(name=name, kind=kind, source=source, first_line=line,
                            byte_start=offset, byte_end=offset + size))
        starts.append(line)
        names.append(name)
        view.append(source)
        line += source.count("\n")
        offset += size
    return Workbook(modules=tuple(built), view="".join(view), _starts=tuple(starts),
                    _names=tuple(names))


# Parsed workbooks by (path, size, mtime): inventory, scan, split, extract and verify each read
# the same workbook in one process.
_cache: OrderedDict[tuple[str, int, int], Workbook | WorkbookError | None] = OrderedDict()
_cache_lock = threading.Lock()
CACHE_SIZE = 16


def _load(path: Path) -> Workbook | WorkbookError | None:
    if not is_workbook(path):
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size > MAX_WORKBOOK_BYTES:
        return WorkbookError(f"larger than {MAX_WORKBOOK_BYTES:,} bytes")
    key = (str(path), st.st_size, st.st_mtime_ns)
    with _cache_lock:
        if key in _cache:
            _cache.move_to_end(key)
            return _cache[key]
    try:
        result: Workbook | WorkbookError | None = parse_workbook(path)
    except WorkbookError as exc:
        result = exc
    except OSError:
        return None
    with _cache_lock:
        _cache[key] = result
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)
    return result


def load_workbook(path: Path) -> Workbook | None:
    """The workbook at `path` with its VBA modules, or None when it is not a macro workbook,
    holds no VBA project, or one that cannot be read (`workbook_problem` says why)."""
    result = _load(path)
    return result if isinstance(result, Workbook) else None


def workbook_problem(path: Path) -> str | None:
    """Why a macro workbook's VBA project is not read; None when it is read, when it holds
    none (`misnamed_workbook` tells a file that is no workbook), or when the path is not a
    macro workbook."""
    result = _load(path)
    if isinstance(result, MisnamedError):
        return None
    return str(result) if isinstance(result, WorkbookError) else None


def misnamed_workbook(path: Path) -> bool:
    """Whether a file with a macro workbook's suffix is another format (HTML, CSV, a script)
    saved under that name, judged by its first bytes alone. It is read as nothing."""
    return isinstance(_load(path), MisnamedError)


# --- the read seam --------------------------------------------------------------------------

def read_file_bytes(path: Path) -> bytes:
    """What every reader of a census file reads: a macro workbook's view (its VBA modules,
    never its cells), or nothing when it has none that is read; an n8n export's view (its
    nodes, redacted: UNVAR-232) when it reads; any other file's bytes."""
    if is_workbook(path):
        wb = load_workbook(path)
        return wb.view_bytes if wb is not None else b""
    if is_workflow_name(path) and (wf := load_workflow(path)) is not None:
        return wf.view_bytes
    return path.read_bytes()


def read_file_text(path: Path) -> str:
    """`read_file_bytes` as text, invalid UTF-8 replaced, as the text readers read files."""
    if is_workbook(path):
        wb = load_workbook(path)
        return wb.view if wb is not None else ""
    if is_workflow_name(path) and (wf := load_workflow(path)) is not None:
        return wf.view
    return path.read_text(encoding="utf-8", errors="replace")
