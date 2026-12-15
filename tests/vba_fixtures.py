"""Fixture macro workbooks for UNVAR-181, built at run time: no binary file is tracked.

A minimal compound file (CFB v3) writer, MS-OVBA compression with literal tokens only, and a
`dir` stream writer: enough for olefile and the reader to see the VBA project Excel and Word
write. Every workbook also holds cell or document text planted as MARKERS (a card number, a
host name, an e-mail address, a key-shaped string): none may reach a model prompt, an
artifact, a document or `ask`."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

CARD = "4111 1111 1111 1111"
CELL_HOST = "ledger.corp.internal"
CELL_EMAIL = "cfo.private@example.org"
CELL_KEY = "CELLKEY-" + "Q7Z9X2W4R6T8Y1P3"
MARKERS = (CARD, CELL_HOST, CELL_EMAIL, CELL_KEY)
CELLS = f"<c><v>{CARD}</v></c><c><v>{CELL_HOST}</v></c><c><v>{CELL_EMAIL}</v></c>" \
        f"<c><v>{CELL_KEY}</v></c>"

DB_URL = "postgres://admin:hunter2@db.internal:5432/expenses"
MODULE1 = (
    'Attribute VB_Name = "Module1"\n'
    "Option Explicit\n"
    f'Private Const DB_URL As String = "{DB_URL}"\n'
    "\n"
    "Sub Refresh()\n"
    "    Dim conn As Object\n"
    '    Set conn = CreateObject("ADODB.Connection")\n'
    "    conn.Open DB_URL\n"
    '    Shell "cmd /c del C:\\tmp\\report.csv"\n'
    "End Sub\n"
)
THIS_WORKBOOK = (
    'Attribute VB_Name = "ThisWorkbook"\n'
    'Attribute VB_Base = "0{00020819-0000-0000-C000-000000000046}"\n'
    "Private Sub Workbook_Open()\n"
    "    Refresh\n"
    "End Sub\n"
)
SHEET1 = 'Attribute VB_Name = "Sheet1"\n'  # a document module with no code: not in the view
MODULES: list[tuple[str, str, str]] = [("Module1", "std", MODULE1),
                                       ("ThisWorkbook", "doc", THIS_WORKBOOK),
                                       ("Sheet1", "doc", SHEET1)]

FREE, END, FATSECT, NOSTREAM = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF


def compress(data: bytes) -> bytes:
    """An MS-OVBA CompressedContainer of literal tokens only (each chunk <= 3,640 bytes)."""
    out = bytearray(b"\x01")
    for c in range(0, len(data) or 1, 3640):
        part = data[c:c + 3640]
        body = bytearray()
        for i in range(0, len(part), 8):
            body.append(0)
            body += part[i:i + 8]
        out += struct.pack("<H", 0x8000 | 0x3000 | (len(body) + 2 - 3)) + body
    return bytes(out)


def _rec(rid: int, value: bytes = b"") -> bytes:
    return struct.pack("<HI", rid, len(value)) + value


def dir_stream(modules: list[tuple[str, str, str]], codepage: int = 1252,
               unicode_names: bool = True) -> bytes:
    enc = f"cp{codepage}"
    d = bytearray()
    d += _rec(0x01, struct.pack("<I", 1)) + _rec(0x4A, struct.pack("<I", 3))
    d += _rec(0x02, struct.pack("<I", 0x409)) + _rec(0x14, struct.pack("<I", 0x409))
    d += _rec(0x03, struct.pack("<H", codepage)) + _rec(0x04, b"VBAProject")
    d += _rec(0x05) + _rec(0x40) + _rec(0x06) + _rec(0x3D)
    d += _rec(0x07, struct.pack("<I", 0)) + _rec(0x08, struct.pack("<I", 0))
    d += struct.pack("<HIIH", 0x09, 4, 1, 0)  # PROJECTVERSION: says 4, holds 6
    d += _rec(0x0C) + _rec(0x3C)
    d += _rec(0x0F, struct.pack("<H", len(modules))) + _rec(0x13, struct.pack("<H", 0xFFFF))
    for name, kind, _ in modules:
        n = name.encode(enc, "replace")
        u = name.encode("utf-16-le")
        d += _rec(0x19, n) + (_rec(0x47, u) if unicode_names else b"")
        d += _rec(0x1A, n) + (_rec(0x32, u) if unicode_names else b"")
        d += _rec(0x1C) + _rec(0x48) + _rec(0x31, struct.pack("<I", 0))
        d += _rec(0x1E, struct.pack("<I", 0)) + _rec(0x2C, struct.pack("<H", 0xFFFF))
        d += _rec(0x21 if kind == "std" else 0x22) + _rec(0x2B)
    d += _rec(0x10)
    return bytes(d)


def cfb(entries: list[tuple[tuple[str, ...], bytes]]) -> bytes:
    """A CFB v3 compound file holding `entries`: (storage path..., stream name) -> bytes."""
    tree: dict = {"kids": {}, "data": None}
    for path, data in entries:
        node = tree
        for part in path[:-1]:
            node = node["kids"].setdefault(part, {"kids": {}, "data": None})
        node["kids"][path[-1]] = {"kids": {}, "data": data}
    nodes: list[list] = []  # name, node, left, right, child

    def add(name: str, node: dict) -> int:
        nodes.append([name, node, NOSTREAM, NOSTREAM, NOSTREAM])
        return len(nodes) - 1

    def build(idx: int) -> None:
        kids = sorted(nodes[idx][1]["kids"].items(),
                      key=lambda kv: (len(kv[0]), kv[0].upper()))
        ids = [add(k, v) for k, v in kids]
        for a, b in zip(ids, ids[1:], strict=False):
            nodes[a][3] = b  # a right-sibling chain: a valid, if unbalanced, tree
        if ids:
            nodes[idx][4] = ids[0]
        for i in ids:
            build(i)

    add("Root Entry", tree)
    build(0)
    mini = bytearray()
    minifat: list[int] = []
    big: list[int] = []
    starts: dict[int, int] = {}
    for i, (_, node, *_rest) in enumerate(nodes):
        data = node["data"]
        if data is None or i == 0:
            continue
        if len(data) < 4096:
            n = (len(data) + 63) // 64
            s = len(mini) // 64
            starts[i] = s if data else END
            mini += data + b"\0" * (n * 64 - len(data))
            minifat += [s + k + 1 for k in range(n - 1)] + ([END] if n else [])
        else:
            big.append(i)
    sectors: list[bytes] = []
    fat: list[int] = []

    def alloc(blob: bytes) -> int:
        n = max(1, (len(blob) + 511) // 512)
        s = len(sectors)
        for k in range(n):
            sectors.append(blob[k * 512:(k + 1) * 512].ljust(512, b"\0"))
        fat.extend([s + k + 1 for k in range(n - 1)] + [END])
        return s

    ministart = alloc(bytes(mini)) if mini else END
    mf = b"".join(struct.pack("<I", x) for x in minifat)
    mf += struct.pack("<I", FREE) * ((-len(minifat)) % 128)
    minifat_start = alloc(mf) if minifat else END
    minifat_n = (len(mf) + 511) // 512 if minifat else 0
    for i in big:
        starts[i] = alloc(nodes[i][1]["data"])
    d = bytearray()
    for i, (name, node, left, right, child) in enumerate(nodes):
        u = name.encode("utf-16-le") + b"\0\0"
        typ = 5 if i == 0 else (2 if node["data"] is not None else 1)
        if i == 0:
            start, size = ministart, len(mini)
        elif typ == 2:
            start, size = starts[i], len(node["data"])
        else:
            start, size = 0, 0
        d += u.ljust(64, b"\0") + struct.pack("<HBBIII", len(u), typ, 1, left, right, child)
        d += b"\0" * 36 + struct.pack("<IQ", start, size)
    empty = b"\0" * 64 + struct.pack("<HBBIII", 0, 0, 0, NOSTREAM, NOSTREAM, NOSTREAM)
    d += (empty + b"\0" * 52) * ((-len(nodes)) % 4)
    dir_start = alloc(bytes(d))
    nfat = 1
    while len(sectors) + nfat > nfat * 128:
        nfat += 1
    fat_start = len(sectors)
    fat += [FATSECT] * nfat
    fat += [FREE] * (nfat * 128 - len(fat))
    fb = b"".join(struct.pack("<I", x) for x in fat)
    for k in range(nfat):
        sectors.append(fb[k * 512:(k + 1) * 512])
    difat = [fat_start + k for k in range(nfat)] + [FREE] * (109 - nfat)
    header = (bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 16
              + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
              + struct.pack("<IIIIIIIII", 0, nfat, dir_start, 0, 4096, minifat_start,
                            minifat_n, END, 0)
              + b"".join(struct.pack("<I", x) for x in difat))
    return header + b"".join(sectors)


def vba_entries(modules: list[tuple[str, str, str]] | None = None, root: tuple[str, ...] = (),
                codepage: int = 1252, unicode_names: bool = True,
                sources: dict[str, bytes] | None = None) -> list[tuple[tuple[str, ...], bytes]]:
    """A VBA project's streams. `sources` replaces a module's compressed stream as given."""
    modules = MODULES if modules is None else modules
    enc = f"cp{codepage}"
    out = [(root + ("VBA", "dir"), compress(dir_stream(modules, codepage, unicode_names))),
           (root + ("VBA", "_VBA_PROJECT"), b"\xcc\x61\xff\xff\x00\x00\x00")]
    for name, _, src in modules:
        stream = (sources or {}).get(name)
        if stream is None:
            stream = compress(src.replace("\n", "\r\n").encode(enc))
        out.append((root + ("VBA", name), stream))
    out.append((root + ("PROJECT",), b'ID="{00000000-0000-0000-0000-000000000000}"\r\n'))
    return out


def vba_bin(modules: list[tuple[str, str, str]] | None = None, **kw) -> bytes:
    return cfb(vba_entries(modules, **kw))


def write_package(path: Path, part: str | None = "xl/vbaProject.bin",
                  modules: list[tuple[str, str, str]] | None = None,
                  content_types: str = "<Types/>", **kw) -> Path:
    """An OOXML package (.xlsm, .xlsb, .docm) with cells or text holding the MARKERS."""
    path.parent.mkdir(parents=True, exist_ok=True)
    word = path.suffix.lower() == ".docm"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        if word:
            z.writestr("word/document.xml", f"<w:document><w:t>{CELLS}</w:t></w:document>")
        else:
            z.writestr("xl/worksheets/sheet1.xml", f"<worksheet>{CELLS}</worksheet>")
            z.writestr("xl/sharedStrings.xml", f"<sst>{CELLS}</sst>")
        if part is not None:
            z.writestr(part, vba_bin(modules, **kw))
    return path


def write_xls(path: Path, modules: list[tuple[str, str, str]] | None = None,
              vba: bool = True, **kw) -> Path:
    """A legacy .xls: a Workbook stream holding the MARKERS in clear, as BIFF holds cell
    strings, and the VBA project under _VBA_PROJECT_CUR."""
    path.parent.mkdir(parents=True, exist_ok=True)
    book = (b"\x09\x08\x10\x00" + CELLS.encode("ascii")).ljust(5000, b"\0")
    entries = [(("Workbook",), book)]
    if vba:
        entries += vba_entries(modules, root=("_VBA_PROJECT_CUR",), **kw)
    path.write_bytes(cfb(entries))
    return path


def write_encrypted(path: Path) -> Path:
    """A password-protected OOXML file: an OLE container with EncryptedPackage."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cfb([(("EncryptionInfo",), b"\x04\x00\x04\x00" + b"\0" * 200),
                          (("EncryptedPackage",), b"\0" * 5000 + CELL_KEY.encode())]))
    return path
