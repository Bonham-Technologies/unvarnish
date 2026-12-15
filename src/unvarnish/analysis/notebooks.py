"""Jupyter notebooks read cell by cell (UNVAR-133), with the standard library only.

A notebook (`.ipynb`, nbformat 4) is JSON: its code is JSON-escaped and sits beside stored
outputs (tables, printed values, base64 images) and widget state. Read as text, its line
numbers are lines of the JSON, and every output would reach the model inside the units.

`load_notebook` parses one into a `Notebook`. Its *view* is the source of every non-blank
cell (code, markdown and raw), in order, each ending in a newline: no outputs, no metadata,
no widget state. Split, metrics, extract, verify, ask and the text scanners read the view
instead of the file, so a unit's byte and line numbers are offsets into the view. A place in
the view maps to a cell (its 1-based position among all the notebook's cells, as Jupyter
shows it) and a line within that cell; evidence records that pair (`Evidence.cell`).

A notebook that is not valid JSON, or not nbformat 4, is not a `Notebook`: every reader falls
back to the file's text, as before, and the inventory records why under "Not analysed"."""

from __future__ import annotations

import bisect
import html
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from unvarnish.analysis.workbooks import read_file_bytes, read_file_text
from unvarnish.schemas.finding import Evidence

SUFFIX = ".ipynb"
# Larger notebooks are read as text (and so, past the readers' own limits, not at all): a
# JSON parse holds the whole document in memory.
MAX_NOTEBOOK_BYTES = 64_000_000
DEFAULT_LANGUAGE = "python"
# A kernel's language name is the notebook author's text, and it reaches units.json and the
# extract prompt's header: only a short identifier is taken, anything else reads as python.
LANGUAGE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9+#._-]{0,31}")
# Kernel language names that differ from the census's language ids.
KERNEL_LANGUAGES = {"python3": "python", "python2": "python", "ipython": "python",
                    "c#": "c_sharp", "csharp": "c_sharp", "c++": "cpp", "c++11": "cpp",
                    "c++14": "cpp", "c++17": "cpp", "sh": "bash", "shell": "bash",
                    "js": "javascript", "node": "javascript", "ts": "typescript"}
# Output data read as text: what a person could read, never images or widget references.
TEXT_MIME_PREFIXES = ("text/",)
TEXT_MIMES = {"application/json", "application/javascript", "application/x-latex"}
WIDGET_MIME_PREFIX = "application/vnd.jupyter.widget"
ANSI_RE = re.compile(r"\x1b\[[0-9;]{0,32}[A-Za-z]")
# Column headers of an HTML table output (pandas' DataFrame._repr_html_): the cells of its
# <thead>. Bounded quantifiers, so a header that never closes costs a bounded scan.
TH_RE = re.compile(r"<th\b[^>]{0,500}>([^<]{0,300})</th\s{0,10}>", re.IGNORECASE)
MAX_HEADER_HTML = 1_000_000  # characters of one output's HTML searched for headers


class NotebookError(ValueError):
    """Why a file is not read cell by cell."""


@dataclass(frozen=True)
class Output:
    """One stored output of a code cell."""

    kind: str  # output_type: stream, execute_result, display_data, error
    size: int  # bytes of its JSON, as stored
    text: str  # the parts a person could read; never images or widget references
    columns: tuple[str, ...] = ()  # an HTML table's column headers, names only


@dataclass(frozen=True)
class Cell:
    number: int  # 1-based position among all the notebook's cells
    kind: str  # code, markdown or raw
    source: str  # ends with a newline unless empty
    outputs: tuple[Output, ...] = ()
    first_line: int = 0  # the view line of its first line; 0 when blank (not in the view)
    byte_start: int = 0  # its bytes in the view
    byte_end: int = 0

    @property
    def lines(self) -> int:
        return self.source.count("\n")


@dataclass(frozen=True)
class Notebook:
    language: str  # the kernel's, as a census language id
    cells: tuple[Cell, ...]
    view: str
    widget_state_bytes: int = 0
    _starts: tuple[int, ...] = field(default=(), repr=False)  # first view line of each cell
    _numbers: tuple[int, ...] = field(default=(), repr=False)  # those cells' numbers

    @property
    def view_bytes(self) -> bytes:
        return self.view.encode("utf-8")

    @property
    def code_cells(self) -> list[Cell]:
        return [c for c in self.cells if c.kind == "code" and c.first_line]

    def cell(self, number: int) -> Cell | None:
        return next((c for c in self.cells if c.number == number), None)

    def locate(self, view_line: int) -> tuple[int, int] | None:
        """(cell number, line in the cell) of a view line, or None outside the view."""
        i = bisect.bisect_right(self._starts, view_line) - 1
        if i < 0:
            return None
        cell = self.cell(self._numbers[i])
        if cell is None or view_line >= cell.first_line + cell.lines:
            return None
        return cell.number, view_line - cell.first_line + 1

    def view_line(self, number: int, line: int) -> int | None:
        cell = self.cell(number)
        if cell is None or not cell.first_line or not 1 <= line <= cell.lines:
            return None
        return cell.first_line + line - 1

    def evidence(self, path: str, line_start: int, line_end: int | None = None,
                 **fields: object) -> Evidence:
        """Evidence for view lines, as a cell and lines within it. A range that runs past
        its first cell stops at that cell's last line."""
        where = self.locate(line_start)
        if where is None:
            return Evidence(path=path, **fields)  # type: ignore[arg-type]
        number, first = where
        last = first
        if line_end is not None and line_end > line_start:
            cell = self.cell(number)
            last = min(first + line_end - line_start, cell.lines if cell else first)
        return Evidence(path=path, cell=number, line_start=first, line_end=last,
                        **fields)  # type: ignore[arg-type]

    def outputs(self) -> list[tuple[Cell, Output]]:
        return [(c, o) for c in self.cells for o in c.outputs]


def is_notebook(path: str | PurePosixPath | Path) -> bool:
    return str(path).lower().endswith(SUFFIX)


def _text(value: object) -> str:
    """nbformat's multiline string: a string or a list of strings."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return "".join(value)
    raise NotebookError("a source or output text is neither a string nor a list of strings")


def kernel_language(metadata: object) -> str:
    """The kernel's language (kernelspec.language, then language_info.name), as a census
    language id; python when the notebook names none that is a short identifier."""
    meta = metadata if isinstance(metadata, dict) else {}
    for holder, key in (("kernelspec", "language"), ("language_info", "name")):
        part = meta.get(holder)
        name = part.get(key) if isinstance(part, dict) else None
        if isinstance(name, str) and LANGUAGE_NAME.fullmatch(name.strip()):
            low = name.strip().lower()
            return KERNEL_LANGUAGES.get(low, low)
    return DEFAULT_LANGUAGE


def table_columns(markup: str) -> tuple[str, ...]:
    """The column headers of the HTML tables in an output: the <th> cells inside each
    <thead>, unescaped. Body cells (values, and the row labels pandas writes as <th>) are
    never read. Linear: each <thead> is matched with the next </thead> by str.find."""
    markup = markup[:MAX_HEADER_HTML]
    low = markup.lower()
    names: list[str] = []
    pos = 0
    while True:
        start = low.find("<thead", pos)
        if start < 0:
            break
        end = low.find("</thead", start)
        if end < 0:
            break
        for m in TH_RE.finditer(markup, start, end):
            name = " ".join(html.unescape(m.group(1)).split())
            if name and name not in names:
                names.append(name)
        pos = end + 7
    return tuple(names)


def _output(raw: object) -> Output:
    if not isinstance(raw, dict):
        raise NotebookError("an output is not a JSON object")
    kind = str(raw.get("output_type") or "")
    size = len(json.dumps(raw, ensure_ascii=False).encode("utf-8"))
    parts: list[str] = []
    columns: tuple[str, ...] = ()
    if kind == "stream":
        parts.append(_text(raw.get("text", "")))
    elif kind == "error":
        parts.append(f"{raw.get('ename', '')}: {raw.get('evalue', '')}")
        trace = raw.get("traceback") or []
        if isinstance(trace, list):
            parts.extend(ANSI_RE.sub("", t) for t in trace if isinstance(t, str))
    else:
        data = raw.get("data") or {}
        if not isinstance(data, dict):
            raise NotebookError("an output's data is not a JSON object")
        for mime, value in data.items():
            if mime.startswith(WIDGET_MIME_PREFIX):
                continue
            if mime == "application/json" or mime.endswith("+json"):
                parts.append(json.dumps(value, ensure_ascii=False))
            elif mime.startswith(TEXT_MIME_PREFIXES) or mime in TEXT_MIMES:
                text = _text(value)
                parts.append(text)
                if mime == "text/html":
                    columns = tuple(dict.fromkeys(columns + table_columns(text)))
    return Output(kind=kind, size=size, text="\n".join(p for p in parts if p),
                  columns=columns)


def parse_notebook(data: bytes) -> Notebook:
    """The notebook in `data`. Raises NotebookError when it is not JSON or not nbformat 4."""
    try:
        return _parse_notebook(data)
    except (UnicodeEncodeError, RecursionError) as exc:
        # JSON allows a lone surrogate escape ("\ud800"), which has no UTF-8 encoding: such a
        # notebook is read as text, as before, never a crash in every reader.
        raise NotebookError(f"text that is not valid Unicode ({type(exc).__name__})") from exc


def _parse_notebook(data: bytes) -> Notebook:
    try:
        doc = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise NotebookError(f"not valid JSON ({type(exc).__name__})") from exc
    if not isinstance(doc, dict):
        raise NotebookError("not a JSON object")
    version = doc.get("nbformat")
    if version != 4:
        shown = version if isinstance(version, int) else "unknown"
        raise NotebookError(f"nbformat {shown}; only nbformat 4 is read cell by cell")
    raw_cells = doc.get("cells")
    if not isinstance(raw_cells, list):
        raise NotebookError("no cells list")
    metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    widgets = metadata.get("widgets")
    widget_bytes = (len(json.dumps(widgets, ensure_ascii=False).encode("utf-8"))
                    if widgets else 0)
    cells: list[Cell] = []
    view: list[str] = []
    line = 1
    offset = 0
    starts: list[int] = []
    numbers: list[int] = []
    for number, raw in enumerate(raw_cells, start=1):
        if not isinstance(raw, dict) or not isinstance(raw.get("cell_type"), str):
            raise NotebookError(f"cell {number} is not a cell")
        kind = raw["cell_type"]
        source = _text(raw.get("source", ""))
        if source and not source.endswith("\n"):
            source += "\n"
        outs = raw.get("outputs", []) if kind == "code" else []
        if not isinstance(outs, list):
            raise NotebookError(f"cell {number}'s outputs are not a list")
        outputs = tuple(_output(o) for o in outs)
        if not source.strip():
            cells.append(Cell(number=number, kind=kind, source=source, outputs=outputs))
            continue
        size = len(source.encode("utf-8"))
        cells.append(Cell(number=number, kind=kind, source=source, outputs=outputs,
                          first_line=line, byte_start=offset, byte_end=offset + size))
        starts.append(line)
        numbers.append(number)
        view.append(source)
        line += source.count("\n")
        offset += size
    return Notebook(language=kernel_language(metadata), cells=tuple(cells), view="".join(view),
                    widget_state_bytes=widget_bytes, _starts=tuple(starts),
                    _numbers=tuple(numbers))


# Parsed notebooks by (path, size, mtime): inventory, scan, split, extract and verify each
# read the same notebook in one process.
_cache: OrderedDict[tuple[str, int, int], Notebook | NotebookError] = OrderedDict()
_cache_lock = threading.Lock()
CACHE_SIZE = 16


def _load(path: Path) -> Notebook | NotebookError | None:
    if not is_notebook(path):
        return None
    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size > MAX_NOTEBOOK_BYTES:
        return NotebookError(f"larger than {MAX_NOTEBOOK_BYTES:,} bytes")
    key = (str(path), st.st_size, st.st_mtime_ns)
    with _cache_lock:
        if key in _cache:
            _cache.move_to_end(key)
            return _cache[key]
    try:
        result: Notebook | NotebookError = parse_notebook(path.read_bytes())
    except NotebookError as exc:
        result = exc
    except OSError:
        return None
    with _cache_lock:
        _cache[key] = result
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)
    return result


def load_notebook(path: Path) -> Notebook | None:
    """The parsed notebook at `path`, or None when it is not a notebook, cannot be read, or
    is not read cell by cell (`notebook_problem` says why)."""
    result = _load(path)
    return result if isinstance(result, Notebook) else None


def notebook_problem(path: Path) -> str | None:
    """Why a `.ipynb` file is read as text instead of cell by cell; None when it is read
    cell by cell, or is not a notebook."""
    result = _load(path)
    return str(result) if isinstance(result, NotebookError) else None


# A JSON string literal on one line of a notebook's JSON (JSON strings never span lines), and
# whether a colon follows it (an object key). Only for lines of a file json.loads accepted:
# there every string closes on its line; an unterminated one full of escapes is quadratic.
JSON_STRING_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"(?P<key>\s*:)?')


def json_line_texts(line: str, keys: bool = True) -> list[str]:
    """The decoded strings on one line of a notebook's JSON, object keys left out unless
    `keys`. A string that does not decode is skipped."""
    out: list[str] = []
    for m in JSON_STRING_RE.finditer(line):
        if m.group("key") and not keys:
            continue
        literal = m.group(0)[:m.start("key") - m.start()] if m.group("key") else m.group(0)
        try:
            decoded = json.loads(literal)
        except ValueError:
            continue
        if isinstance(decoded, str):
            out.append(decoded)
    return out


def holds_one_line(line: str) -> bool:
    """Whether a line of a notebook's JSON holds at most one line of cell or output text, as
    nbformat writes a source or output list one line per string. A source stored as one
    string, or a minified notebook, holds many on one JSON line (UNVAR-133)."""
    lines = [part for text in json_line_texts(line, keys=False)
             for part in text.split("\n") if part.strip()]
    return len(lines) <= 1


def read_source_bytes(path: Path) -> bytes:
    """What the model phases read for a file: a notebook's view, otherwise what the read seam
    gives (a macro workbook's view, never its cells: UNVAR-181)."""
    nb = load_notebook(path)
    return nb.view_bytes if nb is not None else read_file_bytes(path)


def read_source_text(path: Path) -> str:
    """What the text readers read for a file: a notebook's view, otherwise what the read seam
    gives (a macro workbook's view, never its cells: UNVAR-181)."""
    nb = load_notebook(path)
    return nb.view if nb is not None else read_file_text(path)


# --- inline installs -------------------------------------------------------------------------

# `!pip install`, `%pip install`, `!pip3`, `!python -m pip`, `!{sys.executable} -m pip` and
# `!uv pip install`: the rest of the line is read, at most 500 characters of it.
PIP_RE = re.compile(
    r"^[ \t]{0,40}[!%][ \t]{0,10}(?:pip3?|python3?[ \t]{1,10}-m[ \t]{1,10}pip"
    r"|\{[^}\n]{1,80}\}[ \t]{1,10}-m[ \t]{1,10}pip|uv[ \t]{1,10}pip)[ \t]{1,10}install\b"
    r"(?P<args>[^\n]{0,500})")
# Options that take the next argument as their value.
PIP_VALUE_OPTIONS = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
    "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--src",
    "--upgrade-strategy", "--trusted-host", "--platform", "--python-version",
    "--implementation", "--abi", "--progress-bar", "--cache-dir", "--log", "--proxy",
    "--retries", "--timeout", "--exists-action", "--cert", "--client-cert", "--report",
    "-C", "--config-settings", "--global-option", "--no-binary", "--only-binary",
}
SHELL_STOP = ("&&", "||", ";", "|", ">", "<", "#", "2>", "1>", "&>")
REQUIREMENT_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]{0,100}[A-Za-z0-9])?)"
    r"(?:\[[^\]]{0,200}\])?(?P<spec>[^\[\]]{0,200})$")


@dataclass(frozen=True)
class PipInstall:
    cell: int
    line: int  # within the cell
    text: str  # the line, unredacted: scrub it before showing it
    packages: tuple[tuple[str, str | None], ...]  # (name, version constraint)


def pip_packages(args: str) -> list[tuple[str, str | None]]:
    """The packages a `pip install` argument list names: registry names with an optional
    version constraint. Options, requirement files, URLs, local paths and arguments built
    from variables name no package and are skipped."""
    out: list[tuple[str, str | None]] = []
    skip_next = False
    for token in args.split():
        if token.startswith(SHELL_STOP):
            break
        if skip_next:
            skip_next = False
            continue
        if token.startswith("-"):
            skip_next = token in PIP_VALUE_OPTIONS
            continue
        token = token.strip("\"'")
        if not token or any(c in token for c in "{}$/\\@") or token.startswith("."):
            continue
        m = REQUIREMENT_RE.match(token)
        if m is None or m.group("name").lower().endswith((".whl", ".zip", ".gz")):
            continue
        spec = m.group("spec").strip().split(";", 1)[0].strip() or None
        out.append((m.group("name"), spec))
    return out


def pip_installs(nb: Notebook) -> list[PipInstall]:
    """Every pip install line in the notebook's code cells."""
    out: list[PipInstall] = []
    for cell in nb.code_cells:
        for n, line in enumerate(cell.source.split("\n"), start=1):
            m = PIP_RE.match(line)
            if m:
                out.append(PipInstall(cell=cell.number, line=n, text=line,
                                      packages=tuple(pip_packages(m.group("args")))))
    return out
