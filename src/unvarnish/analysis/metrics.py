from __future__ import annotations

import re
from pathlib import Path

from unvarnish.analysis.notebooks import Notebook, is_notebook, load_notebook
from unvarnish.analysis.treesitter import MAX_PARSE_BYTES, get_parser, tree_metrics
from unvarnish.analysis.workbooks import is_workbook, read_file_bytes
from unvarnish.analysis.workflows import Workflow, is_workflow_name, load_workflow
from unvarnish.schemas.inventory import FileMetrics, HtmlBreakdown

SCRIPT_RE = re.compile(rb"<script\b[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
STYLE_RE = re.compile(rb"<style\b[^>]*>(.*?)</style\s*>", re.IGNORECASE | re.DOTALL)


def count_lines(data: bytes) -> int:
    if not data:
        return 0
    n = data.count(b"\n")
    if not data.endswith(b"\n"):
        n += 1
    return n


def count_lines_in_file(path: Path, chunk: int = 1 << 20) -> int:
    """Line count without loading the file into memory."""
    n = 0
    last = b""
    with path.open("rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            n += block.count(b"\n")
            last = block[-1:]
    if last and last != b"\n":
        n += 1
    return n


def html_breakdown(data: bytes) -> tuple[HtmlBreakdown, bytes]:
    scripts = [m.group(1) for m in SCRIPT_RE.finditer(data)]
    styles = [m.group(1) for m in STYLE_RE.finditer(data)]
    script_bytes = sum(len(s) for s in scripts)
    style_bytes = sum(len(s) for s in styles)
    script_lines = sum(count_lines(s.strip(b"\n")) for s in scripts)
    style_lines = sum(count_lines(s.strip(b"\n")) for s in styles)
    total_lines = count_lines(data)
    bd = HtmlBreakdown(
        markup_lines=max(total_lines - script_lines - style_lines, 0),
        script_lines=script_lines,
        style_lines=style_lines,
        markup_bytes=max(len(data) - script_bytes - style_bytes, 0),
        script_bytes=script_bytes,
        style_bytes=style_bytes,
        script_blocks=len(scripts),
        style_blocks=len(styles),
    )
    return bd, b"\n".join(scripts)


def _treesitter_metrics(source: bytes, language: str, line_offset: int = 0) -> dict:
    """Metrics for one parse. `line_offset` maps row 0 of `source` to a file line (1-based)."""
    parser = get_parser(language)
    if parser is None or len(source) > MAX_PARSE_BYTES:
        return {}
    found = tree_metrics(parser.parse(source), language, source)
    longest = max(found.spans, key=lambda s: s[2] - s[1], default=None)
    return {
        "functions": len(found.spans),
        "max_function_lines": (longest[2] - longest[1] + 1) if longest else 0,
        "max_function_name": longest[0] if longest else None,
        "max_function_start": (longest[1] + line_offset) if longest else None,
        "max_function_end": (longest[2] + line_offset) if longest else None,
        "max_nesting": found.max_nesting,
        "comment_lines": found.comment_lines,
    }


def _merge_block_metrics(blocks: list[dict]) -> dict:
    if not blocks:
        return {}
    longest = max(blocks, key=lambda b: b["max_function_lines"])
    return {
        "functions": sum(b["functions"] for b in blocks),
        "max_function_lines": longest["max_function_lines"],
        "max_function_name": longest["max_function_name"],
        "max_function_start": longest["max_function_start"],
        "max_function_end": longest["max_function_end"],
        "max_nesting": max(b["max_nesting"] for b in blocks),
        "comment_lines": sum(b["comment_lines"] for b in blocks),
    }


def notebook_metrics(nb: Notebook, relpath: str, size: int) -> FileMetrics:
    """Metrics of a notebook's code cells (UNVAR-133), each parsed on its own in the
    kernel's language. Lines are the view's (every cell's source, no outputs); the longest
    function is named by its cell and its lines within that cell."""
    blocks: list[dict] = []
    for cell in nb.code_cells:
        ts = _treesitter_metrics(cell.source.encode("utf-8"), nb.language)
        if ts:
            blocks.append({**ts, "max_function_cell": cell.number if ts["functions"] else None})
    merged = _merge_block_metrics(blocks)
    if merged:
        longest = max(blocks, key=lambda b: b["max_function_lines"])
        merged["max_function_cell"] = longest["max_function_cell"]
    return FileMetrics(path=relpath, lines=count_lines(nb.view_bytes), bytes=size,
                       cells=len(nb.code_cells),
                       metrics_method="treesitter" if merged else "lines", **merged)


def workflow_metrics(wf: Workflow, relpath: str) -> FileMetrics:
    """Metrics of an n8n export (UNVAR-232): its Code nodes parsed on their own in their
    language, merged, the longest function's lines being view lines; every other node is
    generated JSON, counted as lines only and never parsed. Lines and bytes are the view's."""
    blocks = [ts for n in wf.code_nodes
              if (ts := _treesitter_metrics(n.source.encode("utf-8"), n.language or "",
                                            line_offset=n.first_line - 1))]
    merged = _merge_block_metrics(blocks)
    return FileMetrics(path=relpath, lines=count_lines(wf.view_bytes), bytes=len(wf.view_bytes),
                       metrics_method="treesitter" if merged else "lines", **merged)


def _function_lengths(source: bytes, language: str) -> list[int]:
    parser = get_parser(language)
    if parser is None or len(source) > MAX_PARSE_BYTES:
        return []
    found = tree_metrics(parser.parse(source), language, source)
    return [end - start + 1 for _, start, end in found.spans]


def function_lengths(path: Path, relpath: str, language: str | None) -> list[int]:
    """The length in lines of every function `compute_metrics` measures in a file, parsed the
    same way (a notebook's cells, an HTML file's scripts); empty when it parses none. The
    oversized_files scanner counts a file's functions over its threshold with it (UNVAR-177),
    since the metrics keep only the longest."""
    if is_notebook(relpath) and (nb := load_notebook(path)) is not None:
        return [n for cell in nb.code_cells
                for n in _function_lengths(cell.source.encode("utf-8"), nb.language)]
    if is_workflow_name(relpath) and (wf := load_workflow(path)) is not None:
        return [n for node in wf.code_nodes
                for n in _function_lengths(node.source.encode("utf-8"), node.language or "")]
    if path.stat().st_size > MAX_PARSE_BYTES:
        return []
    data = read_file_bytes(path)  # a macro workbook's modules, never its cells (UNVAR-181)
    if language == "html":
        return [n for m in SCRIPT_RE.finditer(data)
                for n in _function_lengths(m.group(1), "javascript")]
    return _function_lengths(data, language) if language else []


def compute_metrics(path: Path, relpath: str, language: str | None) -> FileMetrics:
    size = path.stat().st_size
    if is_notebook(relpath) and (nb := load_notebook(path)) is not None:
        return notebook_metrics(nb, relpath, size)
    if is_workflow_name(relpath) and (wf := load_workflow(path)) is not None:
        return workflow_metrics(wf, relpath)  # its Code nodes' grammars (UNVAR-232)
    if is_workbook(relpath):  # its modules' view, by lines: VBA has no grammar (UNVAR-181)
        data = read_file_bytes(path)
        return FileMetrics(path=relpath, lines=count_lines(data), bytes=len(data),
                           metrics_method="lines")
    if size > MAX_PARSE_BYTES:
        return FileMetrics(path=relpath, lines=count_lines_in_file(path), bytes=size,
                           metrics_method="lines")
    data = read_file_bytes(path)
    base = {"path": relpath, "lines": count_lines(data), "bytes": len(data)}

    if language == "html":
        bd, _ = html_breakdown(data)
        blocks = []
        for m in SCRIPT_RE.finditer(data):
            # row 0 of the block is the file line where the block content starts
            offset = data.count(b"\n", 0, m.start(1))
            ts = _treesitter_metrics(m.group(1), "javascript", line_offset=offset)
            if ts:
                blocks.append(ts)
        merged = _merge_block_metrics(blocks)
        return FileMetrics(
            **base, html=bd, metrics_method="treesitter" if merged else "lines", **merged
        )

    ts = _treesitter_metrics(data, language) if language else {}
    if ts:
        return FileMetrics(**base, metrics_method="treesitter", **ts)
    return FileMetrics(**base, metrics_method="lines")
