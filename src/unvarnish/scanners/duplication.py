"""Duplicated code within a tool (UNVAR-136).

Duplication is the best-documented maintainability signature of AI-written code. Every
source file (test files with `include_tests`) is hashed with a token window over its
tree-sitter tokens, or over normalised lines where its language has no grammar; see
`unvarnish.analysis.duplication`. One grouped finding reports the duplicated share and the
largest clone groups, with `file:line` ranges and never the code. The hash set is written to
`inventory/duplication.json`, which `compare` joins across tools.
"""

from __future__ import annotations

from pathlib import Path

from unvarnish.analysis import duplication as dup
from unvarnish.analysis.datafiles import skipped_as_records
from unvarnish.analysis.languages import Classification
from unvarnish.analysis.metrics import SCRIPT_RE
from unvarnish.analysis.notebooks import is_notebook, load_notebook
from unvarnish.analysis.treesitter import MAX_PARSE_BYTES, get_parser, grammar_cached
from unvarnish.analysis.workbooks import Workbook, is_workbook, load_workbook, read_file_bytes
from unvarnish.analysis.workflows import is_workflow_name, load_workflow
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.schemas.duplication import DuplicationInventory, FileFingerprints
from unvarnish.schemas.finding import (
    Category,
    Evidence,
    Finding,
    Severity,
    Source,
    evidence_location,
)
from unvarnish.util.plural import plural

NAME = "duplication"
MIN_TOKENS, MIN_LINES = 20, 3  # below these nearly every file repeats itself
LINES_NOTE = "compared by normalised lines"


def _options(ctx: ScanContext) -> tuple[int, int, float, int, bool]:
    o = ctx.options
    min_tokens, min_lines = int(o.get("min_tokens", 100)), int(o.get("min_lines", 10))
    medium_share, max_evidence = float(o.get("medium_share", 0.05)), int(o.get("max_evidence",
                                                                               25))
    if min_tokens < MIN_TOKENS:
        raise ValueError(f"scanners.{NAME}.min_tokens must be at least {MIN_TOKENS}")
    if min_lines < MIN_LINES:
        raise ValueError(f"scanners.{NAME}.min_lines must be at least {MIN_LINES}")
    if not 0 <= medium_share <= 1:
        raise ValueError(f"scanners.{NAME}.medium_share must be between 0 and 1")
    if max_evidence < 1:
        raise ValueError(f"scanners.{NAME}.max_evidence must be at least 1")
    return min_tokens, min_lines, medium_share, max_evidence, bool(o.get("include_tests",
                                                                         False))


class DuplicationScanner:
    name = NAME
    category = Category.maintainability

    def run(self, ctx: ScanContext) -> list[Finding]:
        min_tokens, min_lines, medium_share, max_evidence, include_tests = _options(ctx)
        classes = {Classification.source} | ({Classification.test} if include_tests else set())
        self._memo: dict[bytes, int] = {}
        self._unavailable = set(ctx.census.grammars_unavailable)
        self._cached: dict[str, bool] = {}
        segments: list[dup.Segment] = []
        for rec in sorted(ctx.census.files, key=lambda r: r.path):
            if (rec.excluded or rec.classification not in classes
                    or skipped_as_records(rec.path)):
                continue
            segments += self._segments(ctx.source_root, rec.path, rec.language)
        clones = dup.find_clones(segments, {"tokens": min_tokens, "lines": min_lines})
        line_langs = sorted({s.language or "unrecognised" for s in segments
                             if s.method == "lines"})
        ctx.inventory = DuplicationInventory(
            tool=ctx.tool, min_tokens=min_tokens, min_lines=min_lines, lines=clones.lines,
            duplicated_lines=clones.duplicated_lines, clone_groups=len(clones.groups),
            line_hashed_languages=line_langs,
            files=[FileFingerprints(path=s.path, cell=s.cell, language=s.language,
                                    method=s.method, lines=s.code_lines, fingerprints=fp,
                                    gaps=s.gaps())
                   for s, fp in zip(segments, clones.fingerprints, strict=True)])
        if not clones.groups:
            return []
        return [self._finding(ctx, segments, clones, min_tokens, min_lines, medium_share,
                              max_evidence, line_langs)]

    def _segments(self, root: Path, rel: str, language: str | None) -> list[dup.Segment]:
        path = root / rel
        if is_notebook(rel) and (nb := load_notebook(path)) is not None:
            return [self._segment(rel, c.number, nb.language, c.source.encode("utf-8"))
                    for c in nb.code_cells]
        # An n8n export's Code nodes only (UNVAR-232): its other nodes are JSON the export
        # generates, which repeats itself by design. Lines are view lines, which the scan
        # places in their node.
        if is_workflow_name(rel) and (wf := load_workflow(path)) is not None:
            return [self._segment(rel, None, n.language, n.source.encode("utf-8"),
                                  n.first_line - 1) for n in wf.code_nodes]
        try:
            if not is_workbook(rel) and path.stat().st_size > MAX_PARSE_BYTES:
                return []
            data = read_file_bytes(path)  # a macro workbook's modules (UNVAR-181)
        except OSError:
            return []
        if len(data) > MAX_PARSE_BYTES:
            return []
        if language == "html":  # inline scripts, as JavaScript; markup and styles are not code
            return [self._segment(rel, None, "javascript", m.group(1),
                                  data.count(b"\n", 0, m.start(1)))
                    for m in SCRIPT_RE.finditer(data)]
        return [self._segment(rel, None, language, data)]

    def _segment(self, rel: str, cell: int | None, language: str | None, data: bytes,
                 line_offset: int = 0) -> dup.Segment:
        parser = None
        if language is not None and language not in self._unavailable:
            # Only a grammar already on disk: never a download, so an air-gapped scan does
            # not wait on the network and compares that language by lines instead.
            if language not in self._cached:
                self._cached[language] = grammar_cached(language)
            parser = get_parser(language) if self._cached[language] else None
        if parser is not None:
            seg = dup.Segment(path=rel, cell=cell, language=language, method="tokens")
            return dup.token_segment(seg, data, parser, self._memo, line_offset)
        seg = dup.Segment(path=rel, cell=cell, language=language, method="lines")
        return dup.line_segment(seg, data.decode("utf-8", errors="replace"), self._memo,
                                line_offset)

    def _finding(self, ctx: ScanContext, segments: list[dup.Segment], clones: dup.Clones,
                 min_tokens: int, min_lines: int, medium_share: float, max_evidence: int,
                 line_langs: list[str]) -> Finding:
        groups = clones.groups
        share = clones.duplicated_lines / clones.lines if clones.lines else 0.0

        books: dict[str, Workbook | None] = {}

        def placed(place: dup.Place) -> tuple[Evidence, list[str]]:
            """The place as evidence and, in a macro workbook, as a module and lines in it
            (UNVAR-240): the scanner read the view, so its lines are view lines. A clone that
            runs on past its first module cites that module's lines; the other modules' ranges
            come back as `Module2, lines 1-3`, for the summary and the note to name."""
            seg = segments[place.segment]
            if is_workbook(seg.path):
                if seg.path not in books:
                    books[seg.path] = load_workbook(ctx.source_root / seg.path)
                wb = books[seg.path]
                spans = wb.spans(place.line_start, place.line_end) if wb is not None else []
                if spans:
                    (name, first, last), rest = spans[0], spans[1:]
                    return (Evidence(path=seg.path, vba_module=name, line_start=first,
                                     line_end=last),
                            [f"{m}, line {a}" if a == b else f"{m}, lines {a}-{b}"
                             for m, a, b in rest])
            return Evidence(path=seg.path, cell=seg.cell, line_start=place.line_start,
                            line_end=place.line_end), []

        def location(place: dup.Place) -> str:
            ev, rest = placed(place)
            return ", and ".join([evidence_location(ev), *rest])

        rows: list[Evidence] = []
        for n, g in enumerate(groups, start=1):
            for p in g.places:
                if len(rows) == max_evidence:
                    break
                ev, rest = placed(p)
                size = plural(p.line_end - p.line_start + 1, "line")
                if rest:  # these lines and the rest add up to the size (UNVAR-240)
                    here = (ev.line_end or 0) - (ev.line_start or 0) + 1
                    size += (f": {'this one' if here == 1 else f'these {here}'} and "
                             + ", and ".join(rest))
                ev.note = (f"clone group {n} of {len(groups)}, {_where(g)}: "
                           f"{size}" + (f"; {LINES_NOTE}" if g.method == "lines" else ""))
                rows.append(ev)
        top = groups[0]
        shown = ", ".join(code_span(location(p)) for p in top.places[:3])
        more = len(top.places) - 3
        top_lines = plural(top.places[0].line_end - top.places[0].line_start + 1, "line")
        largest = (f"{top_lines}, {_where(top)}" if top.copies > len(top.places)
                   else f"{top_lines} in {_where(top)}")
        summary = (f"{share:.1%} of the {clones.lines:,} lines of code compared "
                   f"({clones.duplicated_lines:,} lines) are duplicated, in "
                   f"{plural(len(groups), 'clone group')} of at least {min_tokens} tokens; "
                   f"the largest is {largest}: "
                   f"{shown}{f' and {more} more' if more > 0 else ''}.")
        if line_langs:
            summary += (f" Files in {', '.join(line_langs)} have no grammar here, so they "
                        f"were compared by normalised lines (at least {min_lines} lines).")
        if sum(len(g.places) for g in groups) > len(rows):
            summary += f" The largest groups are listed, {max_evidence} places in all."
        return Finding(
            tool=ctx.tool, category=self.category,
            severity=Severity.medium if share >= medium_share else Severity.low,
            title="Duplicated code", summary=summary,
            impact=("A fix made in one copy is missed in the others, and the tool is larger "
                    "than what it does; duplication is the best-documented maintainability "
                    "signature of AI-written code."),
            remediation=("Extract each clone group into one shared function or module, "
                         "and test it once."),
            evidence=rows, source=Source.scanner, scanner=self.name,
            tags=["group:clones", f"count:{len(groups)}",
                  f"duplicated_lines:{clones.duplicated_lines}"],
            **rule_effort(ctx, self.name, "clones"),
        )


def _where(g: dup.CloneGroup) -> str:
    """`3 places`, or `2 copies in 1 place` when copies share a line (UNVAR-213): two inline
    scripts on one line are one place to cite but two copies to fix."""
    places = plural(len(g.places), "place")
    return f"{g.copies} copies in {places}" if g.copies > len(g.places) else places
