from __future__ import annotations

from collections.abc import Callable

from unvarnish.analysis.hotspots import top_churn_decile
from unvarnish.analysis.languages import Classification
from unvarnish.analysis.metrics import function_lengths
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.schemas.inventory import FileMetrics
from unvarnish.util.plural import plural

MAX_LISTED = 25


class OversizedFilesScanner:
    name = "oversized_files"
    category = Category.maintainability

    def __init__(self) -> None:
        # Functions over the threshold per file that has any, which the scan phase keeps in
        # scanner-findings.json for findings.md's hotspot table (UNVAR-177).
        self.oversized_functions: dict[str, int] = {}

    def run(self, ctx: ScanContext) -> list[Finding]:
        file_lines = int(ctx.options.get("file_lines", 1500))
        function_lines = int(ctx.options.get("function_lines", 150))
        script_lines = int(ctx.options.get("html_script_lines", 500))
        findings: list[Finding] = []
        classes = {r.path: r.classification for r in ctx.census.files}
        big_files: list[FileMetrics] = []
        huge: list[FileMetrics] = []
        long_fns: list[FileMetrics] = []

        for fm in ctx.metrics.files:
            if fm.html is not None:
                if fm.html.script_lines > script_lines:
                    findings.append(Finding(
                        tool=ctx.tool, category=self.category, severity=Severity.high,
                        title="Inline script in HTML exceeds threshold",
                        summary=(
                            f"{code_span(fm.path)} embeds {fm.html.script_lines:,} lines of "
                            f"JavaScript "
                            f"across {plural(fm.html.script_blocks, 'script block')} and "
                            f"{fm.html.style_lines:,} lines of CSS, in a file of "
                            f"{fm.lines:,} lines (threshold {script_lines:,})."
                        ),
                        impact=(
                            "Application logic inside an HTML file cannot be linted, tested, "
                            "or reviewed with standard tooling, and every change risks the "
                            "whole page."
                        ),
                        remediation=(
                            "Move scripts and styles into separate files under a build step; "
                            "split by feature."
                        ),
                        evidence=[Evidence(path=fm.path, line_start=1, line_end=fm.lines)],
                        source=Source.scanner, scanner=self.name,
                        **rule_effort(ctx, self.name, "inline_script"),
                    ))

            if fm.lines > file_lines:
                big_files.append(fm)
            if (fm.max_function_lines and fm.max_function_lines > function_lines
                    and classes.get(fm.path) != Classification.test):
                # A long describe() or test-case callback is not a design problem.
                (huge if fm.max_function_lines > 5 * function_lines else long_fns).append(fm)

        if big_files:
            findings.append(self._group(
                ctx, big_files, rule="file", key=lambda fm: fm.lines, severity=Severity.high,
                titles=("Oversized file", "Oversized files"), noun="file",
                threshold=file_lines,
                impact=("Files this large are not readable in one sitting, hide duplicated "
                        "logic, and make ownership and review impractical."),
                remediation="Split by responsibility into modules of a few hundred lines each.",
                evidence=lambda fm: Evidence(
                    path=fm.path, line_start=None if fm.cells is not None else 1,
                    line_end=None if fm.cells is not None else fm.lines,
                    note=f"{fm.lines:,} lines"
                         + (f" in {plural(fm.cells, 'code cell')}" if fm.cells else ""))))
        for group, rule, severity, titles in (
                (huge, "very_large_function", Severity.high,
                 ("Very large function", "Very large functions")),
                (long_fns, "function", Severity.medium,
                 ("Oversized function", "Oversized functions"))):
            if group:
                findings.append(self._group(
                    ctx, group, rule=rule, key=lambda fm: fm.max_function_lines or 0,
                    severity=severity,
                    titles=titles, noun="function", threshold=function_lines,
                    impact=("A function this long cannot be unit tested or reasoned about; "
                            "defects hide in it."),
                    remediation="Extract cohesive steps into named functions with their own tests.",
                    evidence=lambda fm: Evidence(
                        path=fm.path, cell=fm.max_function_cell,
                        line_start=fm.max_function_start,
                        line_end=fm.max_function_end,
                        note=f"{code_span(fm.max_function_name) or 'a function'}: "
                             f"{fm.max_function_lines:,} lines"),
                    label=lambda fm: (f"{code_span(fm.max_function_name) or 'a function'} in "
                                      f"{code_span(fm.path)}")))
        self.oversized_functions = self._count_long_functions(
            ctx, [*huge, *long_fns], function_lines)
        if big_files and (hot := self._hotspot(ctx, big_files, file_lines)) is not None:
            findings.append(hot)
        return findings

    @staticmethod
    def _count_long_functions(ctx: ScanContext, items: list[FileMetrics],
                              threshold: int) -> dict[str, int]:
        """How many functions over `threshold` each file holds: its metrics name only the
        longest, so the file is parsed again; at least that one when it cannot be (unreadable,
        or a parse that fails)."""
        languages = {r.path: r.language for r in ctx.census.files}
        out: dict[str, int] = {}
        for fm in items:
            try:
                lengths = function_lengths(ctx.source_root / fm.path, fm.path,
                                           languages.get(fm.path))
            except Exception:  # one bad file never kills a run, as in the inventory
                lengths = []
            out[fm.path] = max(1, sum(1 for n in lengths if n > threshold))
        return dict(sorted(out.items()))

    def _hotspot(self, ctx: ScanContext, big_files: list[FileMetrics],
                 file_lines: int) -> Finding | None:
        """One low finding naming the oversized files in the most changed tenth of the tool's
        code files (UNVAR-177): where splitting pays back first."""
        big = {fm.path: fm for fm in big_files}
        hot = [(e, big[e.path]) for e in top_churn_decile(ctx.census, ctx.git) if e.path in big]
        if not hot:
            return None
        n = len(hot)
        names = ", ".join(code_span(e.path) for e, _ in hot[:MAX_LISTED])
        more = f", and {n - MAX_LISTED} more" if n > MAX_LISTED else ""
        if n == 1:
            e, fm = hot[0]
            summary = (f"{names} is {fm.lines:,} lines (threshold {file_lines:,}) and among "
                       f"the most changed tenth of the tool's code files: changed in "
                       f"{plural(e.changes, 'commit')}.")
        else:
            summary = (f"{n} files are longer than {file_lines:,} lines and among the most "
                       f"changed tenth of the tool's code files: {names}{more}.")
        return Finding(
            tool=ctx.tool, category=self.category, severity=Severity.low,
            title="Oversized file that changes often" if n == 1
            else "Oversized files that change often",
            summary=summary,
            impact=("Most changes to the tool land in files too large to review, so this is "
                    "where defects and conflicting edits keep arriving."),
            remediation=("Split these files first: they change most often, so splitting "
                         "them pays back soonest. Put tests around the parts that change "
                         "before moving code."),
            evidence=[Evidence(path=fm.path, line_start=None if fm.cells is not None else 1,
                               line_end=None if fm.cells is not None else fm.lines,
                               note=f"{fm.lines:,} lines; changed in "
                                    f"{plural(e.changes, 'commit')}")
                      for e, fm in hot[:MAX_LISTED]],
            source=Source.scanner, scanner=self.name, tags=["group:hotspot", f"count:{n}"],
            **rule_effort(ctx, self.name, "hotspot"),
        )

    def _group(self, ctx: ScanContext, items: list[FileMetrics], *, rule: str,
               key: Callable[[FileMetrics], int], severity: Severity,
               titles: tuple[str, str], noun: str, threshold: int, impact: str,
               remediation: str, evidence: Callable[[FileMetrics], Evidence],
               label: Callable[[FileMetrics], str] | None = None) -> Finding:
        """One finding for every file or function over a threshold, longest first."""
        items = sorted(items, key=lambda fm: (-key(fm), fm.path))
        n, top = len(items), items[0]
        name = label(top) if label else code_span(top.path)
        if n == 1:
            summary = f"{name} is {key(top):,} lines (threshold {threshold:,})."
        else:
            listed = (f" The {MAX_LISTED} longest are listed." if n > MAX_LISTED else "")
            summary = (f"{n} {noun}s are longer than {threshold:,} lines; the longest is "
                       f"{name} ({key(top):,} lines).{listed}")
        return Finding(
            tool=ctx.tool, category=self.category, severity=severity,
            title=titles[0] if n == 1 else titles[1], summary=summary, impact=impact,
            remediation=remediation, evidence=[evidence(fm) for fm in items[:MAX_LISTED]],
            source=Source.scanner, scanner=self.name, tags=[f"group:{rule}", f"count:{n}"],
            **rule_effort(ctx, self.name, rule),
        )
