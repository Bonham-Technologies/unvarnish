from __future__ import annotations

from pathlib import PurePosixPath

from unvarnish.analysis.languages import Classification
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.secrets import tracked_paths
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.util.plural import is_are, plural, pluralize

MAX_LISTED = 20
# Interpreter and test-runner caches (UNVAR-195): output the tool's own code produced when it
# ran, never third-party code, so they are reported apart from dependency directories, at low.
INTERPRETER_CACHE_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}


def mb(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB"


def tracked_note(tracked: list[str], total: int) -> str:
    """Which directories git tracks, when it tracks only some of them."""
    if len(tracked) == total:
        return ""
    shown = ", ".join(code_span(d) for d in tracked[:5])
    return f" Git tracks {len(tracked)} of the {total}: {shown}."


class VendoredBulkScanner:
    name = "vendored_bulk"
    category = Category.maintainability

    def run(self, ctx: ScanContext) -> list[Finding]:
        return self._directories(ctx) + self._binaries(ctx)

    def _directories(self, ctx: ScanContext) -> list[Finding]:
        dirs: dict[str, list[int]] = {}
        caches: dict[str, list[int]] = {}
        for rec in ctx.census.files:
            reason = rec.exclusion_reason or ""
            if not reason.startswith(("vendored:", "build_output:")):
                continue  # a gitignored directory is "gitignore", so it is not reported
            marker = reason.split(":", 1)[1]
            parts = PurePosixPath(rec.path).parts
            top = "/".join(parts[:parts.index(marker) + 1]) if marker in parts else parts[0]
            group = caches if marker in INTERPRETER_CACHE_DIRS else dirs
            agg = group.setdefault(top, [0, 0])
            agg[0] += 1
            agg[1] += rec.bytes
        if not dirs and not caches:
            return []
        # The directories holding a file in git's index; none without git (UNVAR-195).
        tracked_dirs = {"/".join(parts[:i])
                        for parts in (PurePosixPath(p).parts
                                      for p in tracked_paths(ctx.source_root) or ())
                        for i in range(1, len(parts))}
        versioned = {d for d in (*dirs, *caches) if d in tracked_dirs}
        return self._dependency_dirs(ctx, dirs, versioned) + self._caches(ctx, caches, versioned)

    def _dependency_dirs(self, ctx: ScanContext, dirs: dict[str, list[int]],
                         versioned: set[str]) -> list[Finding]:
        if not dirs:
            return []
        ranked = sorted(dirs.items(), key=lambda kv: (-kv[1][1], kv[0]))
        files = sum(n for n, _ in dirs.values())
        size = sum(b for _, b in dirs.values())
        names = ", ".join(code_span(d) for d, _ in ranked[:5])
        # "Versioned" only when git tracks the directory (UNVAR-195): a loose copy without git
        # ships the code, it does not version it.
        tracked = [d for d, _ in ranked if d in versioned]
        if tracked:
            impact = ("Third-party code is versioned alongside the tool's own: it bloats every "
                      "clone, hides local edits to dependencies, and never receives security "
                      "updates." + tracked_note(tracked, len(ranked)))
        else:
            impact = ("Third-party code ships alongside the tool's own: it bloats every copy, "
                      "hides local edits to dependencies, and never receives security updates.")
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.medium,
            title="Dependency or build directories in the source",
            summary=(f"{len(dirs)} director{'y' if len(dirs) == 1 else 'ies'} of third-party or "
                     f"build output ({files:,} {pluralize(files, 'file')}, {mb(size)}) "
                     f"{is_are(len(dirs))} part of the source: {names}."),
            impact=impact,
            remediation=("Remove these directories from the source, list them in .gitignore, "
                         "and restore them from the package manager's manifest and lockfile "
                         "at build time."),
            evidence=[Evidence(path=d, note=f"{n:,} {pluralize(n, 'file')}, {mb(b)}")
                      for d, (n, b) in ranked[:MAX_LISTED]],
            source=Source.scanner, scanner=self.name, tags=["vendored"],
            **rule_effort(ctx, self.name, "vendored_directories"),
        )]

    def _caches(self, ctx: ScanContext, caches: dict[str, list[int]],
                versioned: set[str]) -> list[Finding]:
        if not caches:
            return []
        ranked = sorted(caches.items(), key=lambda kv: (-kv[1][1], kv[0]))
        files = sum(n for n, _ in caches.values())
        size = sum(b for _, b in caches.values())
        names = ", ".join(code_span(d) for d, _ in ranked[:5])
        impact = ("Build or cache output was shipped with the source: the interpreter and test "
                  "tools wrote it from the tool's own code when it ran. It adds size to every "
                  "copy and can go stale against the code it came from.")
        tracked = [d for d, _ in ranked if d in versioned]
        if tracked:
            impact += (" It is versioned in git, so every run that rewrites it adds noise to "
                       "the history." + tracked_note(tracked, len(ranked)))
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.low,
            title="Interpreter caches in the source",
            summary=(f"{len(caches)} interpreter cache director"
                     f"{'y' if len(caches) == 1 else 'ies'} ({files:,} "
                     f"{pluralize(files, 'file')}, {mb(size)}) {is_are(len(caches))} part of "
                     f"the source: {names}."),
            impact=impact,
            remediation=("Delete these directories and list them in .gitignore (if git tracks "
                         "them, remove them from the index with `git rm -r --cached`); the "
                         "interpreter and tools rebuild them on their next run."),
            evidence=[Evidence(path=d, note=f"{n:,} {pluralize(n, 'file')}, {mb(b)}")
                      for d, (n, b) in ranked[:MAX_LISTED]],
            source=Source.scanner, scanner=self.name, tags=["cache"],
            **rule_effort(ctx, self.name, "interpreter_caches"),
        )]

    def _binaries(self, ctx: ScanContext) -> list[Finding]:
        limit = int(ctx.options.get("binary_bytes", 1_000_000))
        big = sorted((r for r in ctx.census.files
                      if r.classification == Classification.binary and not r.excluded
                      and r.bytes > limit), key=lambda r: (-r.bytes, r.path))
        if not big:
            return []
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.medium,
            title="Large binary files in the source",
            summary=(f"{plural(len(big), 'binary file')} over {mb(limit)} "
                     f"({mb(sum(r.bytes for r in big))} in total); the largest is "
                     f"{code_span(big[0].path)} ({mb(big[0].bytes)})."),
            impact=("Binaries cannot be reviewed or traced to how they were built, and every "
                    "copy of the source carries them."),
            remediation=("Move build artifacts and data to an artifact store or release assets; "
                         "if a binary must be versioned, use Git LFS."),
            evidence=[Evidence(path=r.path, note=mb(r.bytes)) for r in big[:MAX_LISTED]],
            source=Source.scanner, scanner=self.name, tags=["binary"],
            **rule_effort(ctx, self.name, "binaries"),
        )]
