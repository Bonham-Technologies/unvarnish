from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path, PurePosixPath

from unvarnish.analysis import eol, nuget, provenance, registry, treesitter, vulndata
from unvarnish.analysis.advisories import lookup_dependencies
from unvarnish.analysis.dependencies import frameworks_of, parse_manifests
from unvarnish.analysis.languages import (
    NAMED_BY_EXTENSION,
    Classification,
    Excluder,
    classify,
    detect_language,
    has_source_build_dir,
    is_binary,
    is_dependency_or_build_dir,
)
from unvarnish.analysis.licences import attach_licences
from unvarnish.analysis.lockfiles import apply_lockfiles
from unvarnish.analysis.metrics import compute_metrics, count_lines, count_lines_in_file
from unvarnish.analysis.notebooks import is_notebook, load_notebook, notebook_problem
from unvarnish.analysis.workbooks import LANGUAGE as VBA
from unvarnish.analysis.workbooks import (
    is_workbook,
    load_workbook,
    misnamed_workbook,
    workbook_problem,
)
from unvarnish.analysis.workflows import LANGUAGE as N8N
from unvarnish.analysis.workflows import (
    is_workflow_candidate,
    is_workflow_name,
    load_workflow,
    workflow_problem,
)
from unvarnish.artifacts import (
    digest_file,
    hash_inputs,
    hash_tree,
    walk_files,
    write_artifact,
)
from unvarnish.phases.base import PhaseResult, PhaseStatus, ToolContext, missing_source
from unvarnish.schemas.inventory import (
    Census,
    CensusTotals,
    Dependencies,
    FileRecord,
    Metrics,
)
from unvarnish.util.env import env_flag
from unvarnish.util.gitcmd import GitError, git, is_git_repo
from unvarnish.util.plural import plural

# Mixed into the inputs hash: an inventory written before dependency URLs were masked holds
# their credentials (UNVAR-108), and one written before lockfiles were read has no exact
# versions (UNVAR-104), so each reruns once. A password with a raw "#" was cut before it was
# masked (UNVAR-127), and a marker or `--hash` stayed in a pinned requirement's constraint
# (UNVAR-112); a package whose name starts with "http" was skipped as a URL (UNVAR-129);
# an extras list with a comma or space cut a requirement's version (UNVAR-143); a scheme-less
# git spec kept its user and password (`github:user:password@org/repo`, then an scp-style
# `user:password@host:path`), and a pnpm v9 key that is a URL or git spec was dropped
# (UNVAR-134); a `file://` or `ftp://` URL line or a local path line became a junk record
# (UNVAR-139); an npm alias was recorded under the alias, not the package (UNVAR-152); a pnpm
# peer suffix of two `file:` specs garbled a version or lost its direct flag, and a value of
# several specs kept some of their credentials (UNVAR-167); and a plain dependency beside an
# alias, or a yarn alias with no range, was left unresolved (UNVAR-212).
# Bump it when what the inventory reads from manifests or lockfiles, or how it masks them,
# changes. A lockfile added or edited later changes the tree's hash.
DEPENDENCY_RECORDS = (
    "url-userinfo-masked.2;lockfile-versions;markers-hashes;http-names;extras-list;"
    "git-spec-masked.2;local-paths;npm-alias.2;multi-spec"
)
# Mixed into the inputs hash of a tool that holds notebooks; bump when how they are read
# changes (UNVAR-133).
NOTEBOOK_READER = "notebook-cells.1"
# Mixed into the inputs hash of a tool that holds macro workbooks; bump when how they are
# read, or which of them the notes list, changes (UNVAR-181, UNVAR-216).
WORKBOOK_READER = "vba-modules.2"
# The classes a workbook with a readable VBA project may be promoted from: what `classify`
# makes of a binary file or a spreadsheet. Vendored, generated, test and docs rules still win.
WORKBOOK_PROMOTED_FROM = {Classification.binary, Classification.data}
# Mixed into the inputs hash of a tool that holds a candidate n8n export outside its
# dependency and build directories; bump when how they are read changes (UNVAR-232).
WORKFLOW_READER = "n8n-nodes.1"
# The class an n8n export that reads may be promoted from: what `classify` makes of JSON.
WORKFLOW_PROMOTED_FROM = {Classification.config}
# Mixed into the inputs hash of a tool with a `build` directory under a source root
# (src/build, lib/build, apps/x/src/build), whose own code is now analysed (UNVAR-173); bump
# when how such a directory is judged changes (UNVAR-182: quoted markers, leading-comment
# banners, inline maps, tsc typings). Without one nothing is added.
SOURCE_BUILD_DIRS = "source-build.2"
# Mixed into the inputs hash of a tool with a file whose suffix the census names since
# UNVAR-280 (batch, VBScript, Razor, server templates ...), which it classed as data before;
# bump when NAMED_BY_EXTENSION changes. Without one nothing is added.
NAMED_LANGUAGES = "named-languages.1"
# Mixed into the inputs hash of a tool with a `.config` file, which the census classed as data
# before it read the XML ones as configuration (UNVAR-286). Without one nothing is added.
XML_CONFIG = "xml-config.1"
# Mixed into the inputs hash of a tool with one of these npm lockfiles, which the census did
# not class as lockfiles, nor the inventory read, before UNVAR-288; bump when how they are read
# changes. Without one nothing is added.
NPM_LOCKS = "npm-locks.1"
NPM_LOCK_NAMES = frozenset({"bun.lock", "npm-shrinkwrap.json"})
# Mixed into the inputs hash of a tool with a file that can name NuGet packages, which the
# inventory did not read before UNVAR-289; bump when how they are read changes. Without one
# nothing is added.
NUGET = "nuget.1"
# `scanners.dependencies` options only the scanner reads: changing one reruns the scan, never
# the inventory's osv-scanner lookup (UNVAR-93, UNVAR-134).
SCANNER_ONLY_OPTIONS = frozenset({"licences", "ignore_rules", "max_evidence"})
SAMPLE_BYTES = 8192
METRICS_CLASSES = {Classification.source, Classification.test}


def tracked_files(ctx: ToolContext) -> set[str] | None:
    """The paths in the tool's git index, relative to its source root, or None when there is
    no index to consult: a --files pile (even one copied with a .git inside), a linked folder
    without its own .git, or an index git can't read. Then .gitignore applies as written."""
    root = ctx.source_root
    if ctx.meta.origin_kind == "files" or not is_git_repo(root):
        return None
    try:
        out = git(["ls-files", "-z"], cwd=root)
    except GitError:  # an untrusted or broken repo: keep the .gitignore-only behaviour
        return None
    return set(filter(None, out.split("\0")))


def file_record(path: Path, rel_str: str, excluder: Excluder) -> tuple[FileRecord, bool]:
    """One file's census record and whether it is binary. Raises OSError if unreadable."""
    rel = PurePosixPath(rel_str)
    size = path.stat().st_size
    with path.open("rb") as fh:
        sample = fh.read(SAMPLE_BYTES)
    binary = is_binary(sample)
    lines = 0 if binary else count_lines_in_file(path)
    if not binary and is_notebook(rel) and (nb := load_notebook(path)) is not None:
        lines = count_lines(nb.view_bytes)  # its cells' lines, not its outputs' (UNVAR-133)
    # No reader sees the text of a file with a macro workbook's name, so a shebang line does
    # not make it code (UNVAR-216).
    language = None if binary or is_workbook(rel) else detect_language(rel, sample)
    reason = excluder.reason(rel)
    classification = classify(rel, language, sample)
    # A macro workbook with a VBA project that reads is source in VBA (UNVAR-181): its census
    # lines and bytes are its modules' view, never its cells. The folder and name rules
    # (vendored, generated, test, docs) decide as for a text file; an excluded one is not read.
    if (reason is None and classification in WORKBOOK_PROMOTED_FROM and is_workbook(rel)
            and (wb := load_workbook(path)) is not None):
        binary = False
        language = VBA
        size = len(wb.view_bytes)
        lines = count_lines(wb.view_bytes)
        classification = classify(rel, VBA, b"")
        if classification == Classification.data:  # a spreadsheet's suffix; its code is source
            classification = Classification.source
    # An n8n export that reads is source in n8n (UNVAR-232): its census lines and bytes are
    # its nodes' view, never its run data. Any other JSON stays what it was.
    elif (reason is None and classification in WORKFLOW_PROMOTED_FROM and is_workflow_name(rel)
            and (wf := load_workflow(path)) is not None):
        language = N8N
        size = len(wf.view_bytes)
        lines = count_lines(wf.view_bytes)
        classification = classify(rel, N8N, b"")
    return FileRecord(
        path=rel.as_posix(), bytes=size, lines=lines, language=language,
        classification=classification, excluded=reason is not None,
        exclusion_reason=reason,
    ), binary


def census_files(root: Path, tracked: set[str] | None = None) -> list[FileRecord]:
    """The census's file records for the source as it is now, without metrics, manifests or
    advisories, and without writing anything: what split reads, for a dry run's estimate.
    `tracked` is the git index (`tracked_files`), so the records match the real inventory's."""
    excluder = Excluder(root, tracked)
    records: list[FileRecord] = []
    for path, rel_str in walk_files(root)[0]:
        try:
            records.append(file_record(path, rel_str, excluder)[0])
        except OSError:
            continue
    return records


class InventoryPhase:
    name = "inventory"
    depends_on: tuple[str, ...] = ()  # reads only the source tree
    reads_source = True

    def inputs_hash(self, ctx: ToolContext) -> str:
        return self._hash(ctx, _previous_gaps(ctx), eol.bundle_date(), vulndata.bundle_date())

    def retry_pending(self, ctx: ToolContext) -> bool:
        """A census from before its content digest (UNVAR-34) reruns once: the phases after it
        are stale anyway under the new artifact hash, so they rerun once, with the digest."""
        try:
            raw = json.loads(ctx.paths.census.read_text(encoding="utf-8"))
            return not raw["data"].get("content_digest")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return False  # missing or unreadable: the hash check decides

    def _hash(self, ctx: ToolContext, gaps: list[str], eol_date: str | None = None,
              vuln_date: str | None = None) -> str:
        # The advisory lookup depends on whether osv-scanner is installed and on its options,
        # so installing it or changing them makes the inventory stale. Tracking or untracking a
        # gitignored file changes what is excluded without touching the tree (UNVAR-28).
        # The licence allowlist is the scanner's, never osv-scanner's (UNVAR-93): changing it
        # reruns the scan, not the lookup. Left out, an engagement without it hashes as before.
        # So are the scanner's own rule switches and evidence cap (UNVAR-134); the internal
        # package names change what the registry check sends, but an empty list hashes as
        # before.
        deps_options = json.dumps({k: v for k, v in ctx.config.scanners.get("dependencies",
                                                                             {}).items()
                                   if k not in SCANNER_ONLY_OPTIONS
                                   and not (k == "internal_packages" and not v)},
                                  sort_keys=True)
        tracked = tracked_files(ctx)
        index = "no-index" if tracked is None else hash_inputs(sorted(tracked))
        parts = [hash_tree(ctx.source_root), deps_options,
                 "osv" if shutil.which("osv-scanner") else "no-osv",
                 "off" if env_flag("UNVARNISH_DISABLE_OSV") else "on", index]
        # A grammar missing last time and on disk now makes the inventory stale, so a rerun
        # after `unvarnish grammars fetch` measures with it. Nothing missing adds nothing, so
        # the hash of a complete inventory is what it always was (UNVAR-45).
        recovered = [g for g in gaps if treesitter.grammar_cached(g)]
        if recovered:
            parts.append("grammars-now:" + ",".join(recovered))
        # A refreshed end-of-life bundle makes the inventory, and so the scan, stale. Without a
        # bundle nothing is added, so an engagement's hash stays what it was (UNVAR-43).
        if eol_date:
            parts.append("eol:" + eol_date)
        # Likewise the exploit data bundle, which marks the advisories (UNVAR-90).
        if vuln_date:
            parts.append("vulndata:" + vuln_date)
        # Online, the lookup also reads licences (UNVAR-93), so an online inventory from
        # before them reruns once; offline adds nothing and its hash is what it was.
        if ctx.config.scanners.get("dependencies", {}).get("offline", True) is False:
            parts.append("licences")
            # and whether each declared package is on its registry (UNVAR-134)
            # (the `registry` rule in ignore_rules turns it off: never a request then)
            parts.append("registry-off" if registry.switched_off(
                ctx.config.scanners.get("dependencies", {})) else "registry")
        parts.append(DEPENDENCY_RECORDS)
        # A tool with notebooks reruns once when they are read cell by cell (UNVAR-133): its
        # census lines, metrics and notes change. Without one nothing is added.
        rels = [rel for _, rel in walk_files(ctx.source_root)[0]]
        if any(is_notebook(rel) for rel in rels):
            parts.append(NOTEBOOK_READER)
        # Likewise a tool with macro workbooks, once they are read module by module
        # (UNVAR-181).
        if any(is_workbook(rel) for rel in rels):
            parts.append(WORKBOOK_READER)
        # Likewise a tool with a candidate n8n export (UNVAR-232), outside the directories
        # the census excludes as dependencies or build output; the read is cached by
        # (path, size, mtime), so the check reads no file twice in one process.
        if any(is_workflow_name(rel) and not _under_dependency_or_build(rel)
               and is_workflow_candidate(ctx.source_root / rel) for rel in rels):
            parts.append(WORKFLOW_READER)
        if has_source_build_dir(rels):
            parts.append(SOURCE_BUILD_DIRS)
        if any(PurePosixPath(rel).suffix.lower() in NAMED_BY_EXTENSION for rel in rels):
            parts.append(NAMED_LANGUAGES)
        if any(PurePosixPath(rel).suffix.lower() == ".config" for rel in rels):
            parts.append(XML_CONFIG)
        if any(PurePosixPath(rel).name in NPM_LOCK_NAMES for rel in rels):
            parts.append(NPM_LOCKS)
        if any(nuget.may_hold_nuget(rel) for rel in rels):
            parts.append(NUGET)
        return hash_inputs(parts)

    def outputs(self, ctx: ToolContext) -> list[Path]:
        return [ctx.paths.census, ctx.paths.metrics, ctx.paths.dependencies]

    def run(self, ctx: ToolContext) -> PhaseResult:
        root = ctx.source_root
        missing = missing_source(ctx)
        if missing is not None:  # fail, so no later phase rewrites anything from an empty tree
            return PhaseResult(phase=self.name, status=PhaseStatus.failed, message=missing)
        excluder = Excluder(root, tracked_files(ctx))
        tracked_ignored: list[str] = []
        records: list[FileRecord] = []
        metrics = []
        totals = CensusTotals()
        languages: dict[str, int] = {}
        measured: dict[str, int] = {}  # files measured, by the grammar they need
        failures: list[str] = []
        digest = hashlib.sha256()  # the tree's content, which a touch leaves alone (UNVAR-34)

        files, totals.symlinks_skipped = walk_files(root)
        for path, rel_str in files:
            try:
                rec, binary = file_record(path, rel_str, excluder)
                digest.update(f"{rel_str}\0{digest_file(path)}\0".encode())
            except OSError as exc:
                failures.append(f"{rel_str}: {exc}")
                continue
            size, lines, language, classification = (rec.bytes, rec.lines, rec.language,
                                                     rec.classification)
            # only files analysed because of the index: a tracked build/bundle.js is still
            # excluded as build output, and the findings document says these were analysed
            if not rec.excluded and excluder.tracked_despite_gitignore(PurePosixPath(rel_str)):
                tracked_ignored.append(rec.path)
            records.append(rec)
            totals.files += 1
            totals.bytes += size
            totals.lines += lines
            totals.by_classification[classification] = (
                totals.by_classification.get(classification, 0) + 1
            )
            if rec.excluded:
                totals.excluded_files += 1
                totals.excluded_bytes += size
                continue
            if classification == Classification.source and language:
                languages[language] = languages.get(language, 0) + lines
            if classification in METRICS_CLASSES and not binary:
                if language:
                    grammar = "javascript" if language == "html" else language
                    measured[grammar] = measured.get(grammar, 0) + 1
                try:
                    metrics.append(compute_metrics(path, rec.path, language))
                except Exception as exc:  # one bad file never kills a run
                    failures.append(f"{rec.path}: metrics failed: {exc!r}")

        notebook_notes = [
            f"{rec.path}: notebook read as text, not cell by cell ({problem}), so its line "
            f"numbers are lines of its JSON and its stored outputs were not set apart."
            for rec in records
            if is_notebook(rec.path) and not rec.excluded
            and rec.classification != Classification.binary
            and (problem := notebook_problem(root / rec.path))]
        workbook_notes = [
            note for rec in records if is_workbook(rec.path) and not rec.excluded
            and (note := workbook_note(root / rec.path, rec.path))]
        # An n8n export that cannot be read stays JSON configuration; the findings document
        # lists it under "Not analysed" with the reason (UNVAR-232).
        workflow_notes = [
            f"{rec.path}: n8n workflow not read node by node ({problem}), so its nodes were "
            f"not analysed."
            for rec in records
            if is_workflow_name(rec.path) and not rec.excluded
            and (problem := workflow_problem(root / rec.path))]
        deps, _, manifest_failures = parse_manifests(root, records)
        failures.extend(manifest_failures)
        deps, lockfiles, lock_notes = apply_lockfiles(root, records, deps)
        nuget_note = nuget.unread_note(root, records)
        gaps = sorted(g for g in measured if treesitter.grammar_unavailable(g))
        census = Census(tool=ctx.tool, files=records, totals=totals, languages=languages,
                        frameworks=frameworks_of(deps), failures=failures,
                        tracked_despite_gitignore=tracked_ignored, grammars_unavailable=gaps,
                        notes=([grammar_note(g, measured[g]) for g in gaps] + lock_notes
                               + ([nuget_note] if nuget_note else [])
                               + notebook_notes + workbook_notes + workflow_notes),
                        content_digest=digest.hexdigest())
        eol_date = eol.bundle_date()
        h = self._hash(ctx, gaps, eol_date, vulndata.bundle_date())
        write_artifact(ctx.paths.census, census, produced_by=self.name, inputs_hash=h)
        write_artifact(ctx.paths.metrics, Metrics(tool=ctx.tool, files=metrics),
                       produced_by=self.name, inputs_hash=h)
        options = dict(ctx.config.scanners.get("dependencies", {}))
        checked, advisories, note, packages = lookup_dependencies(root, options)
        advisories, exploit_date, exploit_note = vulndata.annotate(advisories)
        if packages is not None:
            deps = attach_licences(deps, packages)
        # Offline needs no note: the option says why, and the artifact stays as it was.
        offline = options.get("offline", True) is not False
        licences_note = None if packages is not None or offline else note or "not looked up"
        # deps.dev knows each declared package (UNVAR-134); online only, never a manifest's
        # git, URL or local source
        skip = (set() if offline else
                provenance.source_names(provenance.manifest_sources(root, records)))
        found = registry.check_registry(deps, options, skip=skip)
        write_artifact(ctx.paths.dependencies,
                       Dependencies(tool=ctx.tool, dependencies=deps, advisories_checked=checked,
                                    advisories=advisories, advisories_note=note,
                                    eol_data_date=eol_date,
                                    exploit_data_date=exploit_date,
                                    exploit_data_note=exploit_note,
                                    licences_checked=packages is not None,
                                    licences_note=licences_note,
                                    packages=packages or [], lockfiles=lockfiles,
                                    registry_checked=found.checked,
                                    registry_note=found.note,
                                    registry_missing=found.missing),
                       produced_by=self.name, inputs_hash=h)
        message = f"{plural(totals.files, 'file')}, {len(metrics)} measured"
        if gaps:
            message += f"; no tree-sitter grammar for {', '.join(gaps)}"
        return PhaseResult(phase=self.name, status=PhaseStatus.ok, failures=failures,
                           message=message)


def _under_dependency_or_build(rel: str) -> bool:
    """Whether a file sits under a directory the census excludes by name alone."""
    parts = PurePosixPath(rel).parts[:-1]
    return any(is_dependency_or_build_dir(PurePosixPath(*parts[:i + 1]))
               for i in range(len(parts)))


def workbook_note(path: Path, rel: str) -> str | None:
    """The findings document's "Not analysed" line for a macro workbook whose VBA project
    cannot be read, which stays binary (UNVAR-181), or for HTML, CSV or another format saved
    under a workbook's name, which reads as nothing (UNVAR-216); None when nothing is missed."""
    if misnamed_workbook(path):
        # gitleaks, Opengrep, a SARIF import and git history may still cite the path
        return (f"{rel}: not in a format that holds VBA macros (for example HTML or CSV saved "
                f"under a workbook's name), so the built-in scanners and the models did not "
                f"read the file.")
    if problem := workbook_problem(path):
        return f"{rel}: VBA macros not read ({problem}), so its modules were not analysed."
    return None


def grammar_note(language: str, files: int) -> str:
    """The findings document's line for a grammar that could not be loaded (UNVAR-45)."""
    reason = treesitter.grammar_unavailable(language)
    return (f"No tree-sitter grammar for {language} ({reason}): "
            f"{plural(files, 'file')} measured by line counts only, without function lengths, "
            f"nesting, or structural units; {treesitter.FETCH_HINT}.")


def _previous_gaps(ctx: ToolContext) -> list[str]:
    """The grammars the last inventory ran without, read from its census; [] if none."""
    try:
        raw = json.loads(ctx.paths.census.read_text(encoding="utf-8"))
        return list(raw["data"].get("grammars_unavailable") or [])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return []
