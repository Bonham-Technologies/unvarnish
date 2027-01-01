from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from unvarnish.analysis.datafiles import skipped_as_records
from unvarnish.analysis.notebooks import is_notebook, load_notebook
from unvarnish.analysis.workbooks import Workbook, is_workbook, load_workbook
from unvarnish.analysis.workflows import Workflow, is_workflow_name, load_workflow
from unvarnish.artifacts import hash_files, hash_inputs, read_artifact, write_artifact
from unvarnish.model.budget import RunInterrupted
from unvarnish.phases.base import PhaseResult, PhaseStatus, ToolContext
from unvarnish.render.markdown import code_span
from unvarnish.scanners import load_scanners
from unvarnish.scanners.agent_setup import RULES as SETUP_RULES
from unvarnish.scanners.agent_setup import SCANNER as SETUP_SCANNER
from unvarnish.scanners.agent_setup import setup_kind
from unvarnish.scanners.ai_usage import NAME as AI_USAGE
from unvarnish.scanners.base import ScanContext, Scanner
from unvarnish.scanners.cwe import CWE_RULES
from unvarnish.scanners.duplication import NAME as DUPLICATION
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.scanners.external import NAME as EXTERNAL
from unvarnish.scanners.external import external_inputs_digest, run_import
from unvarnish.scanners.runtime import NAME as RUNTIME
from unvarnish.scanners.sensitive_data import NAME as SENSITIVE_DATA
from unvarnish.schemas.ai_usage import AIUsage
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    Finding,
    compute_finding_id,
    is_evidence_path,
)
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, Dependencies, Metrics
from unvarnish.schemas.scan import AgentSetup, ScannerFindings, SkippedScanner, SuiteQuality
from unvarnish.schemas.sensitive_data import SensitiveData
from unvarnish.util.plural import is_are, plural

# Bump when scanner summaries, notes or detection rules change, so a scan written by an
# earlier version reruns once (deterministic, no model calls) instead of rendering the old
# text or findings (UNVAR-57, UNVAR-67, UNVAR-81, UNVAR-82, UNVAR-90, UNVAR-91, UNVAR-92,
# UNVAR-93, UNVAR-100, UNVAR-108, UNVAR-109, UNVAR-127, UNVAR-133, UNVAR-134, UNVAR-136,
# UNVAR-131, UNVAR-137, UNVAR-142, UNVAR-144, UNVAR-156, UNVAR-157, UNVAR-172, UNVAR-176,
# UNVAR-177, UNVAR-178, UNVAR-190, UNVAR-192, UNVAR-198, UNVAR-180, UNVAR-201, UNVAR-195,
# UNVAR-194, UNVAR-202, UNVAR-151, UNVAR-171, UNVAR-169, UNVAR-182, UNVAR-168, UNVAR-152,
# UNVAR-226, UNVAR-227, UNVAR-167, UNVAR-212, UNVAR-215, UNVAR-230, UNVAR-232, UNVAR-236,
# UNVAR-235, UNVAR-238, UNVAR-231, UNVAR-234, UNVAR-240,
# UNVAR-243, UNVAR-244, UNVAR-213, UNVAR-253, UNVAR-254, UNVAR-264,
# UNVAR-256, UNVAR-265, UNVAR-280, UNVAR-281, UNVAR-286).
SCANNER_TEXT_VERSION = "2027-01-01.1"

# Scanners that build an inventory artifact, which the scan phase writes beside the findings
# (UNVAR-91, UNVAR-100, UNVAR-253), and the duplication hash set compare joins (UNVAR-136):
# scanner name -> ToolPaths attribute.
INVENTORIES = {AI_USAGE: "ai_usage", SENSITIVE_DATA: "sensitive_data",
               DUPLICATION: "duplication", RUNTIME: "runtime"}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f.severity], f.evidence[0].path,
                       f.evidence[0].line_start or 0, f.title),
    )


def hide_notebook_json_excerpts(findings: list[Finding], source_root: Path) -> None:
    """Drop the excerpt of evidence that cites a line of a notebook's JSON (UNVAR-133).

    The scanners that still read a notebook as text (gitleaks, `ai_usage`, `client_exposure`,
    `hidden_text`, `sast`, `end_of_life`, `deployment_exposure`) cite lines of the `.ipynb`
    file, and such a line may be a stored output's: a printed row of data. Whole or hidden,
    as for the scanners that read outputs: the line number and note stay, the text goes, so
    no output reaches a document or `ask`'s model. Evidence in a cell, in any other file,
    or in a notebook read as text (listed under "Not analysed") is untouched."""
    parsed: dict[str, bool] = {}
    for f in findings:
        for e in f.evidence:
            if e.excerpt is None or e.cell is not None or not is_notebook(e.path):
                continue
            if e.path not in parsed:
                parsed[e.path] = load_notebook(source_root / e.path) is not None
            if parsed[e.path]:
                e.excerpt = None


def hide_data_file_excerpts(findings: list[Finding]) -> None:
    """Drop the excerpt of evidence that cites a data file (UNVAR-244).

    The scanners that read code skip data files (`skipped_as_records`, the set UNVAR-231 keeps
    out of extract units and `grep_source`), but the credential readers read every text file
    (the built-in `secrets` rules, gitleaks, Opengrep) and a SARIF import cites what its own
    tool read, so their evidence can cite a line of a CSV: a row. The path, line and note
    stay, so a credential committed in an export is still reported; the row's text goes, so
    no other cell of it reaches a document, an export or a model. A macro workbook is not a
    data file here: `place_workbook_evidence` handles it."""
    for f in findings:
        for e in f.evidence:
            if e.excerpt is not None and skipped_as_records(e.path):
                e.excerpt = None


def hide_agent_config_excerpts(findings: list[Finding]) -> None:
    """Drop the excerpt of evidence that cites an AI agent's settings, hooks, MCP or Codex
    config (UNVAR-264).

    Their lines are command lines, environment values and URLs, and the agent setup pass
    promises that none is copied into a report. Every other scanner reads those files too: a
    hook's URL is a hardcoded URL, and its line holds the header beside it. The path, line and
    note stay (a note may name the URL or host reported, as anywhere else). The pass's own
    excerpts, written with the values left out, are kept. A skill's file is prose, and is
    masked as any other file is."""
    for f in findings:
        own = any(t.startswith(f"{SETUP_SCANNER}:") and t.split(":", 1)[1] in SETUP_RULES
                  for t in f.tags)
        for e in f.evidence:
            if e.excerpt is not None and not own and setup_kind(e.path) not in (None, "skill"):
                e.excerpt = None


# Findings whose lines are lines of the file on disk, never of what the built-in scanners
# read: gitleaks and Opengrep read the files themselves, a SARIF import cites what its own
# tool read, and git history holds the file as it was (UNVAR-181).
RAW_FILE_TAGS = frozenset({"gitleaks", "opengrep", "history"})


def cites_raw_file(f: Finding) -> bool:
    return f.scanner == EXTERNAL or bool(RAW_FILE_TAGS & set(f.tags))


def place_workbook_evidence(findings: list[Finding], source_root: Path) -> None:
    """Evidence in a macro workbook as a VBA module and lines within it (UNVAR-181).

    The built-in scanners read a workbook's view (its modules' source, never its cells), so
    their lines are view lines: each becomes a module and a line in it, as the VBA editor
    numbers it. Lines another tool read in the file itself (gitleaks, Opengrep, a SARIF
    import, git history), or any line in a workbook whose macros are not read, are no line
    of a module: the line and excerpt go, the path and note stay, so no cell's text reaches
    a document, `ask` or the secret masking that reads gitleaks lines back from the scan. A
    finding whose id was keyed on a view line is keyed on its module and line instead, as a
    model finding is."""
    loaded: dict[str, Workbook | None] = {}
    for f in findings:
        if not any(is_workbook(e.path) for e in f.evidence):
            continue
        first = f.evidence[0]
        derived = f.id == compute_finding_id(f.tool, f.category, f.title, first)
        raw = cites_raw_file(f)
        for i, e in enumerate(f.evidence):
            if not is_workbook(e.path) or e.vba_module is not None:
                continue
            if e.path not in loaded:
                loaded[e.path] = load_workbook(source_root / e.path)
            wb = loaded[e.path]
            placed = (wb.evidence(e.path, e.line_start, e.line_end, excerpt=e.excerpt,
                                  fingerprint=e.fingerprint, note=e.note)
                      if wb is not None and not raw and e.line_start is not None else None)
            if placed is not None:
                f.evidence[i] = placed
            else:
                e.line_start = e.line_end = None
                e.excerpt = None
        if derived and f.evidence[0] is not first:
            f.id = compute_finding_id(f.tool, f.category, f.title, f.evidence[0])


def place_workbook_rows(usage: AIUsage | SensitiveData, source_root: Path) -> None:
    """The AI usage and sensitive-data inventories' rows in a macro workbook as a VBA module
    and a line in it, as `place_workbook_evidence` places findings (UNVAR-181)."""
    loaded: dict[str, Workbook | None] = {}
    rows = (usage.fields if isinstance(usage, SensitiveData)
            else [*usage.services, *usage.calls, *usage.tool_definitions])
    for row in rows:
        if not is_workbook(row.path) or row.vba_module is not None:
            continue
        if row.path not in loaded:
            loaded[row.path] = load_workbook(source_root / row.path)
        wb = loaded[row.path]
        where = wb.locate(row.line) if wb is not None else None
        if where is not None:
            row.vba_module, row.line = where


def place_workflow_evidence(findings: list[Finding], source_root: Path) -> None:
    """Evidence in an n8n export as a node and lines within it (UNVAR-232).

    The built-in scanners read an export's view (its nodes, redacted), so their lines are
    view lines: each becomes a node and a line in it, and a finding whose id was keyed on a
    view line is keyed on its node and line instead. Lines another tool read in the file
    itself (gitleaks, Opengrep, a SARIF import, git history) are lines of the JSON: they
    stay, but their excerpt goes, since the JSON holds what the view masks. Evidence in an
    export that does not read is untouched: every reader read it as before."""
    loaded: dict[str, Workflow | None] = {}

    def flow(path: str) -> Workflow | None:
        if path not in loaded:
            loaded[path] = (load_workflow(source_root / path) if is_workflow_name(path)
                            else None)
        return loaded[path]

    for f in findings:
        if not any(e.workflow_node is None and flow(e.path) is not None for e in f.evidence):
            continue
        first = f.evidence[0]
        derived = f.id == compute_finding_id(f.tool, f.category, f.title, first)
        raw = cites_raw_file(f)
        for i, e in enumerate(f.evidence):
            wf = flow(e.path) if e.workflow_node is None else None
            if wf is None:
                continue
            if raw:
                e.excerpt = None
                continue
            placed = (wf.evidence(e.path, e.line_start, e.line_end, excerpt=e.excerpt,
                                  fingerprint=e.fingerprint, note=e.note)
                      if e.line_start is not None else None)
            if placed is not None:
                f.evidence[i] = placed
        if derived and f.evidence[0] is not first:
            f.id = compute_finding_id(f.tool, f.category, f.title, f.evidence[0])


def place_workflow_rows(usage: AIUsage | SensitiveData, source_root: Path) -> None:
    """The AI usage and sensitive-data inventories' rows in an n8n export as a node and a
    line in it (UNVAR-232). The row keeps its file and view line where none maps."""
    loaded: dict[str, Workflow | None] = {}
    rows = (usage.fields if isinstance(usage, SensitiveData)
            else [*usage.services, *usage.calls, *usage.tool_definitions])
    for row in rows:
        if row.workflow_node is not None or not is_workflow_name(row.path):
            continue
        if row.path not in loaded:
            loaded[row.path] = load_workflow(source_root / row.path)
        wf = loaded[row.path]
        where = wf.locate(row.line) if wf is not None else None
        if where is not None:
            row.workflow_node, row.line = where


def without_uncitable_paths(census: Census, metrics: Metrics, deps: Dependencies
                            ) -> tuple[Census, Metrics, Dependencies, str | None]:
    """The scanners' inputs less the files evidence cannot cite (a name with a backslash),
    and a note naming them, or None when there are none (UNVAR-131). Without this, one such
    file failed every scanner that reported it."""
    dropped = [r.path for r in census.files if not is_evidence_path(r.path)]
    if not dropped:
        return census, metrics, deps, None

    def ok(path: str | None) -> bool:
        return path is None or is_evidence_path(path)

    census = census.model_copy(update={"files": [r for r in census.files if ok(r.path)]})
    metrics = metrics.model_copy(update={"files": [m for m in metrics.files if ok(m.path)]})
    deps = deps.model_copy(update={
        "dependencies": [d for d in deps.dependencies if ok(d.manifest) and ok(d.lockfile)],
        "advisories": [a for a in deps.advisories if ok(a.get("manifest"))],
        "packages": [p for p in deps.packages if ok(p.manifest)],
        "registry_missing": [m for m in deps.registry_missing if ok(m.manifest)],
        "lockfiles": [p for p in deps.lockfiles if ok(p)],
    })
    shown = ", ".join(code_span(p) for p in dropped[:10])
    more = f", and {len(dropped) - 10} more" if len(dropped) > 10 else ""
    return census, metrics, deps, (
        f"scan: {plural(len(dropped), 'file')} whose name holds a backslash "
        f"{is_are(len(dropped))} not scanned, because a finding cannot cite such a path: "
        f"{shown}{more}.")


class ScanPhase:
    name = "scan"
    reads_source = True  # fails when the source is gone (UNVAR-31)
    depends_on = ("inventory", "git")  # census, metrics, dependencies, git

    def __init__(self, scanners: Sequence[Scanner] | None = None) -> None:
        self._scanners = list(scanners) if scanners is not None else None

    def _all_scanners(self) -> list[Scanner]:
        return self._scanners if self._scanners is not None else load_scanners()

    def scanners(self) -> list[Scanner]:
        """The scanners to run. A plugin named `external` is left out: the name is reserved
        for the SARIF import (UNVAR-178), which runs after them."""
        return [s for s in self._all_scanners() if s.name != EXTERNAL]

    def _artifacts(self, ctx: ToolContext) -> list[Path]:
        return [ctx.paths.census, ctx.paths.metrics, ctx.paths.git, ctx.paths.dependencies]

    def inputs_hash(self, ctx: ToolContext) -> str:
        names = [s.name for s in self.scanners()]
        options = json.dumps({n: ctx.config.scanners.get(n, {}) for n in names}, sort_keys=True)
        # The band table (UNVAR-42): a scan from before the bands, or of other bands, reruns.
        bands = json.dumps(EFFORT_RULES, sort_keys=True)
        # The CWE table (UNVAR-95): likewise, so a cached scan gains its CWE ids once.
        cwes = json.dumps(CWE_RULES, sort_keys=True)
        # What a scanner reads outside the source, such as sast's rule files (UNVAR-89).
        extra = [digest(dict(ctx.config.scanners.get(s.name, {})), ctx.engagement.root)
                 for s in self.scanners()
                 if (digest := getattr(s, "inputs_digest", None)) is not None]
        # The SARIF import (UNVAR-178): its options and every file it reads. Never raises.
        external_options = dict(ctx.config.scanners.get(EXTERNAL, {}))
        external = external_inputs_digest(ctx.engagement.root, ctx.paths, ctx.tool,
                                          external_options)
        return hash_inputs([hash_files(self._artifacts(ctx)), ",".join(names), options, bands,
                            cwes, SCANNER_TEXT_VERSION, *[e for e in extra if e],
                            json.dumps(external_options, sort_keys=True, default=str),
                            external])

    def outputs(self, ctx: ToolContext) -> list[Path]:
        # An inventory is written only when its scanner is registered (UNVAR-91, UNVAR-100).
        names = {s.name for s in self.scanners()}
        return [ctx.paths.scanner_findings,
                *[getattr(ctx.paths, attr) for name, attr in INVENTORIES.items()
                  if name in names]]

    def run(self, ctx: ToolContext) -> PhaseResult:
        census = read_artifact(ctx.paths.census, Census).data
        metrics = read_artifact(ctx.paths.metrics, Metrics).data
        git = read_artifact(ctx.paths.git, GitStats).data
        deps = read_artifact(ctx.paths.dependencies, Dependencies).data
        census, metrics, deps, uncitable = without_uncitable_paths(census, metrics, deps)

        findings: list[Finding] = []
        skipped: list[SkippedScanner] = []
        notes: list[str] = [uncitable] if uncitable else []
        coverage: dict[str, dict[str, int]] = {}
        coverage_files: dict[str, dict[str, list[str]]] = {}
        oversized_functions: dict[str, int] = {}
        test_quality: SuiteQuality | None = None
        agent_setup: AgentSetup | None = None
        run_names: list[str] = []
        inventories: dict[str, object] = {}
        if any(s.name == EXTERNAL for s in self._all_scanners()):
            notes.append(f"scanner plugin '{EXTERNAL}' ignored: the name is reserved for SARIF "
                         "import")
        for scanner in self.scanners():
            run_names.append(scanner.name)
            sctx = ScanContext(
                tool=ctx.tool, source_root=ctx.source_root, census=census, metrics=metrics,
                git=git, dependencies=deps,
                options=dict(ctx.config.scanners.get(scanner.name, {})),
                engagement_root=ctx.engagement.root,
            )
            try:
                findings.extend(scanner.run(sctx))
                if scanner.name in INVENTORIES and sctx.inventory is not None:
                    inventories[scanner.name] = sctx.inventory
                if (counts := getattr(scanner, "coverage", None)) is not None:
                    coverage[scanner.name] = dict(counts)
                if (paths := getattr(scanner, "coverage_files", None)) is not None:
                    coverage_files[scanner.name] = {k: list(v) for k, v in paths.items()}
                if (counts := getattr(scanner, "oversized_functions", None)) is not None:
                    oversized_functions = dict(counts)  # oversized_files (UNVAR-177)
                if (quality := getattr(scanner, "test_quality", None)) is not None:
                    test_quality = quality  # hygiene (UNVAR-180)
                if (setup := getattr(scanner, "agent_setup", None)) is not None:
                    agent_setup = setup  # hidden_text's agent setup pass (UNVAR-230)
            except RunInterrupted:  # Ctrl-C: the phase stays stale, so the next run scans
                raise
            except Exception as exc:  # a broken scanner is recorded, never fatal
                skipped.append(SkippedScanner(name=scanner.name, error=repr(exc)))
            notes.extend(getattr(scanner, "notes", None) or [])

        # Results files from the client's own scanners (UNVAR-178), after the scanners and in
        # their own guard: a broken import is recorded, never fatal.
        imports = []
        try:
            outcome = run_import(ScanContext(
                tool=ctx.tool, source_root=ctx.source_root, census=census, metrics=metrics,
                git=git, dependencies=deps,
                options=dict(ctx.config.scanners.get(EXTERNAL, {})),
                engagement_root=ctx.engagement.root), ctx.paths)
            findings.extend(outcome.findings)
            notes.extend(outcome.notes)
            imports = outcome.imports
        except Exception as exc:
            skipped.append(SkippedScanner(name=EXTERNAL, error=repr(exc)))

        # Each inventory (the AI services, UNVAR-91; sensitive data, UNVAR-100) is absent when
        # its scanner did not run or failed, which the documents show as "not checked", never
        # as an empty inventory.
        for name, attr in INVENTORIES.items():
            path = getattr(ctx.paths, attr)
            if isinstance(inventories.get(name), AIUsage | SensitiveData):
                place_workbook_rows(inventories[name], ctx.source_root)
                place_workflow_rows(inventories[name], ctx.source_root)
            if name in inventories:
                write_artifact(path, inventories[name], produced_by=self.name,
                               inputs_hash=self.inputs_hash(ctx))
            else:
                path.unlink(missing_ok=True)
        hide_notebook_json_excerpts(findings, ctx.source_root)
        hide_data_file_excerpts(findings)
        hide_agent_config_excerpts(findings)
        place_workbook_evidence(findings, ctx.source_root)
        place_workflow_evidence(findings, ctx.source_root)
        out = ScannerFindings(tool=ctx.tool, findings=sort_findings(findings), skipped=skipped,
                              scanners_run=run_names, notes=notes, coverage=coverage,
                              coverage_files=coverage_files,
                              oversized_functions=oversized_functions, imports=imports,
                              test_quality=test_quality, agent_setup=agent_setup)
        write_artifact(ctx.paths.scanner_findings, out, produced_by=self.name,
                       inputs_hash=self.inputs_hash(ctx))
        return PhaseResult(
            phase=self.name, status=PhaseStatus.ok,
            message=(f"{plural(len(findings), 'finding')} from "
                     f"{plural(len(run_names) - len(skipped), 'scanner')}"),
            failures=[f"{s.name}: {s.error}" for s in skipped],
        )
