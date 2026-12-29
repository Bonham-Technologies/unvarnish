from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from unvarnish.analysis.context import owner_part
from unvarnish.analysis.delta import MATCH_VERSION, compute_delta
from unvarnish.analysis.effort import effort_days_part
from unvarnish.artifacts import hash_files, hash_inputs, read_artifact, write_artifact
from unvarnish.config import EngagementConfig, active_triage, user_config_path
from unvarnish.model.base import Backend, BackendUnavailable
from unvarnish.model.batch import find_batcher
from unvarnish.model.budget import BudgetTracker, record_cost
from unvarnish.model.registry import NoModelConfigured, resolve_backend, resolve_model_ref
from unvarnish.phases.base import PhaseResult, PhaseStatus, ToolContext
from unvarnish.phases.modelrun import batch_first_calls, merge_failures
from unvarnish.render.architecture import (
    build_architecture_context,
    has_scanner_tables,
    uses_ai,
)
from unvarnish.render.findings import build_findings_context, selftest_note_for
from unvarnish.render.inputs import RenderInputs, _optional, load_render_inputs
from unvarnish.render.markdown import (
    is_overridden,
    make_env,
    prose_block_names,
    render_document,
    template_source_hash,
)
from unvarnish.render.prose import PROSE_PROMPT_VERSION, first_prose_requests, generate_prose
from unvarnish.render.requirements import build_requirements_context
from unvarnish.schemas.ai_usage import AIUsage
from unvarnish.schemas.analysis import ExtractState, FailureRecord
from unvarnish.schemas.cost import CostEntry, Usage
from unvarnish.schemas.delta import DELTA_SCHEMA_VERSION, BaselineSnapshot, Delta
from unvarnish.schemas.diagrams import DiagramSet
from unvarnish.schemas.render import RenderState
from unvarnish.schemas.runtime import RuntimeInventory
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.selftest import ModelSelftest
from unvarnish.schemas.sensitive_data import SensitiveData

log = logging.getLogger("unvarnish.render")

Builder = Callable[[ToolContext, RenderInputs], dict]
# Whether a document has the inputs it needs; None: always.
Needs = Callable[[RenderInputs], bool] | None
# (template, ToolPaths attribute, context builder, what the document needs)
ARCHITECTURE = "architecture.md.j2"
DOCUMENTS: list[tuple[str, str, Builder, Needs]] = [
    ("findings.md.j2", "findings_doc", build_findings_context, None),
    # Without a model, architecture.md holds only what the scanners read: "Running it"
    # (UNVAR-253), hardcoded values, AI services and agent setup files (UNVAR-267). It is
    # written when there is any, and never through a template override (`_withheld`).
    (ARCHITECTURE, "architecture_doc", build_architecture_context,
     lambda inp: (inp.tool_model is not None or has_running_it(inp.runtime)
                  or uses_ai(inp.ai_usage) or has_scanner_tables(inp.scan))),
    # Without a model, requirements.md holds only the sensitive data section, written when
    # field names suggest any (UNVAR-100) or data files are committed (UNVAR-231).
    ("requirements.md.j2", "requirements_doc", build_requirements_context,
     lambda inp: inp.requirements is not None or has_sensitive_fields(inp.sensitive_data)),
]


def has_sensitive_fields(sd: SensitiveData | None) -> bool:
    """Whether the sensitive data section has anything to list: a field whose name matched,
    or a data or model file committed with the code (UNVAR-231)."""
    return sd is not None and (bool(sd.fields) or bool(sd.data_files))


def has_running_it(runtime: RuntimeInventory | None) -> bool:
    """Whether the "Running it" section has anything to list (UNVAR-253)."""
    return runtime is not None and not runtime.is_empty()


def _holds[T](path: Path, cls: type[T], anything: Callable[[T], bool]) -> bool:
    """Whether the artifact at `path` has anything to show; one that is missing or cannot be
    read has not, as render reads it."""
    if not path.exists():
        return False
    try:
        return anything(read_artifact(path, cls).data)  # type: ignore[arg-type]
    except Exception:
        return False


def override_dirs(root: Path, config: EngagementConfig) -> list[Path]:
    dirs = [root / "templates"]
    if config.report.templates_dir:
        tdir = Path(config.report.templates_dir).expanduser()
        dirs.append(tdir if tdir.is_absolute() else root / tdir)
    dirs.append(user_config_path().parent / "templates")
    return dirs


def triage_part(config: EngagementConfig) -> list[str]:
    """The reviewer's triage in a render phase's inputs hash (UNVAR-132): only when there is
    one, so an engagement without it hashes as before. It joins the render, compare and brief
    hashes alone, so a triage change re-renders without rerunning extract or verify."""
    t = active_triage(config)
    return [t.model_dump_json()] if t is not None else []


def template_override_dirs(ctx: ToolContext) -> list[Path]:
    return override_dirs(ctx.engagement.root, ctx.config)


class RenderPhase:
    runs_after_stop = True
    name = "render"
    depends_on = ("inventory", "git", "scan", "split", "extract", "rollup_modules",
                  "rollup_tool", "verify")  # every artifact (_inputs)

    def __init__(self, backend: Backend | None = None) -> None:
        self._backend = backend

    def _resolve(self, ctx: ToolContext) -> Backend | None:
        if self._backend is not None:
            return self._backend
        try:
            return resolve_backend(ctx.engagement, self.name)
        except NoModelConfigured:
            return None

    def _env(self, ctx: ToolContext):
        return make_env(template_override_dirs(ctx))

    def _inputs(self, ctx: ToolContext) -> list[Path]:
        p = ctx.paths
        return [p.census, p.metrics, p.git, p.dependencies, p.scanner_findings, p.units_index,
                p.extract_state, p.modules_index, p.tool_model, p.capabilities,
                p.model_findings, p.failures, p.ai_usage, p.sensitive_data, p.runtime]

    def inputs_hash(self, ctx: ToolContext) -> str:
        env = self._env(ctx)
        ref = resolve_model_ref(ctx.config, self.name)
        model_part = f"{ref.backend}|{ref.model}|{ref.effort or ''}" if ref else "no-model"
        # The baseline only counts when there is one, so a run without it hashes as before.
        # It changes this phase's hash alone: a new baseline re-renders, no model phase reruns.
        b = ctx.config.baseline
        baseline_part = ([hash_files([ctx.paths.baseline]), ",".join(sorted(b.accepted)),
                          str(b.line_drift), str(DELTA_SCHEMA_VERSION), MATCH_VERSION]
                         if ctx.paths.baseline.exists() else [])
        # Likewise the model self-test note (UNVAR-103): only when this tool's findings
        # document gets one, so a passing or unrelated self-test re-renders nothing.
        note = selftest_note_for(
            _optional(ctx.engagement.model_selftest_file, ModelSelftest),
            _optional(ctx.paths.extract_state, ExtractState))
        selftest_part = [json.dumps(note, sort_keys=True)] if note else []
        return hash_inputs([
            hash_files(self._inputs(ctx)),
            *(template_source_hash(env, t) for t, _, _, _ in DOCUMENTS),
            ctx.config.client or "", ctx.config.consultant or "", ctx.config.report.tone,
            ctx.config.report.detail_from,  # the findings template compacts below it (UNVAR-51)
            # Rows in "Where change concentrates" (UNVAR-177): this phase's hash alone, so a new
            # count re-renders and nothing upstream reruns.
            str(ctx.config.report.hotspots),
            PROSE_PROMPT_VERSION, model_part, *baseline_part, *selftest_part,
            *effort_days_part(ctx.config), *triage_part(ctx.config),
            *owner_part(ctx.config, ctx.tool),
        ])

    def outputs(self, ctx: ToolContext) -> list[Path]:
        p = ctx.paths  # the documents `run` writes, or the phase would never be fresh
        out = [p.render_state, p.findings_doc]
        if p.baseline.exists():
            out.append(p.delta)
        if p.tool_model.exists() or (
                (_holds(p.runtime, RuntimeInventory, has_running_it)
                 or _holds(p.ai_usage, AIUsage, uses_ai)
                 or _holds(p.scanner_findings, ScannerFindings, has_scanner_tables))
                and not is_overridden(self._env(ctx), ARCHITECTURE)):
            out.append(p.architecture_doc)
        if p.capabilities.exists() or _holds(p.sensitive_data, SensitiveData,
                                             has_sensitive_fields):
            out.append(p.requirements_doc)
        return out

    @staticmethod
    def _withheld(env, template: str, inp: RenderInputs) -> bool:
        """Whether a document is left out because only what the scanners read could be written
        and the template is an override: one written before UNVAR-253 may take a tool model
        for granted, and the client's own layout is not swapped for the bundled one."""
        return (template == ARCHITECTURE and inp.tool_model is None
                and is_overridden(env, template))

    def _delta(self, ctx: ToolContext, inp: RenderInputs,
               failures: list[FailureRecord]) -> Delta | None:
        """This run's findings against the baseline snapshot; no model calls (UNVAR-40)."""
        if not ctx.paths.baseline.exists():
            ctx.paths.delta.unlink(missing_ok=True)  # the baseline was removed
            return None
        try:
            snap = read_artifact(ctx.paths.baseline, BaselineSnapshot).data
            if snap.schema_version != DELTA_SCHEMA_VERSION:
                raise ValueError(f"schema version {snap.schema_version}; rerun with --baseline")
        except Exception as exc:  # a broken snapshot costs the section, not the documents
            failures.append(FailureRecord(phase=self.name, unit_id="baseline",
                                          path=ctx.paths.baseline.name, error=repr(exc)[:500]))
            ctx.paths.delta.unlink(missing_ok=True)
            return None
        b = ctx.config.baseline
        return compute_delta(ctx.tool, snap, inp.scan, inp.model_findings,
                             accepted=b.accepted, drift=b.line_drift, triage=inp.triage)

    def run(self, ctx: ToolContext) -> PhaseResult:
        inp = load_render_inputs(ctx)
        env = self._env(ctx)
        backend = self._resolve(ctx)
        ref = resolve_model_ref(ctx.config, self.name)
        effort = ref.effort if ref else None
        budget = ctx.budget or BudgetTracker(ctx.config.budget.max_tokens)
        tone = ctx.config.report.tone
        usage = Usage()
        failures: list[FailureRecord] = []
        inp.delta = self._delta(ctx, inp, failures)
        written: list[str] = []
        hashes: dict[str, str] = {}
        diagrams: dict = {}
        stopped = False
        retry_later = False
        ctx.paths.docs.mkdir(parents=True, exist_ok=True)
        # Each document's context and prose facts first, so that in batch mode every prose
        # block of the tool goes in one message batch before any document is written.
        prepared: dict[str, tuple[dict, dict[str, dict]] | Exception] = {}
        notes: list[str] = []
        for template, attr, builder, required in DOCUMENTS:
            if required is not None and not required(inp):
                continue
            if self._withheld(env, template, inp):
                notes.append(f"{getattr(ctx.paths, attr).name} not written: its template is an "
                             "override, which needs a tool model")
                continue
            try:
                names = prose_block_names(env, template)
                # Named only in a document that asks for prose: an override may ask for none.
                inp.prose_model = (f"{backend.name}/{backend.model}"
                                   if backend is not None and names else None)
                context = builder(ctx, inp)
                if context.get("no_prose"):  # built without its model inputs (UNVAR-100)
                    names = []
                prepared[template] = (context, {n: context["prose_facts"].get(n, {})
                                                for n in names})
            except BackendUnavailable:
                raise
            except Exception as exc:  # reported below, where the document is written
                prepared[template] = exc
        batch_usage = Usage()
        if backend is not None and find_batcher(backend) is not None:
            batch_usage = batch_first_calls(ctx, self.name, backend, [
                req for item in prepared.values() if not isinstance(item, Exception)
                for req in first_prose_requests(item[1], tone=tone, effort=effort)], budget)
        try:
            for template, attr, _, required in DOCUMENTS:
                path: Path = getattr(ctx.paths, attr)
                if (required is not None and not required(inp)
                        or self._withheld(env, template, inp)):
                    path.unlink(missing_ok=True)  # its inputs are gone; never keep a stale document
                    continue
                try:
                    item = prepared[template]
                    if isinstance(item, Exception):
                        raise item
                    context, facts = item
                    diagrams.update(context.get("diagrams", {}))
                    prose = generate_prose(backend, facts, tone=tone, effort=effort, budget=budget)
                    usage = usage + prose.usage
                    failures.extend(prose.failures)
                    stopped = stopped or prose.stopped_for_budget
                    retry_later = retry_later or bool(prose.failures and backend is not None)
                    doc = render_document(env, template, {**context, "prose": prose.text})
                except BackendUnavailable:
                    raise
                except Exception as exc:  # a broken template override takes down one document
                    log.exception("render %s: %s failed", ctx.tool, template)
                    failures.append(FailureRecord(phase=self.name, unit_id=template,
                                                  error=repr(exc)[:500]))
                    path.unlink(missing_ok=True)  # never leave a stale document behind
                    continue
                path.write_text(doc, encoding="utf-8")
                written.append(path.name)
                hashes[path.name] = hashlib.sha256(doc.encode("utf-8")).hexdigest()
        finally:  # after the prose calls: a paid batch is used whatever the cap
            budget.add(batch_usage)
        # failures.json is one of this phase's inputs: write it before recording the hash,
        # otherwise the phase would be stale the moment it finished.
        merge_failures(ctx, self.name, failures)
        write_artifact(ctx.paths.diagrams, DiagramSet(diagrams=diagrams), produced_by=self.name,
                       inputs_hash="")
        # A failed prose call leaves fallback text: stay stale so the next run retries it
        # instead of keeping the fallback until --force.
        recorded = "" if (stopped or retry_later) else self.inputs_hash(ctx)
        if inp.delta is not None:
            write_artifact(ctx.paths.delta, inp.delta, produced_by=self.name,
                           inputs_hash=recorded, schema_version=DELTA_SCHEMA_VERSION)
        write_artifact(ctx.paths.render_state, RenderState(tool=ctx.tool, documents=hashes),
                       produced_by=self.name, inputs_hash=recorded)
        if usage.total() and backend is not None:
            record_cost(ctx.engagement, CostEntry(
                tool=ctx.tool, phase=self.name, backend=backend.name, model=backend.model,
                usage=usage, at=datetime.now(UTC)))
        msg = f"wrote {', '.join(written)}"
        if (usage + batch_usage).total():
            msg += f" ({(usage + batch_usage).total():,} tokens of prose)"
        msg = "; ".join([msg, *notes])
        if stopped:
            msg = f"{budget.stop_reason}: " + msg
        log.info("render %s: %s", ctx.tool, msg)
        return PhaseResult(phase=self.name,
                           status=PhaseStatus.stopped if stopped else PhaseStatus.ok,
                           message=msg, failures=[f"{f.unit_id}: {f.error}" for f in failures])
