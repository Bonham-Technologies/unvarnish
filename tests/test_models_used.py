"""The findings header names every model behind the document (UNVAR-268)."""

from __future__ import annotations

import json

from tests.stub_backend import StubBackend
from tests.test_render_documents import _run_all, _stub
from unvarnish import __version__
from unvarnish.model.base import BackendError
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.git import GitPhase
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import VerifyPhase


def _named(model: str, **over) -> StubBackend:
    stub = _stub(**over)
    stub.model = model
    return stub


def _run(eng, tool, *, rollup="main", modules=None, verify="main", prose="main", force=False):
    """Extraction on "small"; every other phase on the model named."""
    _run_all_scanners(eng, tool)
    phases = [ExtractPhase(backend=_named("small")),
              RollupModulesPhase(backend=_named(modules or rollup)),
              RollupToolPhase(backend=_named(rollup)), VerifyPhase(backend=_named(verify)),
              RenderPhase(backend=_named(prose))]
    ctx = build_context(eng, tool)
    results = PhaseRunner(phases).run(ctx, force=force)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    return ctx


def _run_all_scanners(eng, tool):
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase()]).run(
        build_context(eng, tool))


def _analysis(ctx) -> str:
    text = ctx.paths.findings_doc.read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if "model-assisted analysis (" in ln)
    return line.split("model-assisted analysis (", 1)[1].removesuffix(").")


def _drop(path, *fields) -> None:
    raw = json.loads(path.read_text(encoding="utf-8"))
    for f in fields:
        del raw["data"][f]
    path.write_text(json.dumps(raw, sort_keys=True), encoding="utf-8")


def test_one_model_everywhere_is_named_once(ingested):
    ctx, _ = _run_all(*ingested, _stub())
    assert _analysis(ctx) == "stub/stub-model"


def test_each_model_is_named_with_its_phases(ingested):
    ctx = _run(*ingested, modules="mid", verify="big")
    assert _analysis(ctx) == ("extraction: stub/small; file rollup: stub/mid; "
                              "tool rollup and prose: stub/main; verification: stub/big")


def test_reused_file_rollups_still_name_their_model(ingested):
    """A rerun takes every file rollup from disk and asks for none."""
    eng, tool = ingested
    ctx = _run(eng, tool)
    before = _analysis(ctx)
    assert "file rollup" in before
    again = _named("main")
    ctx = build_context(eng, tool)
    assert RollupModulesPhase(backend=again).run(ctx).status == PhaseStatus.ok
    assert again.count("ModuleRollup") == 0
    assert RenderPhase(backend=_named("main")).run(ctx).status == PhaseStatus.ok
    assert _analysis(ctx) == before


def test_verification_that_gave_no_verdict_names_no_model(ingested):
    eng, tool = ingested
    ctx = _run(eng, tool, verify="big")
    assert "verification: stub/big" in _analysis(ctx)
    failing = _named("big", Verdict=BackendError("down"))
    VerifyPhase(backend=failing).run(ctx)
    RenderPhase(backend=_named("main")).run(ctx)
    assert "verification" not in _analysis(ctx) and "stub/big" not in _analysis(ctx)


def test_artifacts_without_the_model_leave_their_phase_out(ingested):
    """`modules.json` and `findings.json` written before UNVAR-268 name no model: the header
    says what is known, and does not guess."""
    eng, tool = ingested
    ctx = _run(eng, tool, modules="mid", verify="big")
    _drop(ctx.paths.modules_index, "backend", "model")
    _drop(ctx.paths.model_findings, "backend", "model")
    assert RenderPhase(backend=_named("main")).run(ctx).status == PhaseStatus.ok
    assert _analysis(ctx) == "extraction: stub/small; tool rollup and prose: stub/main"


def test_no_prose_model_without_a_backend(ingested):
    eng, tool = ingested
    ctx = _run(eng, tool, prose="other")
    assert "prose: stub/other" in _analysis(ctx)
    assert RenderPhase().run(ctx).status == PhaseStatus.ok  # --no-model
    assert "prose" not in _analysis(ctx)


def test_a_scanners_only_document_names_the_version_and_no_model(ingested):
    eng, tool = ingested
    _run_all_scanners(eng, tool)
    ctx = build_context(eng, tool)
    assert RenderPhase().run(ctx).status == PhaseStatus.ok
    text = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert f"by Unvarnish {__version__}" in text.splitlines()[2]
    assert "model-assisted analysis (" not in text


def test_a_template_without_prose_names_no_prose_model(ingested):
    """An override may drop every prose block: no model wrote anything in that document."""
    eng, tool = ingested
    ctx = _run(eng, tool, prose="other")
    folder = eng.root / "templates"
    folder.mkdir(exist_ok=True)
    (folder / "findings.md.j2").write_text(
        "model-assisted analysis ({{ numbers.analysis_mode }}).\n", encoding="utf-8")
    assert RenderPhase(backend=_named("other")).run(ctx).status == PhaseStatus.ok
    assert "stub/other" not in _analysis(ctx)
    assert "prose: stub/other" in ctx.paths.architecture_doc.read_text(encoding="utf-8")
