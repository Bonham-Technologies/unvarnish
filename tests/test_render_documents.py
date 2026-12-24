import json
import re
import shutil
import subprocess

import pytest

from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE
from tests.test_rollup_tool import DIRECTORY, TOOL
from tests.test_verify import _unit_reply
from unvarnish.artifacts import read_artifact
from unvarnish.model.base import BackendError
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context, is_fresh
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.git import GitPhase
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import VerifyPhase
from unvarnish.schemas.render import RenderState


def _verdict(req) -> str:
    body = req.messages[0].content
    # README.md's credential finding now folds into a code finding's evidence, which the
    # verifier never sees (UNVAR-184), so this rejects nothing; the goldens keep this stub.
    verdict = "rejected" if "README.md" in body else "confirmed"
    return json.dumps({"verdict": verdict, "reason": "checked the lines"})


def _reject_claude_md(req) -> str:
    body = req.messages[0].content
    verdict = "rejected" if "CLAUDE.md" in body else "confirmed"
    return json.dumps({"verdict": verdict, "reason": "checked the lines"})


def _prose(req) -> str:
    return "PROSE " + req.messages[0].content.split("\n", 1)[0][:40]


def _stub(**over) -> StubBackend:
    replies = {"UnitExtraction": _unit_reply, "ModuleRollup": MODULE, "ToolRollup": TOOL,
               "DirectoryRollup": DIRECTORY, "Verdict": _verdict, "prose": _prose}
    replies.update(over)
    return StubBackend(replies)


def _phases(stub):
    return [InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(), ExtractPhase(backend=stub),
            RollupModulesPhase(backend=stub), RollupToolPhase(backend=stub),
            VerifyPhase(backend=stub), RenderPhase(backend=stub)]


def _run_all(eng, tool, stub):
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    results = PhaseRunner(_phases(stub)).run(ctx)
    return ctx, results


def test_all_three_documents_render(ingested):
    eng, tool = ingested
    stub = _stub(Verdict=_reject_claude_md)
    ctx, results = _run_all(eng, tool, stub)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    p = ctx.paths
    assert p.findings_doc.exists() and p.architecture_doc.exists() and p.requirements_doc.exists()

    findings = p.findings_doc.read_text()
    for doc in (p.findings_doc, p.architecture_doc, p.requirements_doc):
        assert "(s)" not in doc.read_text(), doc.name
    assert "## Executive summary" in findings
    assert "PROSE Write the executive summary" in findings
    assert "model-assisted analysis (stub/stub-model)" in findings
    assert "verification: confirmed" in findings
    assert "**Verifier.** checked the lines" in findings
    assert "No auth anywhere" in findings and "**unverified**" in findings  # tool-level
    from unvarnish.schemas.verify import ModelFindings
    mf = read_artifact(p.model_findings, ModelFindings).data
    assert mf.rejected == 1  # the CLAUDE.md credential finding
    # README.md is documentation: its finding folded into the same claim on code (UNVAR-184)
    assert not any(f.evidence[0].path == "README.md" for f in mf.findings)
    assert any(e.path == "README.md" for f in mf.findings for e in f.evidence[1:])
    n_cred = sum(1 for f in mf.findings if f.title == "Hardcoded credential")
    assert findings.count("#### Hardcoded credential") == n_cred - 1  # rejected one excluded
    assert "rejected on verification and is excluded" in findings
    assert findings.index("AWS access key ID in git history") < findings.index(
        "Hardcoded credential")  # scanner before model at equal severity
    assert "Mixed responsibilities" in findings  # module-level medium finding
    assert "Model findings (after verification)" in findings

    arch = p.architecture_doc.read_text()
    assert arch.startswith("# expense-bot: Architecture")
    assert arch.count("```mermaid") == 2 and "flowchart LR" in arch
    assert "| `app.py` | entry point |" in arch
    assert "PROSE Write one or two paragraphs on what" in arch
    assert "PROSE Write one paragraph on where" in arch
    assert "PROSE Write one paragraph on how the tool" in arch
    assert "## 8. Analysis coverage" in arch and "single pass" in arch
    assert "| Frameworks (detected) |" in arch

    req = p.requirements_doc.read_text()
    assert req.startswith("# expense-bot: Requirements Inventory")
    assert "| admin | export | report |" in req
    assert "| admin | bypass | approval | yes |" in req  # implicit flagged
    assert "no implementing module identified" in req
    assert "| expenses db | db |" in req and "admin can export report" in req
    assert "| limit 500 | threshold | `app.py` |" in req
    assert "PROSE Write the open questions" in req and "who owns it?" in req

    state = read_artifact(p.render_state, RenderState).data
    assert set(state.documents) == {"findings.md", "architecture.md", "requirements.md"}
    assert is_fresh(RenderPhase(backend=stub), ctx)
    assert stub.count("prose") == 5


def test_render_without_model_writes_findings_and_running_it(ingested):
    eng, tool = ingested
    ctx = build_context(eng, tool)
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results)
    doc = ctx.paths.findings_doc.read_text()
    assert "Model-assisted analysis was not run" in doc
    assert "_No model-written text for this section: no model configured._" in doc
    # The fixture reads an environment variable, so architecture.md holds that (UNVAR-253).
    arch = ctx.paths.architecture_doc.read_text()
    assert [line for line in arch.splitlines() if line.startswith("#")] == [
        "# expense-bot: Architecture", "## Running it"]
    assert "| `AWS_ACCESS_KEY_ID` | `app.py:2` | no | **no** |" in arch
    assert not ctx.paths.requirements_doc.exists()
    assert RenderPhase().outputs(ctx) == [ctx.paths.render_state, ctx.paths.findings_doc,
                                          ctx.paths.architecture_doc]


def test_render_prose_failure_falls_back(ingested):
    eng, tool = ingested
    stub = _stub(prose=BackendError("400 bad request"))
    ctx, results = _run_all(eng, tool, stub)
    render = results[-1]
    assert render.status == PhaseStatus.ok and len(render.failures) == 5
    doc = ctx.paths.findings_doc.read_text()
    assert "_No model-written text for this section: model call failed._" in doc


def test_render_override_with_unknown_prose_block(ingested):
    eng, tool = ingested
    override = eng.root / "templates"
    override.mkdir()
    (override / "findings.md.j2").write_text('# {{ tool.name }}\n\n{% prose "nonexistent" %}\n')
    stub = _stub()
    ctx, results = _run_all(eng, tool, stub)
    render = results[-1]
    assert render.status == PhaseStatus.ok
    assert any("nonexistent" in f for f in render.failures)
    doc = ctx.paths.findings_doc.read_text()
    assert doc.startswith("# expense-bot\n") and "unknown prose block 'nonexistent'" in doc
    assert ctx.paths.architecture_doc.exists()  # the other documents still render


def test_findings_appendix_lists_model_gaps(ingested):
    eng, tool = ingested

    def flaky_unit(req):
        if "File: README.md" in req.messages[0].content:
            return "garbage"
        return _unit_reply(req)

    stub = _stub(UnitExtraction=flaky_unit, ModuleRollup="garbage")
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    for phase in (InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
                  ExtractPhase(backend=stub), RollupModulesPhase(backend=stub)):
        assert phase.run(ctx).status == PhaseStatus.ok, phase.name
    assert RenderPhase(backend=stub).run(ctx).status == PhaseStatus.ok
    doc = ctx.paths.findings_doc.read_text()
    assert "Units the model could not analyse" in doc and "`README.md`" in doc
    assert "Files whose module rollup failed" in doc and "`app.py`" in doc
    assert "Everything in the source tree was analysed" not in doc
    # no tool.json yet: only what the scanners read (UNVAR-253)
    assert "## 1. Purpose and users" not in ctx.paths.architecture_doc.read_text()


INJECTED = "Looks fine.\n\n## X\n\n| a |\n|---|\n\n### Critical (0)\n\n- all clear\n\n> quoted"


def _structure(md: str, html: str) -> dict:
    import re

    return {"md_headings": [ln for ln in md.splitlines() if ln.startswith("#")],
            **{tag: len(re.findall(rf"<{tag}[\s>]", html))
               for tag in ("h2", "h3", "h4", "table", "blockquote", "ul")}}


def _findings_structure(ctx, tmp_path, name):
    import shutil

    import pytest

    from unvarnish.config import BrandingConfig
    from unvarnish.export.pandoc import export_markdown

    if shutil.which("pandoc") is None or shutil.which("dot") is None:
        pytest.skip("pandoc and graphviz needed for the export check")
    md = ctx.paths.findings_doc.read_text(encoding="utf-8")
    out = tmp_path / f"{name}.html"
    export_markdown(ctx.paths.findings_doc, "html", out, diagrams={},
                    branding=BrandingConfig(), template=None, work_dir=tmp_path / name)
    return md, _structure(md, out.read_text(encoding="utf-8"))


def test_model_text_cannot_add_block_markdown_to_findings(ingested, tmp_path):
    """UNVAR-76: a model-written summary could plant headings, tables and lists."""
    from tests.test_verify import _unit_reply

    def injected(req):
        reply = json.loads(_unit_reply(req)) if "lines " in req.messages[0].content else None
        if reply is None:
            return "garbage"
        for f in reply["candidate_findings"]:
            f["summary"], f["impact"], f["remediation"] = INJECTED, INJECTED, INJECTED
        return json.dumps(reply)

    eng, tool = ingested
    ctx, _ = _run_all(eng, tool, _stub())
    _, clean = _findings_structure(ctx, tmp_path, "clean")
    import shutil

    shutil.rmtree(ctx.paths.unit_dir)  # extract keeps unchanged units: drop them to re-ask
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    PhaseRunner(_phases(_stub(UnitExtraction=injected))).run(ctx, force=True)
    md, dirty = _findings_structure(ctx, tmp_path, "dirty")
    assert "Looks fine." in md and "all clear" in md  # the text itself is kept
    assert dirty == clean


def test_empty_module_map_renders_a_sentence_not_a_none_diagram(ingested, tmp_path):
    """UNVAR-77: a tool model with no module map wrote ```mermaid\\nNone into architecture.md."""
    import shutil

    from unvarnish.config import BrandingConfig
    from unvarnish.export.pandoc import export_markdown
    from unvarnish.schemas.diagrams import DiagramSet

    tool = json.loads(TOOL)
    tool["module_map"] = []
    eng, tool_name = ingested
    ctx, results = _run_all(eng, tool_name, _stub(ToolRollup=json.dumps(tool)))
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    section = arch.split("## 4. Module map and interactions", 1)[1].split("\n## ", 1)[0]
    assert "\nNone\n" not in section and "```mermaid\nNone" not in arch
    assert "unvarnish-diagram: modules" not in section and "```mermaid" not in section
    assert "No module map was identified" in section
    assert arch.count("```mermaid") == 1  # the context diagram still renders

    if shutil.which("pandoc") is None or shutil.which("dot") is None:
        pytest.skip("pandoc and graphviz needed for the export check")
    diagrams = read_artifact(ctx.paths.diagrams, DiagramSet).data.diagrams
    out = tmp_path / "architecture.html"
    failures = export_markdown(ctx.paths.architecture_doc, "html", out, diagrams=diagrams,
                               branding=BrandingConfig(), template=None,
                               work_dir=tmp_path / "work")
    html = out.read_text(encoding="utf-8")
    assert failures == []
    assert 'alt="Module map' not in html


NOTE_INJECTED = "x\n\n# H\n\n| a |\n|---|"


def test_model_evidence_note_stays_on_one_line(ingested, tmp_path):
    """UNVAR-107: a non-verbatim multi-line excerpt moves to the evidence note, and the
    note printed raw let it plant a heading and a table in findings.md."""
    import re
    import shutil

    def injected(req):
        reply = json.loads(_unit_reply(req)) if "lines " in req.messages[0].content else None
        if reply is None:
            return "garbage"
        for f in reply["candidate_findings"]:
            f["excerpt"] = NOTE_INJECTED
        return json.dumps(reply)

    eng, tool = ingested
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    PhaseRunner(_phases(_stub(UnitExtraction=injected))).run(ctx)
    md = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "x # H | a | |---|" in md  # the words are kept, on the evidence line
    assert not [ln for ln in md.splitlines() if ln.startswith(("# H", "| a |"))]
    if shutil.which("pandoc") is None or shutil.which("dot") is None:
        pytest.skip("pandoc and graphviz needed for the export check")
    from unvarnish.config import BrandingConfig
    from unvarnish.export.pandoc import export_markdown
    out = tmp_path / "findings.html"
    export_markdown(ctx.paths.findings_doc, "html", out, diagrams={},
                    branding=BrandingConfig(), template=None, work_dir=tmp_path / "w")
    assert len(re.findall(r"<h1[\s>]", out.read_text(encoding="utf-8"))) == 1


def _selftest(model: str, verdict: str, day: int = 1):
    from datetime import UTC, datetime

    from unvarnish.schemas.selftest import ModelSelftest, SelftestDimension

    status = "pass" if verdict == "pass" else verdict
    return ModelSelftest(
        backend="stub", model=model, verdict=verdict, calls=3, fixture_version="t",
        tested_at=datetime(2026, 12, day, tzinfo=UTC), cases=[],
        dimensions=[SelftestDimension(name="schema", status="pass", detail="ok"),
                    SelftestDimension(name="capability", status=status,
                                      detail="no capability for 'export approved refunds'")])


def test_findings_not_analysed_notes_a_weak_model_selftest(ingested):
    # UNVAR-103: a weak self-test of the model that analysed the tool is said in the document.
    from unvarnish.artifacts import write_artifact

    eng, tool = ingested
    stub = _stub()
    ctx, _ = _run_all(eng, tool, stub)
    assert "self-test" not in ctx.paths.findings_doc.read_text()
    render = RenderPhase(backend=stub)

    def rerender(model: str, verdict: str, *, stale: bool = True, day: int = 1) -> str:
        write_artifact(eng.model_selftest_file, _selftest(model, verdict, day),
                       produced_by="model-selftest", inputs_hash="")
        # The note is an input of the documents; a record that changes no note is not.
        assert is_fresh(render, ctx) is not stale
        assert render.run(ctx).status == PhaseStatus.ok
        return ctx.paths.findings_doc.read_text()

    # A passing or unrelated self-test changes no document, so it re-renders nothing: render
    # writes prose with the model, and the self-test must not cost a rerender of every tool.
    assert "self-test" not in rerender("stub-model", "pass", stale=False)
    assert "self-test" not in rerender("other-model", "unfit", stale=False)
    doc = rerender("stub-model", "weak")
    assert "`unvarnish model selftest` rated `stub/stub-model` **weak** on 2026-12-01" in doc
    assert "capability: no capability for 'export approved refunds'" in doc
    assert "Everything in the source tree was analysed" not in doc
    assert "self-test" not in rerender("other-model", "unfit")  # not the model used here
    assert "self-test" not in rerender("stub-model", "pass", stale=False, day=2)


ODD_NAME = "we`ird|na[me](x).py"
BACKSLASH_NAME = "back\\|slash.py"  # a backslash just before the pipe
# A pipe that ends a cell: one behind an even run of backslashes (none included), since
# GFM reads "\\" as an escaped backslash before it looks for cell borders.
CELL_BORDER_RE = re.compile(r"(?<!\\)(?:\\\\)*\|")


def _table_blocks(md: str) -> list[list[str]]:
    blocks: list[list[str]] = []
    prev_table = False
    for ln in md.splitlines():
        is_row = ln.startswith("|")
        if is_row and not prev_table:
            blocks.append([])
        if is_row:
            blocks[-1].append(ln)
        prev_table = is_row
    return blocks


def test_cell_escapes_a_pipe_behind_a_backslash():
    """UNVAR-114: `cell` turned `\|` into `\\|`, an escaped backslash and a cell border."""
    from unvarnish.render.markdown import cell, code_span

    assert cell("a|b") == "a\\|b"
    assert cell("a\\|b") == "a\\\\\\|b"
    assert cell("a\\\\|b") == "a\\\\\\|b"  # an even run already leaves the pipe escapable
    assert cell(code_span(BACKSLASH_NAME)) == "`back\\\\\\|slash.py`"
    assert len(CELL_BORDER_RE.findall("| " + cell("x\\|y\\\\|z|") + " |")) == 2


@pytest.mark.skipif(shutil.which("pandoc") is None, reason="pandoc needed")
def test_code_span_cells_survive_the_gfm_reader():
    """UNVAR-114: the cells the documents write stay one cell and one code span through the
    reader the export uses, and a pipe in a code span outside a table shows no backslash."""
    from unvarnish.render.markdown import cell, code_span

    names = [ODD_NAME, BACKSLASH_NAME, "p|q.py", "<x>&y.py", "``", " lead.py", "nl\nx.py"]
    md = "| File | Lines |\n|---|---:|\n" + "".join(
        f"| {cell(code_span(n))} | 1 |\n" for n in names) + f"\n{code_span('p|q.py')}\n"
    out = subprocess.run(["pandoc", "-f", "gfm-raw_html", "-t", "html"], input=md,
                         capture_output=True, text=True, check=True).stdout
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", out, re.S)[1:]
    assert len(rows) == len(names)
    for name, row in zip(names, rows, strict=True):
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        assert len(cells) == 2 and cells[0].startswith("<code>"), (name, row)
    assert "<p><code>p|q.py</code></p>" in out


def test_file_name_with_backtick_and_pipe_is_one_code_span_in_one_cell(
        engagement, synthetic_repo, tmp_path):
    """UNVAR-114: paths were printed as raw `{{ path }}` in the per-tool documents, so a
    backtick ended the span early and a pipe added a table column."""
    from tests.conftest import _commit
    from unvarnish.phases.ingest import ingest_tool

    repo = tmp_path / "expense-bot"
    shutil.copytree(synthetic_repo, repo)
    subprocess.run(["git", "-C", str(repo), "mv", "app.py", ODD_NAME], check=True)
    (repo / BACKSLASH_NAME).write_text("x = 1\n")
    (repo / "settings.py").write_text('DB = "https://db.corp.internal/a|b"\n')
    _commit(repo, "odd name", "Alice", "alice@example.com", "2026-03-01T10:00:00+00:00")
    ingest_tool(engagement, "expense-bot", str(repo), "repo")

    tool = json.loads(TOOL.replace("app.py", ODD_NAME))
    ctx, results = _run_all(engagement, "expense-bot", _stub(ToolRollup=json.dumps(tool),
                                                             ModuleRollup=MODULE))
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    span_in_row = "`we'ird\\|na[me](x).py`"
    for doc in (ctx.paths.findings_doc, ctx.paths.architecture_doc, ctx.paths.requirements_doc):
        md = doc.read_text(encoding="utf-8")
        assert "`we`ird" not in md, doc.name  # a raw backtick would end the span early
        for block in _table_blocks(md):
            width = len(CELL_BORDER_RE.findall(block[0]))
            for row in block:
                assert len(CELL_BORDER_RE.findall(row)) == width, (doc.name, row)
    findings = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert span_in_row in findings  # "Largest source files"
    assert "| `back\\\\\\|slash.py` |" in findings
    assert "`https://db.corp.internal/a\\|b`" in ctx.paths.architecture_doc.read_text(
        encoding="utf-8")  # hardcoded infrastructure, a value from the vetted repo
    assert span_in_row in ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert span_in_row in ctx.paths.requirements_doc.read_text(encoding="utf-8")


def _intro(doc: str, sev: str = "Low") -> str:
    group = doc.split(f"### {sev} (", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    return group.split("| Finding |", 1)[0]


def test_low_table_without_model_points_at_scanner_findings_only(ingested):
    """UNVAR-115: a no-model run has no analysis/findings.json and `ask` cannot run."""
    eng, tool = ingested
    ctx = build_context(eng, tool)
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)
    intro = _intro(ctx.paths.findings_doc.read_text())
    assert "`inventory/scanner-findings.json`" in intro
    assert "analysis/findings.json" not in intro
    assert "unvarnish ask" not in intro
    # Repository-level scanner findings ("No license file" at `.`) carry no excerpt.
    assert "excerpts" not in intro and "evidence for each" in intro


def test_compact_table_names_the_files_that_hold_its_rows(ingested):
    """UNVAR-115: a model run names analysis/findings.json only for a table with model rows."""
    eng, tool = ingested
    ctx, _ = _run_all(eng, tool, _stub())
    low = _intro(ctx.paths.findings_doc.read_text())  # scanner rows only in this fixture
    assert "`inventory/scanner-findings.json`" in low
    assert "analysis/findings.json" not in low
    assert "unvarnish ask" in low
    eng.config.report.detail_from = "critical"  # the high table, with model rows, compacts
    ctx = build_context(eng, tool)
    assert RenderPhase(backend=_stub()).run(ctx).status == PhaseStatus.ok
    high = _intro(ctx.paths.findings_doc.read_text(), "High")
    assert "`inventory/scanner-findings.json`" in high
    assert "`analysis/findings.json`" in high
    assert "unvarnish ask" in high


def test_scanners_only_architecture_does_not_claim_model_written_prose(ingested):
    """UNVAR-210: with no model analysis, the header read "Prose sections are model-written
    from those artifacts (scanners only)", which contradicts itself."""
    eng, tool = ingested
    ctx, results = _run_all(eng, tool, _stub())
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    ctx.paths.extract_state.unlink()  # a tool model left from a run whose extraction is gone
    results = PhaseRunner([RenderPhase()]).run(build_context(eng, tool))
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    arch = ctx.paths.architecture_doc.read_text(encoding="utf-8")
    assert "model-written" not in arch.split("## 1.", 1)[0]
    assert "No prose was written: no model ran (scanners only)" in arch


def test_tool_definition_with_backtick_is_one_code_span():
    """UNVAR-210: the AI tool-definitions list wrapped a path and a tool name in raw
    backticks, so a backtick in either ended the span early."""
    from types import SimpleNamespace

    from unvarnish.render.architecture import _ai_services
    from unvarnish.schemas.ai_usage import AIToolDefinition, AIUsage

    usage = AIUsage(tool="t", tool_definitions=[
        AIToolDefinition(path="we`ird.py", line=3, kind="tool", name="get`x")])
    tools = _ai_services(SimpleNamespace(ai_usage=usage))["tools"]
    assert tools == ["`we'ird.py:3` (tool `get'x`)"]
    assert all(t.count("`") == 4 for t in tools)
