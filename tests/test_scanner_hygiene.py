from pathlib import Path

from unvarnish.artifacts import read_artifact
from unvarnish.engagement import Engagement
from unvarnish.phases.base import PhaseStatus, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners.hygiene import HygieneScanner
from unvarnish.schemas.finding import Category, Severity
from unvarnish.schemas.scan import ScannerFindings


def _scan(eng: Engagement, name: str) -> ScannerFindings:
    ctx = build_context(eng, name)
    assert InventoryPhase().run(ctx).status == PhaseStatus.ok
    assert GitPhase().run(ctx).status == PhaseStatus.ok
    assert ScanPhase(scanners=[HygieneScanner()]).run(ctx).status == PhaseStatus.ok
    return read_artifact(ctx.paths.scanner_findings, ScannerFindings).data


def test_synthetic_repo_hygiene(ingested):
    out = _scan(*ingested)
    titles = {f.title for f in out.findings}
    assert "No automated tests" in titles
    assert "No continuous integration configuration" in titles
    assert "No license file" in titles
    assert "No linter or formatter configuration" in titles
    assert "No README" not in titles
    tests_f = next(f for f in out.findings if f.title == "No automated tests")
    assert tests_f.severity == Severity.medium and tests_f.category == Category.process
    assert tests_f.evidence[0].path == "."


def test_well_kept_tool_has_no_hygiene_findings(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    (pile / "tests").mkdir(parents=True)
    (pile / ".github" / "workflows").mkdir(parents=True)
    (pile / "src").mkdir()
    (pile / "README.md").write_text("# ok\n")
    (pile / "LICENSE").write_text("MIT\n")
    (pile / "ruff.toml").write_text("line-length = 100\n")
    (pile / ".github" / "workflows" / "ci.yml").write_text("on: push\njobs:\n  t:\n    steps:\n"
                                                           "      - run: pytest\n")
    (pile / "tests" / "test_x.py").write_text("def test_x():\n    assert True\n")
    (pile / "src" / "x.py").write_text("def x():\n    return 1\n")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    assert out.findings == []


def test_todo_density_and_empty_handlers(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "a.py").write_text(
        "# TODO one\n# FIXME two\n# HACK three\n"
        "try:\n    x = 1\nexcept:\n    pass\n"
        "try:\n    y = 2\nexcept Exception:\n    pass\n"
    )
    (pile / "b.js").write_text("try { f(); } catch (e) {}\ntry { g(); } catch (err) { }\n")
    (pile / "c.go").write_text("x, err := f()\nif err != nil {\n}\n")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    by_title = {f.title: f for f in out.findings}
    todo = by_title["High density of TODO/FIXME/HACK markers"]
    assert todo.severity == Severity.low
    assert len(todo.evidence) == 3
    empty = by_title["Swallowed errors"]
    assert empty.severity == Severity.medium and empty.category == Category.reliability
    paths = sorted({e.path for e in empty.evidence})
    assert paths == ["a.py", "b.js", "c.go"]
    assert len(empty.evidence) == 5
    # Grouped findings name their rule and count, so a re-audit matches them (UNVAR-49).
    assert todo.tags == ["group:todo_density", "count:3"]
    assert empty.tags == ["group:swallowed_errors", "count:5"]


# --- fixes from the first real-repo run (ESCAPESUITE) -----------------------
def test_linter_config_in_subpackage_counts(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "mono"
    (pile / "apps" / "web").mkdir(parents=True)
    (pile / "apps" / "web" / "eslint.config.js").write_text("export default [];\n")
    (pile / "apps" / "web" / "index.js").write_text("const a = 1;\n")
    ingest_tool(engagement, "mono", str(pile), "files")
    out = _scan(engagement, "mono")
    assert "No linter or formatter configuration" not in {f.title for f in out.findings}


# --- UNVAR-198: TODO and handler evidence is redacted before it is stored ---------------
TODO_TOKEN = "Zq8" + "mN2vX5pL7rT4wY9b"  # built from pieces so no tracked file holds it


def test_todo_evidence_with_a_secret_is_redacted_in_json_and_findings_md(
        engagement: Engagement, tmp_path: Path):
    from tests.test_render_documents import _stub
    from unvarnish.model.budget import BudgetTracker
    from unvarnish.phases.base import PhaseRunner
    from unvarnish.phases.extract import ExtractPhase
    from unvarnish.phases.render import RenderPhase
    from unvarnish.phases.rollup_modules import RollupModulesPhase
    from unvarnish.phases.rollup_tool import RollupToolPhase
    from unvarnish.phases.split import SplitPhase
    from unvarnish.phases.verify import VerifyPhase

    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "a.py").write_text(
        f'# TODO rotate: API_TOKEN="{TODO_TOKEN}"\n# FIXME two\nx = 1\n', encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile", budget=BudgetTracker(None))
    stub = _stub()
    phases = [InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
              ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
              RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
              RenderPhase(backend=stub)]
    assert all(r.status == PhaseStatus.ok for r in PhaseRunner(phases).run(ctx))
    out = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    todo = next(f for f in out.findings
                if f.title == "High density of TODO/FIXME/HACK markers")
    assert todo.evidence[0].excerpt.startswith("# TODO rotate: API_TOKEN=")
    assert TODO_TOKEN not in ctx.paths.scanner_findings.read_text(encoding="utf-8")
    assert TODO_TOKEN[:8] not in ctx.paths.scanner_findings.read_text(encoding="utf-8")
    assert TODO_TOKEN not in ctx.paths.findings_doc.read_text(encoding="utf-8")


def test_handler_evidence_with_a_secret_is_redacted(engagement: Engagement, tmp_path: Path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "b.js").write_text(
        f'try {{ f(); }} catch ({{ token = "{TODO_TOKEN}" }}) {{}}\n', encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    empty = next(f for f in out.findings if f.title == "Swallowed errors")
    assert empty.evidence[0].excerpt.startswith("catch (")
    assert all(TODO_TOKEN not in (e.excerpt or "") for e in empty.evidence)
