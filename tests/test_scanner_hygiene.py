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


PROCESS_TITLES = {"No automated tests", "No continuous integration configuration",
                  "No linter or formatter configuration"}


def test_a_folder_with_no_code_gets_no_test_ci_or_linter_finding(engagement: Engagement,
                                                                  tmp_path: Path):
    """UNVAR-265: a data drop, a folder of documents and an empty folder have nothing to test,
    build or lint; one source or test file and the findings are back."""
    piles = {"empty": {}, "data": {"rows.csv": "id,total\n1,2\n"},
             "docs": {"notes.md": "# notes\n", "settings.yaml": "a: 1\n"},
             "code": {"app.py": "x = 1\n"}, "tests-only": {"tests/test_x.py": "x = 1\n"},
             # code in languages the census has no name for, so it classes them as data
             "scripts": {"nightly.bat": "echo hi\n", "load.vbs": "Dim x\n"}}
    raised = {}
    for name, files in piles.items():
        root = tmp_path / name
        root.mkdir()
        for rel, text in files.items():
            (root / rel).parent.mkdir(exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        ingest_tool(engagement, name, str(root), "files")
        titles = {f.title for f in _scan(engagement, name).findings}
        assert "No license file" in titles  # the other presence rules are as before
        raised[name] = titles & PROCESS_TITLES
    assert raised["empty"] == raised["data"] == raised["docs"] == set()
    assert raised["code"] == raised["scripts"] == PROCESS_TITLES
    assert raised["tests-only"] == PROCESS_TITLES - {"No automated tests"}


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


# --- UNVAR-202: bearer tokens and key body lines never reach TODO or handler evidence ---
def test_bearer_token_on_a_todo_line_is_masked_in_json_and_findings_md(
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
        f"# HACK Authorization: Bearer {TODO_TOKEN}\n"
        f'# TODO curl -H "Authorization: bearer {TODO_TOKEN}"\nx = 1\n', encoding="utf-8")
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
    assert [e.excerpt for e in todo.evidence] == [
        "# HACK Authorization: Bearer …[redacted]",
        '# TODO curl -H …']  # a command's header goes whole (UNVAR-264)
    for path in (ctx.paths.scanner_findings, ctx.paths.findings_doc):
        assert TODO_TOKEN[:8] not in path.read_text(encoding="utf-8")


def test_bearer_token_on_a_handler_line_is_masked(engagement: Engagement, tmp_path: Path):
    jwt = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxIn0." + TODO_TOKEN  # built from pieces
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "b.js").write_text(
        f'try {{ f(); }} catch ({{ h = "Bearer {jwt}" }}) {{}}\n', encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    empty = next(f for f in out.findings if f.title == "Swallowed errors")
    assert empty.evidence[0].excerpt == 'catch ({ h = "Bearer …[redacted]" }) {}'


def test_a_word_after_bearer_on_a_todo_line_is_kept():
    from unvarnish.scanners.hygiene import _excerpt
    assert _excerpt("# TODO switch to Bearer authentication") == \
        "# TODO switch to Bearer authentication"
    assert _excerpt("# TODO bearer tokens expire") == "# TODO bearer tokens expire"
    # a full stop ends the sentence, not a token
    assert _excerpt("# TODO use Bearer authentication.") == "# TODO use Bearer authentication."
    assert _excerpt("# TODO send it as Bearer tokens...") == "# TODO send it as Bearer tokens..."
    assert _excerpt(f"# HACK Bearer {TODO_TOKEN}.") == "# HACK Bearer …[redacted]"


KEY_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"  # built from pieces
KEY_END = "-----END RSA " + "PRIVATE KEY-----"
# Base64 body lines that match TODO_RE by chance: `/XXX+`, `+HACK/`, `/TODO+`.
KEY_BODY = ["MIIEowIBAAKCAQEA" + "/XXX+q1w2e3r4t5y6u7i8o9p0aAsSdDfFgGhHjJkKlLzZ",
            "xXcCvVbBnNmM1q2w3e4r5t6y7u8i9o0p" + "+HACK/aAsSdDfFgGhHjJkKlLzZx",
            "Qw3e4R5t6Y7u8I9o0P" + "/TODO+zZxXcCvVbBnNmMqQwWeErRtTyYuUiIoOpP=="]


def test_key_body_lines_are_never_todo_evidence(engagement: Engagement, tmp_path: Path):
    from unvarnish.scanners.hygiene import todo_lines
    text = "\n".join(['KEY = """' + KEY_HEADER, *KEY_BODY, KEY_END + '"""',
                      "# TODO rotate this key", "x = 1"]) + "\n"
    assert todo_lines(text) == [(6, "# TODO rotate this key")]
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "k.py").write_text(text, encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    out = _scan(engagement, "pile")
    todo = next(f for f in out.findings
                if f.title == "High density of TODO/FIXME/HACK markers")
    assert [e.line_start for e in todo.evidence] == [6]
    assert "count:1" in todo.tags
    assert all(line[:16] not in (e.excerpt or "") for e in todo.evidence for line in KEY_BODY)


def test_key_body_lines_after_a_header_with_no_end_are_never_todo_evidence():
    from unvarnish.scanners.hygiene import todo_lines
    assert todo_lines("\n".join(["# TODO one", KEY_HEADER, *KEY_BODY])) == [(1, "# TODO one")]


def test_a_one_line_key_does_not_hide_the_todo_lines_below_it():
    from unvarnish.scanners.hygiene import todo_lines
    one = f'KEY = "{KEY_HEADER}\\n{KEY_BODY[0]}\\n{KEY_END}"'
    assert todo_lines(f"{one}\n# TODO two\n") == [(2, "# TODO two")]
