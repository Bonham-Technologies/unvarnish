"""Churn hotspots in the findings document and the comparison (UNVAR-177): which files to fix
first, from the change history the git phase already collects."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests.conftest import _commit, _git
from tests.test_compare_phase import _compare_stub, _two_tools
from tests.test_render_documents import _phases, _stub
from unvarnish.analysis.languages import Classification
from unvarnish.artifacts import read_artifact
from unvarnish.config import EngagementConfig
from unvarnish.engagement import Engagement
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.compare import ComparePhase, run_comparison
from unvarnish.phases.git import GitPhase, parse_log
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.oversized_files import OversizedFilesScanner
from unvarnish.schemas.comparison import Comparison, RiskRow
from unvarnish.schemas.git import ChurnEntry, GitStats
from unvarnish.schemas.inventory import (
    Census,
    CensusTotals,
    Dependencies,
    FileMetrics,
    FileRecord,
    Metrics,
)
from unvarnish.schemas.scan import ScannerFindings

HEADER = "| Hotspot | Changes | Lines changed | Lines | Oversized functions | Open findings |"


def _function(name: str, body_lines: int) -> str:
    return f"def {name}(d):\n" + "".join(f"    v{i} = d.get({i})\n" for i in range(body_lines))


def _core(version: int) -> str:
    """1,600+ lines: two functions over the 150-line threshold, one short one, and filler."""
    return (_function("alpha", 200) + _function("beta", 200) + "def gamma():\n    return 1\n"
            + "".join(f"K{i} = {i}\n" for i in range(1200)) + f"# revision {version}\n")


@pytest.fixture(scope="session")
def churny_repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """core.py: oversized, changed in 5 commits. old_name.py: changed twice, then renamed to
    pkg/renamed.py and changed once more. util.py: 3 changes. gone.py: 7 changes, then
    deleted. node_modules and README.md change often but are not code to fix. cold.py is
    oversized but changed once, and 20 small modules are changed once each."""
    root = tmp_path_factory.mktemp("churny") / "ledger"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    day = iter(range(1, 60))

    def commit(msg: str) -> None:
        _commit(root, msg, "Alice", "alice@example.com", f"2026-03-{next(day) % 28 + 1:02d}"
                f"T{next(day) % 24:02d}:00:00+00:00")

    (root / "node_modules" / "x").mkdir(parents=True)
    (root / "cold.py").write_text("".join(f"C{i} = {i}\n" for i in range(1600)))
    for i in range(20):
        (root / f"m{i:02d}.py").write_text(f"M = {i}\n")
    (root / "old_name.py").write_text("A = 1\n")
    (root / "gone.py").write_text("G = 0\n")
    commit("initial")
    for n in range(1, 8):
        (root / "core.py").write_text(_core(n)) if n <= 5 else None
        (root / "util.py").write_text(f"U = {n}\n") if n <= 3 else None
        (root / "old_name.py").write_text(f"A = {n}\n") if n == 2 else None
        (root / "gone.py").write_text(f"G = {n}\n")
        (root / "node_modules" / "x" / "index.js").write_text(f"module.exports = {n};\n")
        (root / "README.md").write_text(f"# Ledger {n}\n")
        commit(f"change {n}")
    (root / "pkg").mkdir()
    _git(root, "mv", "old_name.py", "pkg/renamed.py")
    (root / "gone.py").unlink()
    commit("move and delete")
    (root / "pkg" / "renamed.py").write_text("A = 99\n")
    commit("after the move")
    return root


@pytest.fixture
def churny(engagement: Engagement, churny_repo: Path) -> tuple[Engagement, str]:
    ingest_tool(engagement, "ledger", str(churny_repo), "repo")
    return engagement, "ledger"


def _scan(eng: Engagement, tool: str):
    ctx = build_context(eng, tool)
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    return ctx


def _table(doc: str) -> list[list[str]]:
    section = doc.split("## Where change concentrates", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("| ")]
    assert rows[0] == HEADER
    return [[c.strip() for c in r.strip("|").split("|")] for r in rows[1:]]


# --- the git phase ------------------------------------------------------------------------


def test_churn_follows_renames_back_through_history(churny):
    ctx = _scan(*churny)
    stats = read_artifact(ctx.paths.git, GitStats).data
    churn = {c.path: c for c in stats.churn_hotspots}
    # two changes as old_name.py (added, edited), the rename, one change after it
    assert churn["pkg/renamed.py"].changes == 4
    assert "old_name.py" not in churn
    assert churn["core.py"].changes == 5


def test_churn_keeps_every_file_not_only_the_top_twenty(churny):
    ctx = _scan(*churny)
    stats = read_artifact(ctx.paths.git, GitStats).data
    assert len(stats.churn_hotspots) > 20
    assert {"m00.py", "m19.py", "cold.py"} <= {c.path for c in stats.churn_hotspots}


def test_a_file_recreated_after_a_rename_keeps_its_own_history():
    """Newest first: a.py renamed to b.py, then a new a.py: the new a.py's change stays its
    own, and the old a.py's change counts toward b.py."""
    head = "\x1e{sha}\x1fA\x1fa@x.io\x1f2026-01-0{day}T00:00:00+00:00\x1fmsg\x1d\n"
    raw = (head.format(sha="c3", day=3) + "1\t0\ta.py\n"
           + head.format(sha="c2", day=2) + "0\t0\t{a.py => b.py}\n"
           + head.format(sha="c1", day=1) + "1\t0\ta.py\n")
    commits = parse_log(raw)
    assert commits[1].renames == [("a.py", "b.py")]
    from unvarnish.phases.git import churn_entries

    churn = {c.path: c.changes for c in churn_entries(commits)}
    assert churn == {"a.py": 1, "b.py": 2}


# --- the scanner finding ----------------------------------------------------------------


def _ctx(files: dict[str, tuple[int, int]], *, classes: dict[str, Classification] | None = None,
         excluded: set[str] = frozenset(), available: bool = True) -> ScanContext:
    """files: path -> (lines, changes)."""
    classes = classes or {}
    records = [FileRecord(path=p, bytes=10, lines=lines, language="python",
                          classification=classes.get(p, Classification.source),
                          excluded=p in excluded, exclusion_reason="vendored"
                          if p in excluded else None)
               for p, (lines, _) in files.items()]
    metrics = [FileMetrics(path=p, lines=lines, bytes=10, metrics_method="lines")
               for p, (lines, _) in files.items() if p not in excluded]
    churn = sorted((ChurnEntry(path=p, changes=c, lines_changed=c * 3)
                    for p, (_, c) in files.items()), key=lambda e: (-e.changes, e.path))
    git = GitStats(tool="t", available=available, churn_hotspots=churn if available else [],
                   commit_count=10 if available else 0)
    return ScanContext(tool="t", source_root=Path("/nonexistent"),
                       census=Census(tool="t", files=records, totals=CensusTotals()),
                       metrics=Metrics(tool="t", files=metrics), git=git,
                       dependencies=Dependencies(tool="t", dependencies=[]))


def _hotspot(findings):
    return [f for f in findings if "group:hotspot" in f.tags]


def test_one_low_finding_names_the_oversized_files_in_the_top_churn_decile():
    files = {"big.py": (2000, 9), "huge.py": (3000, 7), "cold.py": (1800, 1),
             **{f"s{i:02d}.py": (10, 2) for i in range(17)}}
    found = _hotspot(OversizedFilesScanner().run(_ctx(files)))
    assert len(found) == 1
    f = found[0]
    assert f.severity == "low" and f.category == "maintainability"
    assert f.scanner == "oversized_files" and "count:2" in f.tags
    assert [e.path for e in f.evidence] == ["big.py", "huge.py"]  # most changed first
    assert "`big.py`" in f.summary and "`huge.py`" in f.summary
    assert "cold.py" not in f.summary  # oversized, but changed once
    assert f.effort is not None


def test_no_hotspot_finding_without_history_or_without_repeated_change():
    files = {"big.py": (2000, 1), **{f"s{i}.py": (10, 1) for i in range(9)}}
    assert not _hotspot(OversizedFilesScanner().run(_ctx(files)))  # a single import commit
    files = {"big.py": (2000, 9), **{f"s{i}.py": (10, 1) for i in range(9)}}
    assert _hotspot(OversizedFilesScanner().run(_ctx(files)))
    assert not _hotspot(OversizedFilesScanner().run(_ctx(files, available=False)))


def test_excluded_vendored_and_generated_files_are_not_hotspots():
    files = {"vendor.js": (5000, 50), "gen.py": (5000, 40), "docs.md": (5000, 30),
             "big.py": (2000, 3), **{f"s{i}.py": (10, 1) for i in range(9)}}
    ctx = _ctx(files, classes={"gen.py": Classification.generated,
                               "docs.md": Classification.docs},
               excluded={"vendor.js"})
    found = _hotspot(OversizedFilesScanner().run(ctx))
    assert [e.path for e in found[0].evidence] == ["big.py"]


# --- findings.md ----------------------------------------------------------------------


def test_findings_doc_lists_where_change_concentrates(churny):
    ctx = _scan(*churny)
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "## Where change concentrates" in doc
    rows = _table(doc)
    paths = [r[0] for r in rows]
    assert paths[:3] == ["`core.py`", "`pkg/renamed.py`", "`util.py`"]
    assert len(rows) == 10  # the default
    for gone in ("gone.py", "old_name.py", "node_modules", "README.md"):
        assert not any(gone in p for p in paths), gone
    core = rows[0]
    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    citing = sum(1 for f in scan.findings if any(e.path == "core.py" for e in f.evidence))
    lines = next(r.lines for r in read_artifact(ctx.paths.census, Census).data.files
                 if r.path == "core.py")
    assert core[1] == "5" and core[3] == f"{lines:,}"
    assert core[4] == "2"  # alpha and beta are over 150 lines; gamma is not
    assert core[5] == str(citing) and citing >= 3
    assert rows[2][4] == "0"
    hot = [f for f in scan.findings if "group:hotspot" in f.tags]
    assert len(hot) == 1 and [e.path for e in hot[0].evidence] == ["core.py"]
    assert scan.oversized_functions == {"core.py": 2}


def test_findings_doc_says_so_in_one_line_without_git_history(engagement, tmp_path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "a.py").write_text("x = 1\n")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = _scan(engagement, "pile")
    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    section = doc.split("## Where change concentrates\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line.strip()]
    assert lines == ["No git history (no .git directory), so where change concentrates "
                     "is not known."]


def test_hotspot_count_is_configurable_and_reruns_render_alone(churny):
    eng, tool = churny
    stub = _stub()
    ctx = build_context(eng, tool)
    results = PhaseRunner(_phases(stub)).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    prose_before = sorted(r.messages[0].content for r in stub.requests
                          if r.schema_name == "prose")
    assert len(_table(ctx.paths.findings_doc.read_text(encoding="utf-8"))) == 10
    stub.requests.clear()

    eng.config.report.hotspots = 3
    results = PhaseRunner(_phases(stub)).run(build_context(eng, tool))
    status = {r.phase: r.status for r in results}
    assert status.pop("render") == PhaseStatus.ok
    assert set(status.values()) == {PhaseStatus.skipped}, status
    # Only the prose blocks are asked again, with the same facts: the response cache answers
    # them, so changing the count spends nothing.
    assert {r.schema_name for r in stub.requests} <= {"prose"}
    assert sorted(r.messages[0].content for r in stub.requests) == prose_before
    rows = _table(ctx.paths.findings_doc.read_text(encoding="utf-8"))
    assert [r[0] for r in rows] == ["`core.py`", "`pkg/renamed.py`", "`util.py`"]


def test_report_hotspots_config():
    assert EngagementConfig().report.hotspots == 10
    assert EngagementConfig.model_validate({"report": {"hotspots": 25}}).report.hotspots == 25
    with pytest.raises(ValidationError):
        EngagementConfig.model_validate({"report": {"hotspots": -1}})
    with pytest.raises(ValidationError):
        EngagementConfig.model_validate({"report": {"hotspots": 1000}})


def test_zero_hotspots_leaves_the_section_out(churny):
    eng, tool = churny
    eng.config.report.hotspots = 0
    ctx = _scan(eng, tool)
    assert "Where change concentrates" not in ctx.paths.findings_doc.read_text(encoding="utf-8")


# --- the comparison -------------------------------------------------------------------


def test_comparison_risk_table_counts_hotspot_files(engagement, synthetic_repo):
    stub = _compare_stub()
    ectx = _two_tools(engagement, synthetic_repo, stub)
    assert ComparePhase(backend=stub).run(ectx).status == PhaseStatus.ok
    cmp = read_artifact(engagement.comparison_file, Comparison).data
    scan = read_artifact(engagement.tool_paths("alpha").scanner_findings, ScannerFindings).data
    hot = [f for f in scan.findings if "group:hotspot" in f.tags]
    assert [r.hotspot_files for r in cmp.risk_table] == [len(hot[0].evidence)] * 2
    run_comparison(engagement, backend=stub)
    doc = engagement.comparison_doc.read_text(encoding="utf-8")
    assert "| Hotspot files (oversized and most changed) | 1 | 1 |" in doc


def test_old_risk_row_has_no_hotspot_count():
    row = RiskRow.model_validate({"tool": "t", "model_analysed": False, "files_analysed": 1,
                                  "source_lines": 1, "largest_file_lines": 1,
                                  "tests_present": False, "secrets_current": 0,
                                  "secrets_history": 0, "bus_factor": None,
                                  "top_author_share": None})
    assert row.hotspot_files is None


# --- exports ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("pandoc") is None, reason="pandoc needed")
def test_html_export_gives_hotspot_rows_a_row_header(tmp_path):
    from html.parser import HTMLParser

    from unvarnish.config import BrandingConfig
    from unvarnish.export.pandoc import export_markdown

    class Cells(HTMLParser):
        def __init__(self):
            super().__init__()
            self.tables: list[list[tuple[str, str | None]]] = []

        def handle_starttag(self, tag, attrs):
            if tag == "table":
                self.tables.append([])
            elif tag in ("th", "td"):
                self.tables[-1].append((tag, dict(attrs).get("scope")))

    md = tmp_path / "doc.md"
    md.write_text("# T\n\n" + HEADER + "\n|---|---:|---:|---:|---:|---:|\n"
                  "| `core.py` | 5 | 40 | 1,610 | 2 | 4 |\n", encoding="utf-8")
    export_markdown(md, "html", tmp_path / "o.html", diagrams={}, branding=BrandingConfig(),
                    template=None, work_dir=tmp_path / "work")
    page = Cells()
    page.feed((tmp_path / "o.html").read_text(encoding="utf-8"))
    assert page.tables == [[("th", "col")] * 6 + [("th", "row")] + [("td", None)] * 5]


@pytest.mark.skipif(shutil.which("pandoc") is None or shutil.which("dot") is None,
                    reason="pandoc and graphviz needed")
def test_exports_carry_the_hotspot_table(engagement, synthetic_repo):
    import zipfile

    from tests.test_export_cli import _Landmarks, _rendered
    from unvarnish.export.exporter import export_engagement

    _rendered(engagement, synthetic_repo)
    report = export_engagement(engagement, formats=["html", "docx"], docs=["findings"],
                               tools=["alpha"], template=None)
    assert [i.status for i in report.items] == ["ok", "ok"]
    by_ext = {Path(i.path).suffix: engagement.root / i.path for i in report.items}
    page = _Landmarks()
    page.feed(by_ext[".html"].read_text(encoding="utf-8"))
    table = next(t for t in page.tables if t["head"][0]["text"] == "Hotspot")
    assert table["rows"] and all(r[0]["tag"] == "th" and r[0]["scope"] == "row"
                                 for r in table["rows"])
    assert table["rows"][0][0]["text"].strip() == "app.py"
    with zipfile.ZipFile(by_ext[".docx"]) as z:
        xml = z.read("word/document.xml").decode("utf-8")
    assert "Where change concentrates" in xml and "Oversized functions" in xml


def test_function_lengths_parse_like_the_metrics(tmp_path):
    from tests.conftest import HTML_SAMPLE
    from unvarnish.analysis.metrics import compute_metrics, function_lengths

    py = tmp_path / "a.py"
    py.write_text(_function("one", 3) + _function("two", 10), encoding="utf-8")
    assert sorted(function_lengths(py, "a.py", "python")) == [4, 11]
    assert max(function_lengths(py, "a.py", "python")) == compute_metrics(
        py, "a.py", "python").max_function_lines
    html = tmp_path / "i.html"
    html.write_text(HTML_SAMPLE, encoding="utf-8")
    assert max(function_lengths(html, "i.html", "html")) == compute_metrics(
        html, "i.html", "html").max_function_lines
    assert function_lengths(py, "a.py", None) == []


def test_churn_follows_a_rename_whose_author_date_is_older_than_the_change(engagement,
                                                                            tmp_path):
    """A rebased or cherry-picked rename keeps its old author date: history order, not the
    author date, decides which earlier changes the rename carries to the new name."""
    root = tmp_path / "rebased"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")

    def commit(msg: str, authored: str, committed: str) -> None:
        env = {"GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.com",
               "GIT_COMMITTER_NAME": "A", "GIT_COMMITTER_EMAIL": "a@example.com",
               "GIT_AUTHOR_DATE": authored, "GIT_COMMITTER_DATE": committed}
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "-m", msg, env=env)

    (root / "a.py").write_text("A = 1\n")
    commit("add", "2026-03-05T00:00:00+00:00", "2026-03-05T00:00:00+00:00")
    (root / "a.py").write_text("A = 2\n")
    commit("edit", "2026-03-10T00:00:00+00:00", "2026-03-10T00:00:00+00:00")
    _git(root, "mv", "a.py", "b.py")
    commit("rename, rebased", "2026-03-01T00:00:00+00:00", "2026-03-20T00:00:00+00:00")
    ingest_tool(engagement, "rebased", str(root), "repo")
    ctx = build_context(engagement, "rebased")
    results = PhaseRunner([InventoryPhase(), GitPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results), [r.model_dump() for r in results]
    churn = {c.path: c.changes for c in read_artifact(ctx.paths.git, GitStats).data
             .churn_hotspots}
    assert churn == {"b.py": 3}


def test_two_files_that_swap_names_in_one_commit_keep_their_own_history():
    from unvarnish.phases.git import churn_entries

    head = "\x1e{sha}\x1fA\x1fa@x.io\x1f2026-01-0{day}T00:00:00+00:00\x1fmsg\x1d\n"
    raw = (head.format(sha="c2", day=2) + "0\t0\ta.py => b.py\n0\t0\tb.py => a.py\n"
           + head.format(sha="c1", day=1) + "5\t0\ta.py\n7\t0\tb.py\n")
    churn = {c.path: (c.changes, c.lines_changed) for c in churn_entries(parse_log(raw))}
    # the old a.py, edited in c1, is b.py now, and the old b.py is a.py
    assert churn == {"b.py": (2, 5), "a.py": (2, 7)}


def test_a_file_the_function_count_cannot_parse_again_never_stops_the_scanner(monkeypatch):
    """One bad file never kills a run, as in the inventory: it counts as its one function."""
    import unvarnish.scanners.oversized_files as mod

    def broken(*_args):
        raise RecursionError("too deep")

    monkeypatch.setattr(mod, "function_lengths", broken)
    files = {"big.py": (2000, 9), **{f"s{i}.py": (10, 1) for i in range(9)}}
    ctx = _ctx(files)
    ctx.metrics.files[0].max_function_lines = 400
    ctx.metrics.files[0].max_function_name = "huge"
    scanner = OversizedFilesScanner()
    found = scanner.run(ctx)
    assert _hotspot(found)
    assert scanner.oversized_functions == {"big.py": 1}
