"""A portfolio of tools (UNVAR-233): `add --from-dir` registers every repo and folder in one
command, `run --no-model` (and `compare --no-model`) run the deterministic phases only even
with a backend configured, and comparison.md orders the tools for the model review by their
scanner findings ("review first")."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from tests.conftest import _commit, _git
from tests.fake_llm import fill_schema
from tests.stub_backend import StubBackend
from unvarnish.analysis.comparison import risk_row
from unvarnish.cli import app
from unvarnish.engagement import TOOL_NAME_RE, Engagement, tool_name_from
from unvarnish.model import registry
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.compare import load_tool_inputs
from unvarnish.phases.git import GitPhase
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.render.comparison import build_comparison_context, review_first_rows
from unvarnish.schemas.comparison import Comparison, RiskRow
from unvarnish.schemas.finding import Evidence, Finding
from unvarnish.schemas.verify import ModelFindings

runner = CliRunner()
KEY_ENV = "UNVARNISH_UNVAR233_KEY"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("UNVARNISH_CONFIG_DIR", str(tmp_path / "user-config"))
    monkeypatch.setenv(KEY_ENV, "sk-unvar233-never-shown")
    for name in ("UNVARNISH_MODEL", "UNVARNISH_MAX_TOKENS"):
        monkeypatch.delenv(name, raising=False)


def _init(tmp_path: Path) -> Path:
    eng = tmp_path / "eng"
    r = runner.invoke(app, ["init", str(eng), "--client", "Acme"])
    assert r.exit_code == 0, r.output
    return eng


def _repo(root: Path, body: str = "def main():\n    return 1\n") -> Path:
    root.mkdir(parents=True)
    _git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text(body, encoding="utf-8")
    _commit(root, "initial", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    return root


def _meta(eng: Path, tool: str) -> dict:
    return yaml.safe_load((eng / "tools" / tool / "tool.yaml").read_text(encoding="utf-8"))


# --- the tool name a folder gets ---------------------------------------------------------------


@pytest.mark.parametrize(("folder", "name"), [
    ("expense-bot", "expense-bot"),
    ("my_tool", "my_tool"),
    ("Expense Bot", "expense-bot"),
    ("Café.Tool v2", "cafe-tool-v2"),
    ("__init__", "init"),
    ("--x--", "x"),
    ("a   b", "a-b"),
    ("ABC", "abc"),
    ("!!!", None),
    ("日本語", None),
    ("x" * 100, "x" * 64),
])
def test_a_folder_name_becomes_a_valid_tool_name(folder, name):
    got = tool_name_from(folder)
    assert got == name
    if got is not None:
        assert TOOL_NAME_RE.fullmatch(got)


# --- acceptance criterion 4: twenty repos in one command ---------------------------------------


def test_twenty_repos_add_in_one_command(tmp_path):
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    for n in range(20):
        _repo(portfolio / f"tool-{n:02d}")
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    names = Engagement.load(eng).tool_names()
    assert sorted(names) == [f"tool-{n:02d}" for n in range(20)]
    assert all(_meta(eng, n)["origin_kind"] == "repo" for n in names)
    assert re.search(r"Added 20 tools", r.output)


# --- acceptance criterion 1: repos, folders, skipped and renamed -------------------------------


def test_from_dir_adds_repos_and_folders_and_reports_skips_and_renames(tmp_path):
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    main_repo = _repo(portfolio / "Expense Bot")
    (portfolio / "receipt_ocr").mkdir()
    (portfolio / "receipt_ocr" / "ocr.py").write_text("x = 1\n", encoding="utf-8")
    # a linked worktree: its .git is a file, and it is added like --repo
    _git(main_repo, "branch", "feature")
    _git(main_repo, "worktree", "add", "-q", str(portfolio / "expense-wt"), "feature")
    assert (portfolio / "expense-wt" / ".git").is_file()
    (portfolio / ".cache").mkdir()
    (portfolio / ".cache" / "x.py").write_text("x = 1\n", encoding="utf-8")
    (portfolio / "notes.txt").write_text("not a tool\n", encoding="utf-8")
    (portfolio / "Dup Tool").mkdir()
    (portfolio / "Dup Tool" / "a.py").write_text("a = 1\n", encoding="utf-8")
    (portfolio / "dup-tool").mkdir()
    (portfolio / "dup-tool" / "b.py").write_text("b = 1\n", encoding="utf-8")
    (portfolio / "!!!").mkdir()
    (portfolio / "!!!" / "c.py").write_text("c = 1\n", encoding="utf-8")
    (portfolio / "already").mkdir()
    (portfolio / "already" / "d.py").write_text("d = 1\n", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    (other / "e.py").write_text("e = 1\n", encoding="utf-8")
    assert runner.invoke(app, ["add", "already", "--files", str(other),
                               "-e", str(eng)]).exit_code == 0

    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    names = Engagement.load(eng).tool_names()
    assert sorted(names) == ["already", "dup-tool", "dup-tool-2", "expense-bot", "expense-wt",
                             "receipt_ocr"]
    assert _meta(eng, "expense-bot")["origin_kind"] == "repo"
    assert _meta(eng, "expense-wt")["origin_kind"] == "repo"
    assert _meta(eng, "expense-wt")["branch"] == "feature"
    assert _meta(eng, "expense-wt")["commit"]
    assert (eng / "tools" / "expense-wt" / "source" / ".git").is_dir()  # its own copy
    assert _meta(eng, "receipt_ocr")["origin_kind"] == "files"
    # "Dup Tool" sorts first and takes dup-tool; dup-tool clashes and becomes dup-tool-2
    assert (eng / "tools" / "dup-tool" / "source" / "a.py").is_file()
    assert (eng / "tools" / "dup-tool-2" / "source" / "b.py").is_file()
    assert (eng / "tools" / "already" / "source" / "e.py").is_file()  # untouched
    out = r.output
    assert re.search(r"Added expense-bot \(repo\).*renamed from 'Expense Bot'", out)
    assert re.search(r"Added dup-tool-2 \(files\).*renamed from 'dup-tool'.*clash", out)
    assert re.search(r"Skipped \.cache: hidden", out)
    assert re.search(r"Skipped notes\.txt: not a folder", out)
    assert re.search(r"Skipped !!!: no usable tool name", out)
    assert re.search(r"Skipped already: already registered", out)
    assert re.search(r"Added 5 tools \(3 renamed\), skipped 4", out)

    again = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)])
    assert again.exit_code == 0, again.output
    assert re.search(r"Added 0 tools", again.output)
    assert sorted(Engagement.load(eng).tool_names()) == sorted(names)


def test_from_dir_skips_a_folder_holding_the_engagement(tmp_path):
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "tool-a")
    holder = portfolio / "work"
    holder.mkdir(parents=True)
    eng = holder / "eng"
    assert runner.invoke(app, ["init", str(eng)]).exit_code == 0
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["tool-a"]
    assert re.search(r"Skipped work: holds this engagement", r.output)
    same = runner.invoke(app, ["add", "--from-dir", str(holder), "-e", str(eng)])
    assert same.exit_code == 0, same.output
    assert re.search(r"Skipped eng: holds this engagement", same.output)


@pytest.mark.parametrize("link", [False, True])
def test_from_dir_skips_a_symlinked_entry_and_reads_nothing_it_points_at(tmp_path, link):
    """A symlink in the handed-over folder can point anywhere on the consultant's machine
    (their ~/.ssh, another client's checkout, /): it is skipped and reported, never copied
    or recorded, so the client's folder cannot pull the consultant's own files into the
    engagement and on to a model. A folder the consultant means is added by name."""
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "tool-a")
    private = tmp_path / "private"
    private.mkdir()
    (private / "id_ed25519").write_text("not a real key\n", encoding="utf-8")
    (portfolio / "keys").symlink_to(private, target_is_directory=True)
    (portfolio / "root").symlink_to("/", target_is_directory=True)
    argv = ["add", "--from-dir", str(portfolio), "-e", str(eng)] + (["--link"] if link else [])
    r = runner.invoke(app, argv, env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["tool-a"]
    assert re.search(r"Skipped keys: a symlink", r.output)
    assert re.search(r"Skipped root: a symlink", r.output)
    assert not list((eng / "tools").rglob("id_ed25519"))


def test_from_dir_reports_a_folder_that_cannot_be_added_and_adds_the_rest(tmp_path):
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    empty = portfolio / "unborn"
    empty.mkdir()
    _git(empty, "init", "-q", "-b", "main")  # no commits: ingest refuses it
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 1, r.output
    assert Engagement.load(eng).tool_names() == ["good"]
    assert re.search(r"unborn.*no commits", r.output)
    assert re.search(r"Added 1 tool, .*1 failed", r.output)
    assert not (eng / "tools" / ".staging-unborn").exists()


def test_from_dir_reports_a_folder_that_cannot_be_read_and_adds_the_rest(tmp_path, monkeypatch):
    """A copy that fails on the file system (an unreadable file, a socket in the folder) costs
    that folder, not the folders after it: reported, the rest added, exit 1."""
    import shutil

    from unvarnish.phases import ingest
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    for name in ("a-tool", "b-tool", "c-tool"):
        (portfolio / name).mkdir(parents=True)
        (portfolio / name / "x.py").write_text("x = 1\n", encoding="utf-8")
    real = shutil.copytree

    def copytree(src, dst, *args, **kwargs):
        if Path(src).name == "b-tool":
            raise shutil.Error([(str(src), str(dst), "Permission denied")])
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(ingest.shutil, "copytree", copytree)
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 1, r.output
    assert Engagement.load(eng).tool_names() == ["a-tool", "c-tool"]
    assert re.search(r"b-tool.*Permission denied", r.output)
    assert re.search(r"Added 2 tools, .*1 failed", r.output)
    assert not (eng / "tools" / ".staging-b-tool").exists()


@pytest.mark.parametrize("args", [
    ["x", "--from-dir", "{p}"],
    ["--from-dir", "{p}", "--repo", "{p}"],
    ["--from-dir", "{p}", "--files", "{p}"],
    ["--from-dir", "{p}", "--branch", "main"],
    ["--from-dir", "{missing}"],
    [],
])
def test_from_dir_usage_errors_exit_2(tmp_path, args):
    eng = _init(tmp_path)
    p = tmp_path / "p"
    p.mkdir()
    argv = [a.format(p=p, missing=tmp_path / "missing") for a in args]
    r = runner.invoke(app, ["add", *argv, "-e", str(eng)])
    assert r.exit_code == 2, r.output
    assert Engagement.load(eng).tool_names() == []


def test_from_dir_refuses_the_engagement_folder_itself(tmp_path):
    eng = _init(tmp_path)
    r = runner.invoke(app, ["add", "--from-dir", str(eng), "-e", str(eng)])
    assert r.exit_code == 2, r.output
    assert "engagement" in r.output
    assert Engagement.load(eng).tool_names() == []


def test_from_dir_with_link_records_each_folder(tmp_path):
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "tool-a")
    (portfolio / "tool-b").mkdir()
    (portfolio / "tool-b" / "x.py").write_text("x = 1\n", encoding="utf-8")
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "--link", "-e", str(eng)])
    assert r.exit_code == 0, r.output
    assert all(_meta(eng, t)["origin_kind"] == "link" for t in ("tool-a", "tool-b"))
    assert not (eng / "tools" / "tool-a" / "source").exists()


# --- acceptance criterion 2: run --no-model makes no model call --------------------------------


def _reply(req) -> str:
    if req.output_schema:
        return json.dumps(fill_schema(req.output_schema))
    return "A model-written paragraph."


@pytest.fixture
def stub(monkeypatch):
    made: list[StubBackend] = []

    def build(name, cfg, model, rate_limit_retries=8):
        backend = StubBackend(default=_reply)
        backend.name, backend.model = name, model
        made.append(backend)
        return backend

    monkeypatch.setattr(registry, "build_backend", build)
    return made


def _calls(stub: list[StubBackend]) -> int:
    return sum(len(b.requests) for b in stub)


def _with_backend(eng: Path) -> None:
    data = yaml.safe_load((eng / "engagement.yaml").read_text(encoding="utf-8"))
    data["backends"] = {"llm": {"type": "anthropic", "api_key_env": KEY_ENV}}
    data["models"] = {"default": {"backend": "llm", "model": "model-a"},
                      "refusal_fallback": {"backend": "llm", "model": "model-b"}}
    (eng / "engagement.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")


def _portfolio(tmp_path: Path) -> Path:
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "quiet")
    _repo(portfolio / "leaky", 'import os\nPASSWORD = "hunter2-hunter2-hunter2"\n'
          'def main():\n    os.system("ls " + input())\n')
    return portfolio


def test_run_and_compare_no_model_make_no_model_call_with_a_backend_configured(tmp_path, stub):
    eng = _init(tmp_path)
    _with_backend(eng)
    assert runner.invoke(app, ["add", "--from-dir", str(_portfolio(tmp_path)),
                               "-e", str(eng)]).exit_code == 0
    r = runner.invoke(app, ["run", "--no-model", "-e", str(eng)], env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert _calls(stub) == 0
    assert "no model" in r.output
    for tool in ("quiet", "leaky"):
        assert (eng / "tools" / tool / "docs" / "findings.md").is_file()
        assert (eng / "tools" / tool / "inventory" / "scanner-findings.json").is_file()
        assert not (eng / "tools" / tool / "analysis" / "extract-state.json").exists()
    saved = yaml.safe_load((eng / "engagement.yaml").read_text(encoding="utf-8"))
    assert saved["models"]["default"] == {"backend": "llm", "model": "model-a",
                                          "effort": None}  # never written away

    c = runner.invoke(app, ["compare", "--no-model", "-e", str(eng)], env={"COLUMNS": "200"})
    assert c.exit_code == 0, c.output
    assert _calls(stub) == 0
    doc = (eng / "comparison" / "comparison.md").read_text(encoding="utf-8")
    assert "## 4. Risk comparison" in doc
    assert "### Review first (scanner findings only)" in doc
    assert doc.index("`leaky`", doc.index("### Review first")) < doc.index(
        "`quiet`", doc.index("### Review first"))

    # the stub is wired: the same engagement without --no-model calls the model
    again = runner.invoke(app, ["run", "leaky", "-e", str(eng)])
    assert again.exit_code in (0, 1), again.output
    assert _calls(stub) > 0


def test_no_model_names_the_reviewed_tools_whose_documents_lose_their_prose(tmp_path, stub):
    """`run --no-model` over a tool that already had its model review re-renders its documents
    without the model's prose (a known issue); the run says so and which tools, rather than
    leaving the consultant to find prose-less documents at export."""
    eng = _init(tmp_path)
    _with_backend(eng)
    assert runner.invoke(app, ["add", "--from-dir", str(_portfolio(tmp_path)),
                               "-e", str(eng)]).exit_code == 0
    first = runner.invoke(app, ["run", "leaky", "-e", str(eng)])
    assert first.exit_code in (0, 1), first.output
    assert (eng / "tools" / "leaky" / "analysis" / "tool.json").is_file()
    r = runner.invoke(app, ["run", "--no-model", "-e", str(eng)], env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    warning = re.search(r"warning:.*?prose[^.]*\.", " ".join(r.output.split()))
    assert warning, r.output
    assert "leaky" in warning[0] and "quiet" not in warning[0]
    assert "had a model review" in warning[0]
    c = runner.invoke(app, ["run", "--no-model", "quiet", "-e", str(eng)])
    assert c.exit_code == 0, c.output
    assert "model review" not in c.output


def test_no_model_refuses_model_and_dry_run_shows_no_estimate(tmp_path, stub):
    eng = _init(tmp_path)
    _with_backend(eng)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "tool-a")
    assert runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)]).exit_code == 0
    r = runner.invoke(app, ["run", "--no-model", "--model", "llm:model-b", "-e", str(eng)])
    assert r.exit_code == 2, r.output
    assert "--no-model" in r.output
    dry = runner.invoke(app, ["run", "--no-model", "--dry-run", "--json", "-e", str(eng)])
    assert dry.exit_code == 0, dry.output
    data = json.loads(dry.stdout)
    assert data["rows"] == []
    assert "inventory" in data["would_run"]["tool-a"]
    assert _calls(stub) == 0


# --- acceptance criterion 3: the review-first order --------------------------------------------


def _row(tool: str, scanner: dict[str, int] | None, **kw) -> RiskRow:
    return RiskRow(tool=tool, model_analysed=False, files_analysed=1, source_lines=10,
                   largest_file_lines=10, tests_present=False, secrets_current=0,
                   secrets_history=0, bus_factor=1, top_author_share=1.0,
                   scanner_findings_by_severity=scanner, **kw)


def _cmp(tools: list[str], rows: list[RiskRow]) -> Comparison:
    return Comparison(tools=tools, tools_with_model=[], summaries=[], risk_table=rows)


def test_review_first_orders_by_critical_then_high_medium_low_and_name():
    cmp = _cmp(["e", "d", "c", "b", "a", "f"], [
        _row("e", {"low": 9, "info": 50}),
        _row("d", {"medium": 1}),
        _row("c", {"high": 2, "low": 1}),
        _row("b", {"high": 2, "medium": 1}),
        _row("a", {"critical": 1}),
        # model findings count in findings_by_severity only, never in this order
        _row("f", {}, findings_by_severity={"critical": 5}),
    ])
    rows = review_first_rows(cmp)
    assert [r["tool"] for r in rows] == ["a", "b", "c", "d", "e", "f"]
    assert [r["order"] for r in rows] == [1, 2, 3, 4, 5, 6]
    assert rows[1] == {"order": 2, "tool": "b", "critical": 0, "high": 2, "medium": 1, "low": 0,
                       "model_analysed": False}
    ties = _cmp(["zeta", "alpha"], [_row("zeta", {"high": 1}), _row("alpha", {"high": 1})])
    assert [r["tool"] for r in review_first_rows(ties)] == ["alpha", "zeta"]


def test_review_first_is_absent_from_a_comparison_written_before_it():
    cmp = _cmp(["a", "b"], [_row("a", None), _row("b", {"high": 1})])
    assert review_first_rows(cmp) is None


def test_the_tools_reviewed_prose_facts_do_not_carry_the_order(engagement):
    cmp = _cmp(["a"], [_row("a", {"high": 1})])
    facts = build_comparison_context(engagement, cmp)["prose_facts"]
    assert "scanner_findings_by_severity" not in facts["tools_reviewed"]["risk"][0]


def test_risk_row_counts_scanner_findings_only(ingested):
    engagement, tool = ingested
    ctx = build_context(engagement, tool, budget=BudgetTracker(None))
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results)
    i = load_tool_inputs(engagement, tool)
    model = ModelFindings(tool=tool, findings=[Finding(
        tool=tool, category="security", severity="critical", title="model only", summary="s",
        impact="i", remediation="r", source="model",
        evidence=[Evidence(path="app.py", line_start=1)])])
    without = risk_row(i.tool, i.census, i.metrics, i.git, i.scan, None, i.deps)
    with_model = risk_row(i.tool, i.census, i.metrics, i.git, i.scan, model, i.deps)
    assert without.scanner_findings_by_severity
    assert with_model.scanner_findings_by_severity == without.scanner_findings_by_severity
    assert with_model.findings_by_severity.get("critical", 0) == (
        without.findings_by_severity.get("critical", 0) + 1)
