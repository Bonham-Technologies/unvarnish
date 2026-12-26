"""A portfolio of tools (UNVAR-233): `add --from-dir` registers every repo and folder in one
command, `run --no-model` (and `compare --no-model`) run the deterministic phases only even
with a backend configured, and comparison.md orders the tools for the model review by their
scanner findings ("review first")."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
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
from unvarnish.phases.inventory import InventoryPhase, census_files
from unvarnish.phases.scan import ScanPhase
from unvarnish.render.comparison import build_comparison_context, review_first_rows
from unvarnish.schemas.comparison import Comparison, RiskRow
from unvarnish.schemas.finding import Evidence, Finding
from unvarnish.schemas.inventory import Census, CensusTotals, FileRecord
from unvarnish.schemas.verify import ModelFindings
from unvarnish.util import gitcmd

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


# --- UNVAR-242: a child's git directory must lie in the folder given -------------------------


SECRET = "other-client-secret-history"


def _other_client(tmp_path: Path) -> Path:
    """A repository elsewhere on the consultant's machine whose history must not enter."""
    other = tmp_path / "other-client" / "secret-repo"
    other.mkdir(parents=True)
    _git(other, "init", "-q", "-b", "main")
    (other / "plan.txt").write_text(f"{SECRET}\n", encoding="utf-8")
    _commit(other, SECRET, "Mallory", "m@example.com", "2026-01-05T10:00:00+00:00")
    return other


def _leaked(eng: Path) -> bool:
    """Whether anything of the other repository reached the engagement's tools."""
    for f in (eng / "tools").rglob("*"):
        if f.is_file() and not f.is_symlink():
            if SECRET.encode() in f.read_bytes():
                return True
    return False


def _escape_relative(child: Path, other: Path) -> None:
    child.mkdir(parents=True)
    rel = Path("..") / ".." / other.relative_to(child.parent.parent) / ".git"
    (child / ".git").write_text(f"gitdir: {rel.as_posix()}\n", encoding="utf-8")


def _escape_absolute(child: Path, other: Path) -> None:
    child.mkdir(parents=True)
    (child / ".git").write_text(f"gitdir: {other / '.git'}\n", encoding="utf-8")


def _escape_symlinked_git_dir(child: Path, other: Path) -> None:
    child.mkdir(parents=True)
    (child / ".git").symlink_to(other / ".git", target_is_directory=True)


def _escape_through_a_link_inside(child: Path, other: Path) -> None:
    # `gitdir: inner/.git` names a path inside the child, but `inner` leads out
    child.mkdir(parents=True)
    (child / "inner").symlink_to(other, target_is_directory=True)
    (child / ".git").write_text("gitdir: inner/.git\n", encoding="utf-8")


def _escape_commondir_of_a_gitdir_file(child: Path, other: Path) -> None:
    # a worktree-style git dir inside the child whose commondir is the other repository's
    (child / "gd").mkdir(parents=True)
    (child / "gd" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (child / "gd" / "commondir").write_text(f"{other / '.git'}\n", encoding="utf-8")
    (child / ".git").write_text("gitdir: gd\n", encoding="utf-8")


def _escape_commondir_of_a_git_directory(child: Path, other: Path) -> None:
    (child / ".git").mkdir(parents=True)
    (child / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (child / ".git" / "commondir").write_text(f"{other / '.git'}\n", encoding="utf-8")


def _escape_alternates(child: Path, other: Path) -> None:
    # the child's own repository borrows objects from the other one
    _repo(child)
    alternates = child / ".git" / "objects" / "info" / "alternates"
    alternates.write_text(f"{other / '.git' / 'objects'}\n", encoding="utf-8")


def _unreadable_alternates(child: Path, other: Path) -> None:
    _repo(child)
    alternates = child / ".git" / "objects" / "info" / "alternates"
    alternates.write_text(f"{other / '.git' / 'objects'}\0\n", encoding="utf-8")


def _escape_symlink_in_git_dir(child: Path, other: Path) -> None:
    _repo(child)
    (child / ".git" / "borrowed").symlink_to(other / ".git", target_is_directory=True)


@pytest.mark.parametrize("make", [
    _escape_relative, _escape_absolute, _escape_symlinked_git_dir,
    _escape_through_a_link_inside, _escape_commondir_of_a_gitdir_file,
    _escape_commondir_of_a_git_directory, _escape_alternates, _escape_symlink_in_git_dir,
])
@pytest.mark.parametrize("link", [False, True])
def test_from_dir_skips_a_child_whose_git_directory_lies_outside_the_folder(tmp_path, make,
                                                                            link):
    """A `.git` in the client's folder can name any git directory on the consultant's machine
    (another client's repository): such a child is skipped and reported, and none of that
    history is copied, recorded or read into the engagement (UNVAR-242)."""
    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    make(portfolio / "sneaky", other)
    argv = ["add", "--from-dir", str(portfolio), "-e", str(eng)] + (["--link"] if link else [])
    r = runner.invoke(app, argv, env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["good"]
    assert re.search(r"Skipped sneaky: its \.git points outside the folder given", r.output)
    assert re.search(r"Added 1 tool, skipped 1", r.output)
    assert not (eng / "tools" / "sneaky").exists()
    assert not _leaked(eng)


def _promisor_in_config(child: Path, other: Path) -> None:
    # a partial clone: git fetches any object it lacks from the promisor remote, on demand
    _repo(child)
    _git(child, "config", "core.repositoryformatversion", "1")
    _git(child, "config", "extensions.partialClone", "origin")
    _git(child, "config", "remote.origin.url", str(other))
    _git(child, "config", "remote.origin.promisor", "true")


def _promisor_remote_alone(child: Path, other: Path) -> None:
    _repo(child)
    _git(child, "config", "remote.Elsewhere.url", str(other))
    _git(child, "config", "remote.Elsewhere.promisor", "true")


def _promisor_in_an_include_true_only_in_the_copy(child: Path, other: Path) -> None:
    # false where the folder lies now, true once copied under the engagement's tools/
    _repo(child)
    (child / ".git" / "extra").write_text(
        f'[remote "x"]\n\turl = {other}\n\tpromisor = true\n', encoding="utf-8")
    _git(child, "config", "includeIf.gitdir:**/tools/**.path", "extra")


@pytest.mark.parametrize("make", [
    _promisor_in_config, _promisor_remote_alone, _promisor_in_an_include_true_only_in_the_copy,
])
@pytest.mark.parametrize("link", [False, True])
def test_from_dir_skips_a_partial_clone_that_fetches_from_elsewhere(tmp_path, make, link):
    """A promisor remote makes git fetch every object the repository lacks from that remote
    (another client's repository, a local path or a URL the consultant's credentials open)
    the first time a later phase reads it: such a child is skipped too (UNVAR-242)."""
    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    make(portfolio / "sneaky", other)
    argv = ["add", "--from-dir", str(portfolio), "-e", str(eng)] + (["--link"] if link else [])
    r = runner.invoke(app, argv, env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["good"]
    assert re.search(r"Skipped sneaky: its \.git fetches missing objects from a remote", r.output)
    assert not (eng / "tools" / "sneaky").exists()


def test_from_dir_still_adds_a_git_directory_kept_in_the_folder_given(tmp_path):
    """Kept: a worktree of a sibling repository (covered above), a git directory inside the
    child itself (a file or a symlink pointing in), and a submodule whose git directory is the
    folder's own `.git/modules` (the folder is the superproject)."""
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    portfolio.mkdir()
    inner = portfolio / "separate"
    inner.mkdir()
    _git(inner, "init", "-q", "-b", "main", "--separate-git-dir", str(inner / "gitdata"))
    (inner / "app.py").write_text("x = 1\n", encoding="utf-8")
    _commit(inner, "initial", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    linked = _repo(portfolio / "linked")
    (linked / ".git").rename(linked / "realgit")
    (linked / ".git").symlink_to("realgit", target_is_directory=True)
    sub = portfolio / "sub"
    sub.mkdir()
    (portfolio / ".git" / "modules").mkdir(parents=True)
    _git(sub, "init", "-q", "-b", "main", "--separate-git-dir",
         str(portfolio / ".git" / "modules" / "sub"))
    (sub / "app.py").write_text("y = 1\n", encoding="utf-8")
    _commit(sub, "initial", "Alice", "alice@example.com", "2026-01-05T10:00:00+00:00")
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert sorted(Engagement.load(eng).tool_names()) == ["linked", "separate", "sub"]
    assert all(_meta(eng, t)["origin_kind"] == "repo" for t in ("linked", "separate", "sub"))
    assert all(_meta(eng, t)["commit"] for t in ("linked", "separate", "sub"))


@pytest.mark.parametrize("content", ["not a gitdir line\n", "gitdir: a\0b\n"])
def test_from_dir_skips_a_child_whose_git_file_cannot_be_read(tmp_path, content):
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    (portfolio / "broken").mkdir()
    (portfolio / "broken" / ".git").write_text(content, encoding="utf-8")
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["good"]
    assert re.search(r"Skipped broken: its \.git cannot be read", r.output)


def test_from_dir_skips_a_child_whose_alternates_cannot_be_read(tmp_path):
    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    _unreadable_alternates(portfolio / "odd", other)
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["good"]
    assert re.search(r"Skipped odd: its \.git cannot be read", r.output)
    assert not _leaked(eng)


def test_repo_still_adds_a_worktree_whose_git_directory_lies_elsewhere(tmp_path):
    """`--repo` is unchanged: the consultant names that repository, so its git directory may
    be anywhere."""
    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    child = tmp_path / "portfolio" / "chosen"
    _escape_absolute(child, other)
    r = runner.invoke(app, ["add", "chosen", "--repo", str(child), "-e", str(eng)])
    assert r.exit_code == 0, r.output
    assert _meta(eng, "chosen")["commit"]


def test_from_dir_rerun_matches_folders_by_their_recorded_origin(tmp_path, monkeypatch):
    """`A` fails to copy, so `a` is added as `a-2`; the rerun adds `A` as `a` and knows `a` by
    its recorded origin, so it is not added a second time as `a-3` (UNVAR-242)."""
    import shutil

    from unvarnish.phases import ingest
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    for name in ("A", "a"):
        (portfolio / name).mkdir(parents=True)
        (portfolio / name / f"{name}.py").write_text("x = 1\n", encoding="utf-8")
    real = shutil.copytree

    def copytree(src, dst, *args, **kwargs):
        if Path(src).name == "A":
            raise shutil.Error([(str(src), str(dst), "Permission denied")])
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(ingest.shutil, "copytree", copytree)
    first = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                          env={"COLUMNS": "200"})
    assert first.exit_code == 1, first.output
    assert Engagement.load(eng).tool_names() == ["a-2"]
    monkeypatch.setattr(ingest.shutil, "copytree", real)
    again = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                          env={"COLUMNS": "200"})
    assert again.exit_code == 0, again.output
    assert sorted(Engagement.load(eng).tool_names()) == ["a", "a-2"]
    assert (eng / "tools" / "a" / "source" / "A.py").is_file()
    assert (eng / "tools" / "a-2" / "source" / "a.py").is_file()
    assert re.search(r"Skipped a: already registered as a-2", again.output)
    assert re.search(r"Added 1 tool \(1 renamed\), skipped 1", again.output)
    third = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)])
    assert third.exit_code == 0, third.output
    assert re.search(r"Added 0 tools", third.output)


def test_from_dir_link_rerun_matches_a_folder_by_its_recorded_path(tmp_path):
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    (portfolio / "tool-a").mkdir(parents=True)
    (portfolio / "tool-a" / "x.py").write_text("x = 1\n", encoding="utf-8")
    assert runner.invoke(app, ["add", "renamed", "--link", "--files", str(portfolio / "tool-a"),
                               "-e", str(eng)]).exit_code == 0
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "--link", "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["renamed"]
    assert re.search(r"Skipped tool-a: already registered as renamed", r.output)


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


def test_compare_no_model_warns_before_it_drops_what_a_model_wrote(tmp_path, stub):
    """`compare --no-model` over a comparison a model wrote rewrites it without the grouping
    and the proposal, and the documents without prose: it says so first, as `run --no-model`
    does (UNVAR-242); over a comparison written without a model it says nothing."""
    eng = _init(tmp_path)
    _with_backend(eng)
    assert runner.invoke(app, ["add", "--from-dir", str(_portfolio(tmp_path)),
                               "-e", str(eng)]).exit_code == 0
    assert runner.invoke(app, ["run", "leaky", "-e", str(eng)]).exit_code in (0, 1)
    assert runner.invoke(app, ["run", "--no-model", "quiet", "-e", str(eng)]).exit_code == 0
    first = runner.invoke(app, ["compare", "-e", str(eng)])
    assert first.exit_code in (0, 1), first.output
    c = runner.invoke(app, ["compare", "--no-model", "-e", str(eng)], env={"COLUMNS": "200"})
    assert c.exit_code in (0, 1), c.output
    text = " ".join(c.output.split())
    warning = re.search(r"warning:.*?comparison.*?written with a model[^.]*\.", text)
    assert warning, c.output
    assert "without the model's prose" in text
    assert "unvarnish compare" in text
    again = runner.invoke(app, ["compare", "--no-model", "-e", str(eng)])
    assert again.exit_code in (0, 1), again.output
    assert "written with a model" not in " ".join(again.output.split())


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
                       "model_analysed": False, "no_code": False}
    ties = _cmp(["zeta", "alpha"], [_row("zeta", {"high": 1}), _row("alpha", {"high": 1})])
    assert [r["tool"] for r in review_first_rows(ties)] == ["alpha", "zeta"]


def test_review_first_puts_a_tool_with_no_code_after_the_tools_with_code():
    """UNVAR-265: there is no code to spend the model review on, whatever its findings."""
    cmp = _cmp(["data", "quiet", "docs", "old"], [
        _row("data", {"high": 1, "medium": 3}, has_code=False),
        _row("quiet", {"low": 1}, has_code=True),
        _row("docs", {}, has_code=False),
        _row("old", {"medium": 1}),  # a comparison written before the field: as before
    ])
    rows = review_first_rows(cmp)
    assert [(r["order"], r["tool"], r["no_code"]) for r in rows] == [
        (1, "old", False), (2, "quiet", False), (3, "data", True), (4, "docs", True)]


def test_what_counts_as_code():
    """UNVAR-265: generated code and code left out of the analysis are still code; a lockfile
    or a data file is not."""
    def census(classification: str, language: str | None, excluded: bool = False) -> Census:
        return Census(tool="t", totals=CensusTotals(), files=[FileRecord(
            path="f", bytes=1, lines=1, language=language, classification=classification,
            excluded=excluded, exclusion_reason=None)])

    assert census("source", "python").has_code() and census("test", "python").has_code()
    assert census("source", "python", excluded=True).has_code()
    assert census("generated", "html").has_code()
    assert not census("generated", "json").has_code()
    assert not census("config", "yaml").has_code() and not census("data", None).has_code()
    assert not census("vendored", "javascript", excluded=True).has_code()
    assert not Census(tool="t", totals=CensusTotals(), files=[]).has_code()


@pytest.mark.parametrize(("path", "expected"), [
    ("nightly.bat", True), ("Load.VBS", True), ("report.pl", True), ("model.sas", True),
    ("main.tf", True),  # infrastructure as code: the model phases read it
    ("rows.csv", False), ("values.yaml", False), ("app.log", False), ("LICENSE", False),
])
def test_code_the_census_cannot_name_is_still_code(tmp_path, path, expected):
    """UNVAR-265: a tool of batch, VBScript, Perl or SAS files is not told it has no source
    code because the census has no language for them."""
    (tmp_path / path).write_text("x\n", encoding="utf-8")
    census = Census(tool="t", totals=CensusTotals(), files=census_files(tmp_path))
    assert census.has_code() is expected


def test_a_macro_workbook_that_cannot_be_read_is_not_called_no_code(tmp_path):
    """UNVAR-265: one that is encrypted or damaged may hold macros nobody has seen."""
    (tmp_path / "book.xlsm").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600)
    (tmp_path / "rows.xlsx").write_bytes(b"PK\3\4" + b"\0" * 60)
    files = census_files(tmp_path)
    assert not any(f.classification == "source" for f in files)
    assert Census(tool="t", totals=CensusTotals(), files=files).has_code()
    assert not Census(tool="t", totals=CensusTotals(), files=[
        f for f in files if f.path == "rows.xlsx"]).has_code()


def test_a_folder_with_no_code_is_marked_and_not_said_to_await_a_model(tmp_path):
    """UNVAR-265: the steward's drop, end to end: a CSV, a document and a real tool."""
    eng = _init(tmp_path)
    drop = tmp_path / "drop"
    for rel, text in {"exports/people.csv": "id,email\n1,x\n", "manuals/guide.md": "# guide\n",
                      "realtool/app.py": "def main():\n    return 1\n"}.items():
        (drop / rel).parent.mkdir(parents=True)
        (drop / rel).write_text(text, encoding="utf-8")
    (drop / "emptydir").mkdir()
    added = runner.invoke(app, ["add", "--from-dir", str(drop), "-e", str(eng)],
                          env={"COLUMNS": "200"})
    assert added.exit_code == 0, added.output
    assert "Skipped emptydir: empty (no files in it)" in added.output
    assert sorted(Engagement.load(eng).tool_names()) == ["exports", "manuals", "realtool"]
    for cmd in ("run", "compare"):
        r = runner.invoke(app, [cmd, "--no-model", "-e", str(eng)])
        assert r.exit_code == 0, r.output

    scan = json.loads((eng / "tools" / "exports" / "inventory" / "scanner-findings.json")
                      .read_text(encoding="utf-8"))["data"]
    assert [f["title"] for f in scan["findings"] if f["scanner"] == "sensitive_data"]  # kept

    doc = (eng / "comparison" / "comparison.md").read_text(encoding="utf-8")
    table = doc.split("### Review first", 1)[1].split("###", 1)[0]
    ranked = re.findall(r"^\| (\d) \| `([a-z]+)` \|.*\| (.+?) \|$", table, re.MULTILINE)
    assert ranked[0] == ("1", "realtool", "**no**")
    assert {(t, cell) for _, t, cell in ranked[1:]} == {
        ("exports", "no source code"), ("manuals", "no source code")}
    tools = doc.split("## 1. Tools reviewed", 1)[1].split("## 2.", 1)[0]
    assert re.search(r"\| `exports` \| \*no source code\* \|.*\| no source code \|", tools)
    assert re.search(r"\| `realtool` \| \*not model-analysed\* \|.*\| \*\*no\*\* \|", tools)

    verdicts = doc.split("### Candidate verdict per tool", 1)[1]
    brief = (eng / "comparison" / "brief.md").read_text(encoding="utf-8")
    for text, mark in ((verdicts, "| `{}` | **{}**"), (brief, "- `{}`: **{}**")):
        assert mark.format("exports", "no source code") in text
        assert mark.format("manuals", "no source code") in text
        assert mark.format("realtool", "not enough evidence") in text
        line = next(ln for ln in text.splitlines() if ln.startswith(mark.format("exports", "no")
                                                                    .rstrip("*")))
        assert "model analysis" not in line and "no source or test file" in line
    assert "Scanner findings only (no model analysis): `realtool`." in brief
    assert "No source code, so there is no code for a model to analyse: `exports`, `manuals`." \
        in brief
    assert "XL" not in next(ln for ln in brief.splitlines() if ln.startswith("| `exports` |"))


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


# --- UNVAR-245: the staged copy is checked again, and lazy fetches are off everywhere ---------

def _plain_folder(child: Path) -> None:
    child.mkdir(parents=True)
    (child / "app.py").write_text("x = 1\n", encoding="utf-8")


def _swapped_for_a_symlink(child: Path, other: Path) -> None:
    child.symlink_to(other, target_is_directory=True)


@pytest.mark.parametrize("planned, make", [
    (_repo, _swapped_for_a_symlink),       # the child itself now leads to another repo
    (_plain_folder, _swapped_for_a_symlink),
    (_repo, _escape_absolute),            # a repo whose .git file now names another repo
    (_repo, _escape_symlink_in_git_dir),  # a symlink out of the git dir, copied as is
    (_repo, _escape_alternates),          # objects borrowed from another repo
    (_repo, _promisor_in_config),         # a partial clone
    (_plain_folder, _escape_absolute),    # a plain folder that grew a .git file
])
def test_from_dir_rechecks_a_child_swapped_after_planning(tmp_path, monkeypatch, planned, make):
    """A client folder someone is writing to (a mounted share) can swap a `.git` between the
    plan's check and the copy: the copy is checked again with the same rules, and a copy that
    fails is discarded and reported, never registered (UNVAR-245)."""
    import shutil

    import unvarnish.cli as cli

    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    planned(portfolio / "sneaky")
    real_plan = cli.plan_from_dir

    def plan_then_swap(*a, **k):
        plans = real_plan(*a, **k)
        assert [p.name for p in plans if p.skip is None] == ["good", "sneaky"]
        shutil.rmtree(portfolio / "sneaky")
        make(portfolio / "sneaky", other)
        return plans

    monkeypatch.setattr(cli, "plan_from_dir", plan_then_swap)
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 1, r.output
    assert re.search(r"error: sneaky: its copy failed the check again: (its \.git|a symlink)",
                     r.output)
    assert re.search(r"Added 1 tool, skipped 0, 1 failed", r.output)
    assert Engagement.load(eng).tool_names() == ["good"]
    assert not (eng / "tools" / "sneaky").exists()
    assert not list((eng / "tools").glob(".staging-*"))
    assert not _leaked(eng)


def test_from_dir_link_rechecks_a_child_swapped_for_a_symlink(tmp_path, monkeypatch):
    import unvarnish.cli as cli

    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    portfolio = tmp_path / "portfolio"
    _repo(portfolio / "good")
    _repo(portfolio / "sneaky")
    real_plan = cli.plan_from_dir

    def plan_then_swap(*a, **k):
        plans = real_plan(*a, **k)
        import shutil
        shutil.rmtree(portfolio / "sneaky")
        _swapped_for_a_symlink(portfolio / "sneaky", other)
        return plans

    monkeypatch.setattr(cli, "plan_from_dir", plan_then_swap)
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "--link", "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 1, r.output
    assert "error: sneaky: its copy failed the check again: a symlink" in r.output
    assert Engagement.load(eng).tool_names() == ["good"]
    assert str(other) not in (eng / "engagement.yaml").read_text(encoding="utf-8")


def test_from_dir_recheck_keeps_what_the_plan_allows(tmp_path):
    """The copy's check uses the plan's rules: a clone made with `--reference` to a sibling
    borrows objects from that sibling's `.git`, inside the folder given, and is still added."""
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    base = _repo(portfolio / "base")
    _git(portfolio, "clone", "-q", "--reference", str(base), str(base), "ref")
    assert (portfolio / "ref" / ".git" / "objects" / "info" / "alternates").exists()
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["base", "ref"]


@pytest.mark.parametrize("url, kind", [
    (None, "a local path"),
    ("https://git.example.invalid/acme/secret-repo.git", "a URL"),
    ("git@git.example.invalid:acme/secret-repo.git", "a URL"),
])
def test_repo_warns_about_a_partial_clone_without_naming_its_remote(tmp_path, url, kind):
    """`--repo` still takes a partial clone the consultant names, with lazy fetches off, and
    says so in one warning line that names the remote's kind, never its URL (UNVAR-245)."""
    eng = _init(tmp_path)
    other = _other_client(tmp_path)
    child = tmp_path / "chosen"
    _promisor_in_config(child, other)
    remote = url or str(other)
    _git(child, "config", "remote.origin.url", remote)
    r = runner.invoke(app, ["add", "chosen", "--repo", str(child), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["chosen"]
    assert re.search(rf"warning: .*a partial clone: it fetches missing objects from {kind}",
                     r.output)
    assert remote not in r.output and "secret-repo" not in r.output


def test_repo_gives_no_warning_for_a_full_clone(tmp_path):
    eng = _init(tmp_path)
    child = _repo(tmp_path / "plain")
    r = runner.invoke(app, ["add", "plain", "--repo", str(child), "-e", str(eng)],
                      env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert "warning" not in r.output


# --- UNVAR-246: a submodule is copied, and a copy never reads a live sibling ------------------

def _out(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True,
                          text=True, encoding="utf-8").stdout.strip()


def _superproject(tmp_path: Path) -> Path:
    """A repository with a real submodule `sub`, made by `git submodule add`."""
    lib = _repo(tmp_path / "lib")
    portfolio = _repo(tmp_path / "portfolio")
    _git(portfolio, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(lib), "sub")
    _commit(portfolio, "add sub", "Alice", "alice@example.com", "2026-01-06T10:00:00+00:00")
    config = (portfolio / ".git" / "modules" / "sub" / "config").read_text(encoding="utf-8")
    assert re.search(r"worktree = \.\./\.\./\.\./sub", config)  # relative: broken in a copy
    return portfolio


@pytest.mark.parametrize("kept_in", ["config", "config.worktree", "an included file"])
@pytest.mark.parametrize("by_name", [False, True])
def test_a_submodule_is_copied_with_its_own_work_tree(tmp_path, kept_in, by_name):
    """A submodule's gitdir has a relative core.worktree (in config.worktree once sparse
    checkout was used), which leads nowhere from the copy: it is dropped before git reads the
    copy, and the client's own submodule is left as it was. git ignores one in an included
    file."""
    eng = _init(tmp_path)
    portfolio = _superproject(tmp_path)
    gitdir = portfolio / ".git" / "modules" / "sub"
    if kept_in == "an included file":
        _git(portfolio, "config", "--file", str(gitdir / "extra"), "core.worktree",
             "../../../sub")
        _git(portfolio, "config", "--file", str(gitdir / "config"), "include.path", "extra")
    if kept_in == "config.worktree":
        _git(portfolio / "sub", "config", "extensions.worktreeConfig", "true")
        _git(portfolio / "sub", "config", "--worktree", "core.worktree", "../../../sub")
    if kept_in != "config":
        _git(portfolio, "config", "--file", str(gitdir / "config"), "--unset", "core.worktree")
    before = {n: (gitdir / n).read_bytes() for n in ("config", "config.worktree")
              if (gitdir / n).exists()}
    where = (["sub", "--repo", str(portfolio / "sub")] if by_name
             else ["--from-dir", str(portfolio)])
    r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert Engagement.load(eng).tool_names() == ["sub"]
    copy = eng / "tools" / "sub" / "source"
    assert _meta(eng, "sub")["origin_kind"] == "repo"
    assert _meta(eng, "sub")["commit"] == _out(portfolio / "sub", "rev-parse", "HEAD")
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()
    assert Path(_out(copy, "rev-parse", "--absolute-git-dir")) == copy.resolve() / ".git"
    assert _out(copy, "status", "--porcelain") == ""
    assert {n: (gitdir / n).read_bytes() for n in before} == before


def _names_the_sibling(child: Path, sibling: Path) -> None:
    (child / ".git").write_text(f"gitdir: {sibling / '.git'}\n", encoding="utf-8")


def _commondir_of_the_sibling(child: Path, sibling: Path) -> None:
    (child / ".git").mkdir()
    (child / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (child / ".git" / "commondir").write_text(f"{sibling / '.git'}\n", encoding="utf-8")


def _objects_linked_to_the_sibling(child: Path, sibling: Path) -> None:
    _git(child, "init", "-q", "-b", "main")
    (child / ".git" / "objects").rename(child / "old-objects")
    (child / ".git" / "objects").symlink_to(sibling / ".git" / "objects",
                                            target_is_directory=True)


def _config_linked_to_the_sibling(child: Path, sibling: Path) -> None:
    _git(child, "init", "-q", "-b", "main")
    (child / ".git" / "config").unlink()
    (child / ".git" / "config").symlink_to(sibling / ".git" / "config")


@pytest.mark.parametrize("make", [_names_the_sibling, _commondir_of_the_sibling,
                                  _objects_linked_to_the_sibling, _config_linked_to_the_sibling])
def test_from_dir_refuses_a_copy_that_would_read_a_live_sibling(tmp_path, monkeypatch, make):
    """A plain folder that grows a `.git` leading to a sibling between the plan and the copy:
    the copy would read the client's live repository in place, so it is refused. Only
    alternates may lead to a sibling (test_from_dir_recheck_keeps_what_the_plan_allows)."""
    import unvarnish.cli as cli

    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    good = _repo(portfolio / "good")
    _git(good, "config", "core.worktree", str(good))
    _plain_folder(portfolio / "sneaky")
    config = (good / ".git" / "config").read_bytes()
    real_plan = cli.plan_from_dir

    def plan_then_grow(*a, **k):
        plans = real_plan(*a, **k)
        make(portfolio / "sneaky", good)
        return plans

    monkeypatch.setattr(cli, "plan_from_dir", plan_then_grow)
    r = runner.invoke(app, ["add", "--from-dir", str(portfolio), "-e", str(eng)],
                      env={"COLUMNS": "300"})
    assert r.exit_code == 1, r.output
    assert re.search(r"error: sneaky: its \.git leads into a live repository in the folder given"
                     r".*--link", r.output)
    assert Engagement.load(eng).tool_names() == ["good"]
    assert not (eng / "tools" / "sneaky").exists()
    assert (good / ".git" / "config").read_bytes() == config


@pytest.mark.parametrize("from_dir", [False, True])
def test_a_copy_never_writes_through_a_linked_config(tmp_path, from_dir):
    """`.git/config` can be a symlink to a live repository's (git-new-workdir makes them):
    dropping core.worktree from the copy must not edit the file it leads to."""
    eng = _init(tmp_path)
    portfolio = tmp_path / "portfolio"
    good = _repo(portfolio / "good")
    child = _repo(portfolio / "workdir")
    _git(good, "config", "core.worktree", str(good))
    config = (good / ".git" / "config").read_bytes()
    (child / ".git" / "config").unlink()
    (child / ".git" / "config").symlink_to(good / ".git" / "config")
    where = (["--from-dir", str(portfolio)] if from_dir
             else ["workdir", "--repo", str(child)])
    r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "300"})
    assert (good / ".git" / "config").read_bytes() == config
    if from_dir:
        assert r.exit_code == 1, r.output
        assert "workdir" not in Engagement.load(eng).tool_names()
    else:
        assert r.exit_code == 0, r.output
        copy = eng / "tools" / "workdir" / "source"
        assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()


@pytest.mark.parametrize("from_dir", [False, True])
def test_a_git_directory_swapped_for_a_link_during_the_copy_is_not_written(
        tmp_path, monkeypatch, from_dir):
    """A `.git` directory swapped for a symlink just before it is copied leaves a link to a live
    repository in the copy: dropping core.worktree runs before the copy is checked, so it must
    not write through that link."""
    import unvarnish.phases.ingest as ingest

    eng = _init(tmp_path)
    other = _repo(tmp_path / "other")
    _git(other, "config", "core.worktree", str(other))
    config = (other / ".git" / "config").read_bytes()
    child = _repo(tmp_path / "portfolio" / "sneaky")
    real = ingest.shutil.copytree

    def swap_then_copy(src, dst, *args, **kwargs):
        if Path(src) == child and not (child / ".git").is_symlink():
            (child / ".git").rename(tmp_path / "old-git")
            (child / ".git").symlink_to(other / ".git", target_is_directory=True)
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(ingest.shutil, "copytree", swap_then_copy)
    where = (["--from-dir", str(child.parent)] if from_dir
             else ["sneaky", "--repo", str(child)])
    r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "300"})
    assert (child / ".git").is_symlink()
    assert (other / ".git" / "config").read_bytes() == config
    if from_dir:
        assert r.exit_code == 1, r.output
        assert "error: sneaky: its copy failed the check again: its .git points" in r.output
        assert Engagement.load(eng).tool_names() == []


def test_from_dir_drops_the_work_tree_from_a_config_linked_inside_the_copy(tmp_path):
    """A `.git/config` that links to another file of the same repository passes the copy's
    check, so its core.worktree must go too, or later phases read the client's live files."""
    eng = _init(tmp_path)
    child = _repo(tmp_path / "portfolio" / "tool")
    _git(child, "config", "core.worktree", str(child))
    (child / ".git" / "config").rename(child / ".git" / "config.shared")
    (child / ".git" / "config").symlink_to("config.shared")
    r = runner.invoke(app, ["add", "--from-dir", str(child.parent), "-e", str(eng)],
                      env={"COLUMNS": "300"})
    assert r.exit_code == 0, r.output
    copy = eng / "tools" / "tool" / "source"
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()
    assert _out(child, "config", "core.worktree") == str(child)


@pytest.mark.parametrize("name", ["config", "config.worktree"])
@pytest.mark.parametrize("by_name", [False, True])
def test_a_stale_config_lock_does_not_keep_the_work_tree_in_the_copy(tmp_path, name, by_name):
    """A lock an interrupted git left beside the config made git refuse to edit the copy's, and
    the add went on: the copy kept the client's own folder as its work tree (UNVAR-251)."""
    eng = _init(tmp_path)
    child = _repo(tmp_path / "portfolio" / "tool")
    if name == "config.worktree":
        _git(child, "config", "extensions.worktreeConfig", "true")
        _git(child, "config", "--worktree", "core.worktree", str(child))
    else:
        _git(child, "config", "core.worktree", str(child))
    (child / ".git" / f"{name}.lock").write_text("", encoding="utf-8")
    before = _files(child)
    where = (["tool", "--repo", str(child)] if by_name else ["--from-dir", str(child.parent)])
    r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "300"})
    assert r.exit_code == 0, r.output
    copy = eng / "tools" / "tool" / "source"
    assert str(child) not in (copy / ".git" / name).read_text(encoding="utf-8")
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()
    assert _files(child) == before


@pytest.mark.parametrize("by_name", [False, True])
def test_a_config_git_cannot_edit_refuses_the_copy(tmp_path, by_name):
    """Any other reason git could not drop the setting ends the add, naming it: here a lock
    that is a folder, which is not a lock git left, so it is not removed."""
    eng = _init(tmp_path)
    child = _repo(tmp_path / "portfolio" / "tool")
    _git(child, "config", "core.worktree", str(child))
    (child / ".git" / "config.lock").mkdir()
    before = _files(child)
    where = (["tool", "--repo", str(child)] if by_name else ["--from-dir", str(child.parent)])
    r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "300"})
    assert r.exit_code != 0
    assert r.exception is None or isinstance(r.exception, SystemExit)
    assert re.search(r"error: .*core\.worktree.*config\.lock", r.output)
    assert Engagement.load(eng).tool_names() == []
    assert not (eng / "tools" / "tool").exists()
    assert _files(child) == before


@pytest.mark.parametrize("by_name", [False, True])
def test_a_common_directory_in_the_copy_loses_its_work_tree_too(tmp_path, by_name):
    """`.git/commondir` can name a directory of the same repository, and with worktreeConfig on
    git honours a core.worktree in that directory's config, not in `.git/config` (UNVAR-251)."""
    eng = _init(tmp_path)
    child = _repo(tmp_path / "portfolio" / "tool")
    _git(child, "config", "extensions.worktreeConfig", "true")
    _git(child, "config", "core.worktree", str(child))
    common = child / ".git" / "shared"
    common.mkdir()
    for name in ("config", "objects", "refs"):
        (child / ".git" / name).rename(common / name)
    (child / ".git" / "commondir").write_text("shared\n", encoding="utf-8")
    (common / "config.lock").write_text("", encoding="utf-8")
    before = _files(child)
    where = (["tool", "--repo", str(child)] if by_name else ["--from-dir", str(child.parent)])
    r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "300"})
    assert r.exit_code == 0, r.output
    copy = eng / "tools" / "tool" / "source"
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()
    assert _files(child) == before


@pytest.mark.parametrize("by_name", [False, True])
def test_a_read_only_git_directory_is_added_without_its_work_tree(tmp_path, by_name):
    """A read-only client folder is copied read-only, where git can't write the lock it edits a
    config through; the copy is made writable, the client's folder is not (UNVAR-251)."""
    eng = _init(tmp_path)
    child = _repo(tmp_path / "portfolio" / "tool")
    _git(child, "config", "core.worktree", str(child))
    (child / ".git" / "config.lock").write_text("", encoding="utf-8")
    (child / ".git").chmod(0o555)
    where = (["tool", "--repo", str(child)] if by_name else ["--from-dir", str(child.parent)])
    try:
        r = runner.invoke(app, ["add", *where, "-e", str(eng)], env={"COLUMNS": "300"})
        assert (child / ".git").stat().st_mode & 0o777 == 0o555
    finally:
        (child / ".git").chmod(0o755)
    assert r.exit_code == 0, r.output
    copy = eng / "tools" / "tool" / "source"
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()


# --- `add --files` on a folder that came with a `.git` (UNVAR-259) ------------------------------

def _add_files(tmp_path: Path, folder: Path):
    eng = _init(tmp_path)
    before = _files(folder)
    r = runner.invoke(app, ["add", "tool", "--files", str(folder), "-e", str(eng)],
                      env={"COLUMNS": "300"})
    assert _files(folder) == before  # the client's folder, file by file
    return r, eng / "tools" / "tool" / "source"


@pytest.mark.parametrize("name", ["config", "config.worktree"])
@pytest.mark.parametrize("lock", [False, True])
def test_a_files_copy_with_a_git_folder_reads_itself(tmp_path, name, lock):
    """The copy kept core.worktree, so `git ls-files` and the rest read the client's own
    folder; a lock left beside the config must not keep it there either."""
    child = _repo(tmp_path / "client" / "tool")
    if name == "config.worktree":
        _git(child, "config", "extensions.worktreeConfig", "true")
        _git(child, "config", "--worktree", "core.worktree", str(child))
    else:
        _git(child, "config", "core.worktree", str(child))
    if lock:
        (child / ".git" / f"{name}.lock").write_text("", encoding="utf-8")
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code == 0, r.output
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()
    assert str(child) not in (copy / ".git" / name).read_text(encoding="utf-8")


def test_a_files_copy_git_cannot_be_kept_from_the_original_is_refused(tmp_path):
    child = _repo(tmp_path / "client" / "tool")
    _git(child, "config", "core.worktree", str(child))
    (child / ".git" / "config.lock").mkdir()
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code != 0 and isinstance(r.exception, SystemExit)
    assert re.search(r"error: .*core\.worktree.*config\.lock", r.output)
    assert not copy.exists()


@pytest.mark.parametrize("pointer", ["worktree", "symlink", "submodule"])
def test_a_files_folder_whose_git_is_elsewhere_is_refused_not_read_in_place(tmp_path, pointer):
    """A linked worktree's `.git` file, a symlinked `.git`: the copy's git would be the
    client's own, HEAD, index and all."""
    main = _repo(tmp_path / "client" / "main")
    child = tmp_path / "client" / "tool"
    if pointer == "worktree":
        _git(main, "worktree", "add", "-q", str(child), "-b", "side")
    elif pointer == "symlink":
        child.mkdir()
        (child / "a.py").write_text("x = 1\n", encoding="utf-8")
        (child / ".git").symlink_to(main / ".git")
    else:  # an old submodule's: an absolute path, and a core.worktree in the directory it names
        child.mkdir()
        (child / "a.py").write_text("x = 1\n", encoding="utf-8")
        _git(main, "config", "core.worktree", str(child))
        (child / ".git").write_text(f"gitdir: {main / '.git'}\n", encoding="utf-8")
    before = _files(main)
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code != 0 and isinstance(r.exception, SystemExit)
    assert "leads to a git directory outside the folder" in r.output and "--repo" in r.output
    assert not copy.exists()
    assert _files(main) == before


def test_a_files_folder_with_a_git_file_that_leads_nowhere_is_copied(tmp_path):
    """A submodule's folder handed over alone: there is no repository to read, and `--files` is
    how it is added."""
    child = tmp_path / "client" / "tool"
    child.mkdir(parents=True)
    (child / "a.py").write_text("x = 1\n", encoding="utf-8")
    (child / ".git").write_text("gitdir: ../.git/modules/tool\n", encoding="utf-8")
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code == 0, r.output
    assert _files(copy) == _files(child)


def test_a_files_copy_whose_git_file_names_a_folder_in_it_reads_itself(tmp_path):
    child = _repo(tmp_path / "client" / "tool")
    (child / ".git").rename(child / "gitdata")
    (child / ".git").write_text("gitdir: gitdata\n", encoding="utf-8")
    _git(child, "config", "core.worktree", str(child))
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code == 0, r.output
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()


@pytest.mark.parametrize("form", ["commondir", "nul", "carriage return"])
def test_a_files_copy_git_would_read_elsewhere_is_refused_in_any_form(tmp_path, form):
    """git takes these where a plain reading of the `.git` file does not: git itself is asked
    what the copy reads."""
    main = _repo(tmp_path / "client" / ("ma\rin" if form == "carriage return" else "main"))
    child = tmp_path / "client" / "tool"
    child.mkdir()
    (child / "a.py").write_text("x = 1\n", encoding="utf-8")
    if form == "commondir":
        (child / ".git").mkdir()
        (child / ".git" / "HEAD").write_bytes((main / ".git" / "HEAD").read_bytes())
        (child / ".git" / "commondir").write_text(f"{main / '.git'}\n", encoding="utf-8")
        _git(main, "config", "extensions.worktreeConfig", "true")
        _git(main, "config", "core.worktree", str(main))
    else:
        end = b"\0x\n" if form == "nul" else b"\n"
        (child / ".git").write_bytes(b"gitdir: " + str(main / ".git").encode() + end)
    assert _out(child, "rev-parse", "HEAD") == _out(main, "rev-parse", "HEAD")
    before = _files(main)
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code != 0 and isinstance(r.exception, SystemExit)
    assert "git reads its copy from a folder or git directory outside the copy" in r.output
    assert not copy.exists()
    assert _files(main) == before


def test_a_files_folder_with_a_lock_git_cannot_remove_but_no_work_tree_is_added(tmp_path):
    child = _repo(tmp_path / "client" / "tool")
    (child / ".git" / "config.lock").mkdir()
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code == 0, r.output
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()


@pytest.mark.parametrize("pointer", ["gitdir: \n", "gitdir: src\n"])
def test_a_files_folder_keeps_a_config_that_is_not_gits(tmp_path, pointer):
    child = tmp_path / "client" / "tool"
    (child / "src").mkdir(parents=True)
    for folder in (child, child / "src"):
        (folder / "config").write_text("[core]\n\tworktree = x\n", encoding="utf-8")
    (child / ".git").write_text(pointer, encoding="utf-8")
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code == 0, r.output
    assert _files(copy) == _files(child)


@pytest.mark.parametrize("git", [None, "broken"])
def test_a_files_folder_git_cannot_read_is_copied_as_it_is(tmp_path, git):
    child = tmp_path / "client" / "tool"
    (child / "docs").mkdir(parents=True)
    (child / "a.py").write_text("x = 1\n", encoding="utf-8")
    (child / "docs" / "b.md").write_text("# b\n", encoding="utf-8")
    (child / "link").symlink_to("a.py")
    if git:
        _unreadable_repo(child)
    r, copy = _add_files(tmp_path, child)
    assert r.exit_code == 0, r.output
    assert _files(copy) == _files(child)
    assert (copy / "link").is_symlink()
    assert (copy / "a.py").stat().st_mtime == (child / "a.py").stat().st_mtime


def _files(root: Path) -> dict[str, bytes | None]:
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*")}


def _unreadable_repo(folder: Path) -> None:
    (folder / ".git" / "objects").mkdir(parents=True)
    (folder / ".git" / "refs").mkdir()
    (folder / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (folder / ".git" / "config").write_text("not a config\n", encoding="utf-8")


@pytest.mark.parametrize("around", ["engagement", "temporary folder"])
def test_repo_is_added_inside_a_repository_git_cannot_read(tmp_path, monkeypatch, around):
    """Dropping core.worktree reads no repository: one around the engagement folder or the
    temporary folder that git refuses (a bad config, another owner's) must not fail the add."""
    eng = _init(tmp_path)
    tool = _repo(tmp_path / "tool")
    _git(tool, "config", "core.worktree", str(tool))
    if around == "engagement":
        _unreadable_repo(tmp_path)
    else:
        temp = tmp_path / "outer" / "tmp"
        temp.mkdir(parents=True)
        _unreadable_repo(tmp_path / "outer")
        monkeypatch.setattr(tempfile, "tempdir", str(temp))
    gitcmd._empty_hooks_dir.cache_clear()
    try:
        r = runner.invoke(app, ["add", "tool", "--repo", str(tool), "-e", str(eng)],
                          env={"COLUMNS": "300"})
    finally:
        gitcmd._empty_hooks_dir.cache_clear()
    assert r.exit_code == 0, r.output
    # The setting is gone too, so git did run there (UNVAR-251): without its ceiling it stops at
    # the repository around the temporary folder, and the copy would read the client's files.
    copy = eng / "tools" / "tool" / "source"
    assert Path(_out(copy, "rev-parse", "--show-toplevel")) == copy.resolve()
