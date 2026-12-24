"""An engagement folder the command cannot write or read (UNVAR-255).

In a container that is a read-only mount, a missing SELinux label or rootless Podman without
`--userns=keep-id`: every command that writes says so and exits 2, and the ones that only read
keep working. The refusals are simulated, since the suite may run as root, which no file mode
stops."""
from __future__ import annotations

import builtins
import errno
import io
import json
import os
import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import model_config
from tests.fake_llm import FakeLLM
from tests.test_cli_model_commands import GOOD_EXTRACTION
from unvarnish.cli import app
from unvarnish.config import EngagementConfig
from unvarnish.engagement import Engagement

runner = CliRunner()
HINTS = ("read-only mount (`:ro`)", "SELinux label", "`:Z`", "`--userns=keep-id`")
REFUSALS = [errno.EACCES, errno.EROFS]


@pytest.fixture(autouse=True)
def in_a_container(monkeypatch):
    monkeypatch.setenv("UNVARNISH_IN_DOCKER", "1")


def _engagement(tmp_path: Path, fake: FakeLLM | None = None) -> Path:
    eng = Engagement.create(tmp_path / "e", client="Acme")
    if fake is not None:
        eng.config = EngagementConfig.model_validate(
            {**eng.config.model_dump(), **model_config(fake)})
        eng.save_config()
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert _invoke(eng.root, "add", "t", "--files", str(src)).exit_code == 0
    return eng.root


def _invoke(root: Path, *args: str):
    return runner.invoke(app, [*args, "-e", str(root)])


def _refuse_writes(monkeypatch, root: Path, code: int) -> list[str]:
    """Every way the package writes a file raises `code` under `root`; returns what was tried."""
    tried: list[str] = []

    def under(path) -> bool:
        return isinstance(path, str | os.PathLike) and Path(path).is_relative_to(root)

    def refuse(path):
        tried.append(str(path))
        raise OSError(code, os.strerror(code), str(path))

    real_os_open, real_open = os.open, io.open

    def os_open(path, flags, *args, **kwargs):
        if under(path) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            refuse(path)
        return real_os_open(path, flags, *args, **kwargs)

    def open_(file, mode="r", *args, **kwargs):
        if under(file) and set(mode) & set("wax+"):
            refuse(file)
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", os_open)
    monkeypatch.setattr(io, "open", open_)
    monkeypatch.setattr(builtins, "open", open_)
    for name in ("mkdir", "unlink", "remove", "rename", "replace", "rmdir", "utime"):
        real = getattr(os, name)

        def change(path, *args, _real=real, _name=name, **kwargs):
            if under(path) and not (_name == "mkdir" and os.path.isdir(path)):
                refuse(path)
            return _real(path, *args, **kwargs)

        monkeypatch.setattr(os, name, change)
    return tried


def _refuse_reads(monkeypatch, root: Path) -> None:
    """What SELinux does to an unlabelled mount: nothing inside the folder can even be statted."""
    real = os.stat

    def stat(path, *args, **kwargs):
        if isinstance(path, str | os.PathLike) and root in Path(path).parents:
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)


def _assert_hint(r, code: int, root: Path) -> None:
    assert r.exit_code == 2, r.output
    assert isinstance(r.exception, SystemExit), r.exception
    assert "Traceback" not in r.output
    assert os.strerror(code) in r.stderr and str(root) in r.stderr
    for hint in HINTS:
        assert hint in r.stderr, (hint, r.stderr)


WRITES = [
    ("add", "u", "--files", "SRC"),
    ("add", "--from-dir", "SRC"),
    ("add-results", "t", "SRC/r.sarif"),
    ("add-results", "t", "--remove", "r.sarif"),
    ("run",),
    ("run", "--no-model"),
    ("compare",),
    ("export", "--format", "html"),
    ("ask", "What is this?"),
    ("cache", "clear", "--yes"),
]


@pytest.mark.parametrize("code", REFUSALS, ids=errno.errorcode.get)
@pytest.mark.parametrize("args", WRITES, ids=" ".join)
def test_a_command_that_writes_names_the_mount(tmp_path, monkeypatch, args, code):
    root = _engagement(tmp_path)
    tried = _refuse_writes(monkeypatch, root, code)
    r = _invoke(root, *(a.replace("SRC", str(tmp_path / "src")) for a in args))
    _assert_hint(r, code, root)
    assert len(tried) == 1, tried  # refused before any other work


@pytest.mark.parametrize("code", REFUSALS, ids=errno.errorcode.get)
@pytest.mark.parametrize("exists", [True, False])
def test_init_in_an_unwritable_folder_names_the_mount(tmp_path, monkeypatch, code, exists):
    root = tmp_path / "e"
    if exists:
        root.mkdir()
    _refuse_writes(monkeypatch, tmp_path, code)
    r = runner.invoke(app, ["init", str(root)])
    _assert_hint(r, code, root)


@pytest.mark.parametrize("args", [
    ("run", "--dry-run"), ("run", "--dry-run", "--json"), ("status",), ("cost",),
    ("cost", "--json"), ("scanners", "list"), ("config", "check"),
    ("config", "check", "--no-probe"), ("add-results", "t", "--list")], ids=" ".join)
def test_a_command_that_only_reads_works_on_a_read_only_engagement(tmp_path, monkeypatch, args):
    root = _engagement(tmp_path)
    _refuse_writes(monkeypatch, root, errno.EROFS)
    r = _invoke(root, *args)
    assert r.exit_code == 0, r.output
    assert "keep-id" not in r.output


def test_doctor_works_on_a_read_only_engagement(tmp_path, monkeypatch):
    root = _engagement(tmp_path)
    tried = _refuse_writes(monkeypatch, root, errno.EROFS)
    r = _invoke(root, "doctor", "--json")
    assert r.exit_code in (0, 1), r.output  # 1: a tool or data set this machine lacks
    assert json.loads(r.stdout)["engagement"] == str(root) and not tried


@pytest.mark.parametrize("args", [("run",), ("run", "--dry-run"), ("status",), ("cost",),
                                  ("doctor",), ("scanners", "list"), ("config", "check")],
                         ids=" ".join)
def test_a_folder_that_cannot_be_read_names_the_mount(tmp_path, monkeypatch, args):
    root = _engagement(tmp_path)
    _refuse_reads(monkeypatch, root)
    _assert_hint(_invoke(root, *args), errno.EACCES, root)


def test_init_and_doctor_in_a_folder_that_cannot_be_read_name_the_mount(tmp_path, monkeypatch):
    root = _engagement(tmp_path)
    monkeypatch.chdir(root)  # as in the image, whose working directory is the mount
    _refuse_reads(monkeypatch, root)
    _assert_hint(runner.invoke(app, ["init", str(root)]), errno.EACCES, root)
    _assert_hint(runner.invoke(app, ["doctor"]), errno.EACCES, root)


def test_a_config_file_that_cannot_be_opened_names_the_mount(tmp_path, monkeypatch):
    root = _engagement(tmp_path)
    real = io.open

    def open_(file, *args, **kwargs):
        if str(file).endswith("engagement.yaml"):
            raise PermissionError(errno.EACCES, "Permission denied", str(file))
        return real(file, *args, **kwargs)

    monkeypatch.setattr(io, "open", open_)
    r = _invoke(root, "status")
    assert r.exit_code == 2, r.output
    assert "engagement.yaml: cannot be read (Permission denied)" in r.stderr
    for hint in HINTS:
        assert hint in r.stderr, (hint, r.stderr)


@pytest.mark.parametrize("args", [("run",), ("status",)])
def test_outside_a_container_the_message_is_the_folder_and_the_reason(tmp_path, monkeypatch,
                                                                      args):
    root = _engagement(tmp_path)
    monkeypatch.delenv("UNVARNISH_IN_DOCKER")
    if args == ("run",):
        _refuse_writes(monkeypatch, root, errno.EACCES)
    else:
        _refuse_reads(monkeypatch, root)
    r = _invoke(root, *args)
    assert r.exit_code == 2 and str(root) in r.stderr and "Permission denied" in r.stderr
    assert "Traceback" not in r.output
    for word in ("mount", "SELinux", "keep-id"):
        assert word not in r.output, r.output


def test_outside_a_container_an_unreadable_config_file_is_one_line(tmp_path, monkeypatch):
    root = _engagement(tmp_path)
    monkeypatch.delenv("UNVARNISH_IN_DOCKER")
    real = io.open

    def open_(file, *args, **kwargs):
        if str(file).endswith("engagement.yaml"):
            raise PermissionError(errno.EACCES, "Permission denied", str(file))
        return real(file, *args, **kwargs)

    monkeypatch.setattr(io, "open", open_)
    r = _invoke(root, "status")
    assert r.exit_code == 2 and r.stderr.count("error:") == 1, r.stderr


def test_export_needs_only_the_exports_folder(tmp_path, monkeypatch):
    # e.g. the engagement mounted `:ro` with a writable folder mounted over exports/
    root = _engagement(tmp_path)
    assert _invoke(root, "run", "--no-model").exit_code in (0, 1)
    real = tempfile.NamedTemporaryFile

    def temporary(*args, **kwargs):
        if Path(kwargs["dir"]) == root:
            raise OSError(errno.EROFS, os.strerror(errno.EROFS), str(root))
        return real(*args, **kwargs)

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", temporary)
    r = _invoke(root, "export", "--format", "csv")
    assert r.exit_code == 0, r.output
    assert list((root / "exports").glob("*.csv"))
    assert not list((root / "exports").glob(".unvarnish-write-check-*"))


def test_a_mount_that_cannot_be_statted_is_not_called_unmounted(tmp_path, monkeypatch):
    root = _engagement(tmp_path)
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if str(path) == "/engagement":
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    assert "is not mounted" not in _invoke(root, "status").output


def test_a_full_disk_is_not_blamed_on_the_mount(tmp_path, monkeypatch):
    root = _engagement(tmp_path)
    _refuse_writes(monkeypatch, root, errno.ENOSPC)
    r = _invoke(root, "run")
    assert r.exit_code == 2 and os.strerror(errno.ENOSPC) in r.stderr
    assert "keep-id" not in r.output


def test_the_write_check_leaves_nothing_behind(tmp_path):
    root = _engagement(tmp_path)
    before = sorted(root.iterdir())
    assert _invoke(root, "cache", "clear", "--yes").exit_code == 0
    assert sorted(root.iterdir()) == before


@pytest.mark.parametrize("code", REFUSALS, ids=errno.errorcode.get)
def test_config_check_warns_when_its_tokens_cannot_be_recorded(tmp_path, monkeypatch, code,
                                                               fake_llm: FakeLLM):
    root = _engagement(tmp_path, fake_llm)
    fake_llm.script(GOOD_EXTRACTION)
    _refuse_writes(monkeypatch, root, code)
    r = _invoke(root, "config", "check")
    assert r.exit_code == 0, r.output  # the model works: only the ledger entry is lost
    assert len(fake_llm.requests) == 1
    assert "warning:" in r.stderr and "cost.json" in r.stderr
    assert os.strerror(code) in r.stderr and "Traceback" not in r.output


def test_the_model_selftest_is_refused_before_it_spends_tokens(tmp_path, monkeypatch,
                                                               fake_llm: FakeLLM):
    root = _engagement(tmp_path, fake_llm)
    _refuse_writes(monkeypatch, root, errno.EROFS)
    r = _invoke(root, "model", "selftest", "--json")
    _assert_hint(r, errno.EROFS, root)
    assert json.loads(r.stdout)["verdict"] == "error"  # exit 2 alone would read as unfit
    assert not fake_llm.requests
