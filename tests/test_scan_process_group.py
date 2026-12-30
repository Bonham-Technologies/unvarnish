"""A scan that runs out of time or is interrupted ends with every process it started
(UNVAR-260). The stand-in scan starts a child that keeps its output open, as Opengrep 1.x starts
its scan."""

from __future__ import annotations

import _thread
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.test_sast import _engagement, runner
from unvarnish.artifacts import read_artifact
from unvarnish.cli import app
from unvarnish.model.budget import RunInterrupted
from unvarnish.model.limit import allow_new_calls, stop_new_calls
from unvarnish.scanners import opengrep
from unvarnish.scanners.opengrep import INTERFILE_FLAG, run_bundled
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.util.process import run_group

SOON = 20  # seconds: far below the 120 the stand-in takes, and slack for a busy machine
PARENT = (
    "import os, subprocess, sys, time\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
    "with open({pids!r} + '.part', 'w', encoding='utf-8') as fh:\n"
    "    fh.write(f'{{os.getpid()}} {{child.pid}}')\n"
    "os.replace({pids!r} + '.part', {pids!r})\n"
    "time.sleep(120)\n"
)


def _slow(pids: Path) -> list[str]:
    return [sys.executable, "-c", PARENT.format(pids=str(pids))]


def _gone(pid: int) -> bool:
    """No longer running: gone, or dead and not yet collected by its new parent."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True,
                           text=True, check=False).stdout.strip()
    return not state or state.startswith("Z")


def _wait(condition: Callable[[], bool], seconds: float = SOON) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return condition()


def _all_gone(pids: Path) -> bool:
    started = [int(p) for p in pids.read_text(encoding="utf-8").split()]
    assert len(started) == 2
    return _wait(lambda: all(_gone(p) for p in started), 5)


@pytest.fixture
def slow_opengrep(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An `opengrep` on PATH that starts a child and never finishes. The path returned holds
    both process ids once they run."""
    monkeypatch.delenv(opengrep.DISABLE_ENV, raising=False)
    opengrep._version_of.cache_clear()
    pids, bindir = tmp_path / "pids", tmp_path / "slowbin"
    bindir.mkdir()
    script = bindir / "opengrep"
    script.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "if sys.argv[1:] == ['--version']:\n    print('2.2.0')\n    sys.exit()\n"
        f"with open({str(tmp_path / 'calls')!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
        + PARENT.format(pids=str(pids)), encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    return pids


def test_a_finished_command_is_reported_as_subprocess_run_does():
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    done = run_group([sys.executable, "-c", code], timeout=60)
    assert (done.returncode, done.stdout, done.stderr) == (3, b"out\n", b"err\n")


def test_output_larger_than_a_pipe_arrives_whole_over_several_waits():
    code = ("import sys, time\n"
            "for _ in range(4):\n"
            "    sys.stdout.write('x' * 300_000)\n    sys.stdout.flush()\n    time.sleep(0.3)\n")
    assert len(run_group([sys.executable, "-c", code], timeout=60).stdout) == 1_200_000


def test_the_command_has_a_process_group_of_its_own():
    code = "import os; print(os.getpgid(0) == os.getpid())"
    assert run_group([sys.executable, "-c", code], timeout=60).stdout == b"True\n"


def test_the_limit_ends_the_command_and_its_children(tmp_path):
    began = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        run_group(_slow(tmp_path / "pids"), timeout=5)
    assert time.monotonic() - began < 5 + SOON
    assert caught.value.timeout == 5  # the limit, not one short wait of it
    assert _all_gone(tmp_path / "pids")


def test_a_child_left_holding_the_output_ends_at_the_limit_too(tmp_path):
    """The command itself is done; its child still has the output open."""
    pids = tmp_path / "pids"
    code = PARENT.format(pids=str(pids)).replace("time.sleep(120)\n", "")
    assert "time.sleep(120)'" in code  # only the command's own wait is gone
    with pytest.raises(subprocess.TimeoutExpired):
        run_group([sys.executable, "-c", code], timeout=5)
    assert _all_gone(pids)


def test_a_child_that_left_the_group_does_not_hold_the_call(tmp_path):
    pids = tmp_path / "pids"
    code = PARENT.format(pids=str(pids)).replace("time.sleep(120)'])",
                                                 "time.sleep(60)'], start_new_session=True)")
    began = time.monotonic()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            run_group([sys.executable, "-c", code], timeout=5)
        assert time.monotonic() - began < 5 + SOON
    finally:
        os.kill(int(pids.read_text(encoding="utf-8").split()[1]), 9)


def test_a_check_that_raises_ends_the_command_and_its_children(tmp_path):
    pids = tmp_path / "pids"

    def check() -> None:
        if pids.exists():
            raise RunInterrupted("interrupted")

    began = time.monotonic()
    with pytest.raises(RunInterrupted):
        run_group(_slow(pids), timeout=100, check=check)
    assert time.monotonic() - began < SOON
    assert _all_gone(pids)


def test_a_check_that_already_fails_starts_nothing(tmp_path):
    def check() -> None:
        raise RunInterrupted("interrupted")

    with pytest.raises(RunInterrupted):
        run_group([sys.executable, "-c", f"open({str(tmp_path / 'ran')!r}, 'w')"], timeout=60,
                  check=check)
    assert not (tmp_path / "ran").exists()


def test_a_scan_out_of_time_ends_opengrep_and_its_children(tmp_path, monkeypatch,
                                                           slow_opengrep):
    monkeypatch.setattr(opengrep, "INTERFILE_TIMEOUT", 5)
    monkeypatch.setattr(opengrep, "TIMEOUT", 5)
    began = time.monotonic()
    out = run_bundled(tmp_path)
    assert time.monotonic() - began < 10 + SOON
    assert out.note == "opengrep failed: not finished after 0 minutes"
    assert _all_gone(slow_opengrep)


@pytest.mark.parametrize("stop", [subprocess.TimeoutExpired("opengrep", 1),
                                  RunInterrupted("interrupted")])
def test_a_folder_that_cannot_be_removed_does_not_hide_why_the_scan_ended(
        tmp_path, monkeypatch, stop):
    """A process that is still dying can write to the folder while it is removed."""
    def run(command, **kwargs):
        raise stop

    rmtree = shutil.rmtree

    def busy(path, *args, onexc=None, **kwargs):
        if "unvarnish-opengrep-" not in str(path):  # pytest clears its own folders too
            return rmtree(path, *args, onexc=onexc, **kwargs)
        try:
            raise OSError(39, "Directory not empty", path)
        except OSError as exc:
            onexc(os.rmdir, path, exc)

    monkeypatch.delenv(opengrep.DISABLE_ENV, raising=False)
    monkeypatch.setattr(opengrep, "opengrep_version", lambda which: "1.27.1")
    monkeypatch.setattr(shutil, "rmtree", busy)
    monkeypatch.setattr(opengrep.tempfile, "tempdir", str(tmp_path))
    if isinstance(stop, RunInterrupted):
        with pytest.raises(RunInterrupted):
            run_bundled(tmp_path, which=lambda name: name, run=run)
    else:
        out = run_bundled(tmp_path, which=lambda name: name, run=run)
        assert out.note == "opengrep failed: not finished after 30 minutes"


def test_an_interrupted_scan_ends_at_once_and_is_not_tried_again(tmp_path, slow_opengrep):
    """Another thread runs the scan, as in `unvarnish run`."""
    raised: list[BaseException] = []

    def scan() -> None:
        try:
            run_bundled(tmp_path)
        except BaseException as exc:  # noqa: BLE001 - reported below
            raised.append(exc)

    worker = threading.Thread(target=scan)
    worker.start()
    try:
        assert _wait(slow_opengrep.exists)
        stop_new_calls()
        worker.join(SOON)
        assert not worker.is_alive()
    finally:
        allow_new_calls()
    assert [type(e) for e in raised] == [RunInterrupted]
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    assert len(calls) == 1 and INTERFILE_FLAG in calls[0]
    assert _all_gone(slow_opengrep)


def test_ctrl_c_during_a_scan_stops_the_run_and_the_next_run_scans_again(
        tmp_path, monkeypatch, slow_opengrep):
    eng = _engagement(tmp_path, {"bundled": True})
    for phase in ("inventory", "git"):
        assert runner.invoke(app, ["run", "--phase", phase, "-e", str(eng)]).exit_code == 0

    def press() -> None:
        if _wait(slow_opengrep.exists, 60):
            _thread.interrupt_main()

    presser = threading.Thread(target=press)
    presser.start()
    out = runner.invoke(app, ["run", "--phase", "scan", "-e", str(eng)])
    presser.join()
    assert out.exit_code == 130, out.output
    assert "interrupted; rerun" in out.output
    assert _all_gone(slow_opengrep)
    findings = eng / "tools" / "vuln" / "inventory" / "scanner-findings.json"
    assert not findings.exists()  # nothing half-scanned is kept as a finished scan

    monkeypatch.setenv(opengrep.DISABLE_ENV, "1")
    again = runner.invoke(app, ["run", "--phase", "scan", "-e", str(eng)])
    assert again.exit_code == 0, again.output
    assert json.loads(findings.read_text(encoding="utf-8"))
    assert read_artifact(findings, ScannerFindings).data.scanners_run
