"""scripts/smoke.sh's opt-in live Message Batches check (UNVAR-159).

The live check itself spends money and never runs here: these tests cover its skip path,
with a fake `uv` first on PATH so that nothing real could run even by mistake, and the
result check it ends with, against batched runs made with the stub backend."""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.stub_backend import BatchStubBackend, StubBackend
from tests.test_batch import REPLIES, _cached, _upstream
from unvarnish.phases.base import PhaseStatus
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.verify import VerifyPhase

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "scripts" / "smoke.sh"
CHECKER = ROOT / "scripts" / "check_batch_smoke.py"
FAKE_KEY = "sk-ant-fake-UNVAR159-never-printed"
SKIPPED = "live batch smoke skipped"

FAKE_UV = """#!/usr/bin/env bash
# Records each call; `uv run unvarnish init <dir>` makes the directory, as the real one does.
echo "$*" >> "$UV_LOG"
if [ "${1:-}" = run ] && [ "${2:-}" = unvarnish ] && [ "${3:-}" = init ]; then
  mkdir -p "$4"
fi
exit 0
"""


def _smoke(tmp_path: Path, *args: str, **env: str) -> tuple[subprocess.CompletedProcess, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    uv = bin_dir / "uv"
    uv.write_text(FAKE_UV, encoding="utf-8")
    uv.chmod(0o755)
    log = tmp_path / "uv.log"
    base = {k: v for k, v in os.environ.items()
            if k not in ("ANTHROPIC_API_KEY", "UNVARNISH_LIVE_BATCH_SMOKE")}
    base.update(PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", UV_LOG=str(log),
                TMPDIR=str(tmp_path))
    proc = subprocess.run(["bash", str(SMOKE), *args], env={**base, **env},
                          capture_output=True, text=True, timeout=60)
    calls = log.read_text(encoding="utf-8") if log.exists() else ""
    return proc, calls


@pytest.mark.parametrize("env", [
    {},
    {"UNVARNISH_LIVE_BATCH_SMOKE": "1"},
    {"ANTHROPIC_API_KEY": FAKE_KEY},
    {"UNVARNISH_LIVE_BATCH_SMOKE": "0", "ANTHROPIC_API_KEY": FAKE_KEY},
    {"UNVARNISH_LIVE_BATCH_SMOKE": "1", "ANTHROPIC_API_KEY": ""},
], ids=["neither", "flag-only", "key-only", "flag-off", "empty-key"])
def test_batch_only_skips_without_both_the_flag_and_the_key(tmp_path, env):
    proc, calls = _smoke(tmp_path, "--batch-only", **env)
    assert proc.returncode == 0, proc.stderr
    assert SKIPPED in proc.stdout
    assert "UNVARNISH_LIVE_BATCH_SMOKE=1" in proc.stdout  # says how to turn it on
    assert calls == ""  # not one uv call: nothing ran, nothing was spent
    assert FAKE_KEY not in proc.stdout + proc.stderr


def test_the_full_smoke_ends_with_the_batch_check_skipped_by_default(tmp_path):
    proc, calls = _smoke(tmp_path, ANTHROPIC_API_KEY=FAKE_KEY)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.rstrip().splitlines()[-1].startswith(SKIPPED)
    assert "unvarnish run" in calls  # the ordinary smoke still ran (against the fake uv)
    assert "batch: true" not in "".join(
        p.read_text(encoding="utf-8") for p in tmp_path.rglob("engagement.yaml"))
    assert "check_batch_smoke" not in calls
    assert FAKE_KEY not in proc.stdout + proc.stderr


def test_an_unknown_argument_is_an_error(tmp_path):
    proc, calls = _smoke(tmp_path, "--batch")
    assert proc.returncode == 2 and "--batch-only" in proc.stderr
    assert calls == ""


def test_each_engagement_the_smoke_writes_loads(tmp_path):
    """Both engagement files the script writes over init's must load: init's own file holds
    every key, so appending a second `backends:` is a duplicate-key error."""
    from unvarnish.engagement import Engagement

    script = SMOKE.read_text(encoding="utf-8")
    assert 'cat >> "$E/engagement.yaml"' not in script
    assert 'cat >> "$B/engagement.yaml"' not in script
    blocks = re.findall(r"<<YAML\n(.*?)^YAML$", script, flags=re.S | re.M)
    assert len(blocks) == 2
    loaded = []
    for i, block in enumerate(blocks):
        root = tmp_path / f"e{i}"
        Engagement.create(root, client="x")
        (root / "engagement.yaml").write_text(block, encoding="utf-8")
        loaded.append(Engagement.load(root).config)
    batch = [c for c in loaded if c.backends["anthropic"].batch]
    assert len(batch) == 1 and batch[0].backends["anthropic"].api_key_env == "ANTHROPIC_API_KEY"
    assert batch[0].budget.max_tokens


# --- the result check the live run ends with ------------------------------------------------
def _checker():
    spec = importlib.util.spec_from_file_location("check_batch_smoke", CHECKER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _batched(ingested, tmp_path, stub) -> None:
    eng, tool = ingested
    ctx = _upstream(eng, tool)
    for phase in (VerifyPhase(backend=_cached(stub, tmp_path, "b")),
                  RenderPhase(backend=_cached(stub, tmp_path, "b"))):
        assert phase.run(ctx).status == PhaseStatus.ok


def test_check_passes_when_the_batches_answered_everything(ingested, tmp_path):
    eng, tool = ingested
    stub = BatchStubBackend(REPLIES)
    _batched(ingested, tmp_path, stub)
    assert stub.requests == [] and stub.count_batched("Verdict")
    assert _checker().problems(eng.root, tool) == []


def test_check_fails_when_a_request_falls_back_to_an_ordinary_call(ingested, tmp_path):
    eng, tool = ingested
    stub = BatchStubBackend(REPLIES, fail=lambda r: "expired" if r.schema_name == "prose"
                            else None)
    _batched(ingested, tmp_path, stub)
    found = _checker().problems(eng.root, tool)
    assert any("render" in p and "ordinary call" in p for p in found), found
    assert not any(p.startswith("verify") for p in found), found


def test_check_fails_when_a_verify_result_cannot_be_parsed(ingested, tmp_path):
    eng, tool = ingested
    stub = BatchStubBackend({**REPLIES, "Verdict": "this is not a verdict"})
    _batched(ingested, tmp_path, stub)
    found = _checker().problems(eng.root, tool)
    assert any(p.startswith("verify") and "ordinary call" in p for p in found), found
    assert any(p.startswith("verify") and "failures.json" in p for p in found), found


def test_check_fails_when_no_batch_ran(ingested, tmp_path):
    eng, tool = ingested
    _batched(ingested, tmp_path, StubBackend(REPLIES))  # batch mode off: ordinary calls
    found = _checker().problems(eng.root, tool)
    assert any(p.startswith("verify") and "no message batch" in p for p in found), found
    assert any(p.startswith("render") and "no message batch" in p for p in found), found


def test_check_command_exits_1_and_names_each_problem(ingested, tmp_path):
    eng, tool = ingested
    _batched(ingested, tmp_path, StubBackend(REPLIES))
    proc = subprocess.run([sys.executable, str(CHECKER), str(eng.root), tool],
                          capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert proc.returncode == 1
    assert proc.stderr.count("no message batch") == 2


def test_check_command_exits_0_on_a_clean_batched_run(ingested, tmp_path):
    eng, tool = ingested
    _batched(ingested, tmp_path, BatchStubBackend(REPLIES))
    proc = subprocess.run([sys.executable, str(CHECKER), str(eng.root), tool],
                          capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert proc.returncode == 0, proc.stderr
    assert "batch smoke passed" in proc.stdout
