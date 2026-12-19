"""Unattended one-repo review (UNVAR-228): `run --dry-run --json`, `cost --json`, the run
outcome in `.unvarnish/last-run.json`, the model and cap overrides from flags and the
environment, and `examples/one-repo.sh`. Model calls go to the stub backend."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.conftest import GIT_ENV
from tests.fake_llm import fill_schema
from tests.stub_backend import StubBackend
from unvarnish import cli
from unvarnish.artifacts import read_artifact, write_artifact
from unvarnish.cli import app
from unvarnish.config import ConfigError, parse_model_spec
from unvarnish.engagement import Engagement
from unvarnish.lock import EngagementLock
from unvarnish.model import registry
from unvarnish.model.budget import BudgetTracker, RunInterrupted, record_cost
from unvarnish.schemas.cost import CostEntry, RunOutcome, Usage

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "examples" / "one-repo.sh"
GOLDEN = Path(__file__).parent / "golden"
TABLE_ENV = {"COLUMNS": "200", "NO_COLOR": "1"}  # golden tables: no wrapping, no colour
SECRET_URL = "https://models.internal.example/unvar228-base-url"
KEY_ENV = "UNVARNISH_UNVAR228_KEY"
KEY_VALUE = "sk-unvar228-never-shown"
PRICE_A = {"input_per_mtok": 3.0, "output_per_mtok": 15.0}
PRICE_B = {"input_per_mtok": 1.0, "output_per_mtok": 5.0}

runner = CliRunner()


def _reply(req) -> str:
    if req.output_schema:
        return json.dumps(fill_schema(req.output_schema))
    return "A model-written paragraph."


@pytest.fixture
def stub(monkeypatch):
    """Every backend the run builds is a StubBackend answering with schema-filled JSON."""
    made: list[StubBackend] = []

    def build(name, cfg, model, rate_limit_retries=8):
        backend = StubBackend(default=_reply)
        backend.name, backend.model = name, model
        made.append(backend)
        return backend

    monkeypatch.setattr(registry, "build_backend", build)
    return made


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("UNVARNISH_CONFIG_DIR", str(tmp_path / "user-config"))
    monkeypatch.setenv(KEY_ENV, KEY_VALUE)
    for name in ("UNVARNISH_MODEL", "UNVARNISH_MAX_TOKENS"):
        monkeypatch.delenv(name, raising=False)


def _source(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text(
        "import os\n\n\ndef main():\n    return os.environ.get('HOME')\n\n\n"
        "def helper(x):\n    return x * 2\n", encoding="utf-8")
    (src / "util.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (src / "README.md").write_text("# Demo\n", encoding="utf-8")
    return src


def _engagement(tmp_path: Path, *, budget: dict | None = None, models: dict | None = None,
                backends: dict | None = None) -> Engagement:
    r = runner.invoke(app, ["init", str(tmp_path / "e"), "--client", "Acme"])
    assert r.exit_code == 0, r.output
    eng = Engagement.load(tmp_path / "e")
    data = eng.config.model_dump(mode="json")
    data["backends"] = backends or {
        "llm": {"type": "anthropic", "api_key_env": KEY_ENV, "base_url": SECRET_URL}}
    data["models"] = models or {"default": {"backend": "llm", "model": "model-a"}}
    data["budget"] = {"prices": {"model-a": PRICE_A, "model-b": PRICE_B}, **(budget or {})}
    (eng.root / "engagement.yaml").write_text(json.dumps(data), encoding="utf-8")
    r = runner.invoke(app, ["add", "t", "--files", str(_source(tmp_path)), "-e", str(eng.root)])
    assert r.exit_code == 0, r.output
    return Engagement.load(eng.root)


def _invoke(eng: Engagement, *args: str, env: dict | None = None):
    return runner.invoke(app, [*args, "-e", str(eng.root)], env=env)


def _json(r) -> dict:
    return json.loads(r.stdout)  # stdout alone: warnings go to stderr


def _last_run(eng: Engagement) -> Path:
    return eng.root / ".unvarnish" / "last-run.json"


def _usd(row: dict, price: dict, rate: float = 1.0) -> float:
    return rate * (row["input_tokens"] * price["input_per_mtok"]
                   + row["output_tokens"] * price["output_per_mtok"]
                   + (row["cache_read_tokens"] + row["cache_write_tokens"])
                   * price["input_per_mtok"]) / 1e6


# --- run --dry-run --json --------------------------------------------------------------------
def test_dry_run_json_prices_each_model_phase(tmp_path):
    eng = _engagement(tmp_path, backends={
        "llm": {"type": "anthropic", "api_key_env": KEY_ENV, "base_url": SECRET_URL},
        "bat": {"type": "anthropic", "api_key_env": KEY_ENV, "batch": True},
    }, models={"default": {"backend": "llm", "model": "model-a"},
               "phases": {"render": {"backend": "bat", "model": "model-b"},
                          "rollup_tool": {"backend": "llm", "model": "model-c"}}},
        budget={"max_tokens": 900_000})
    r = _invoke(eng, "run", "--dry-run", "--json")
    assert r.exit_code == 0, r.output
    data = _json(r)
    assert data["schema_version"] == 1 and data["kind"] == "estimate"
    assert data["currency"] == "USD" and data["budget"] == {"max_tokens": 900_000}
    assert data["would_run"]["t"][0] == "inventory" and "render" in data["would_run"]["t"]
    rows = {row["phase"]: row for row in data["rows"]}
    assert list(rows) == ["extract", "rollup_modules", "rollup_tool", "verify", "render"]
    assert all(row["tool"] == "t" and row["estimable"] for row in rows.values())
    ex = rows["extract"]
    assert (ex["backend"], ex["model"], ex["batch"]) == ("llm", "model-a", False)
    assert ex["total_tokens"] == (ex["input_tokens"] + ex["output_tokens"]
                                  + ex["cache_read_tokens"] + ex["cache_write_tokens"]) > 0
    assert ex["usd"] == pytest.approx(_usd(ex, PRICE_A), abs=1e-6)
    assert ex["high"]["total_tokens"] > ex["total_tokens"] and ex["high"]["usd"] > ex["usd"]
    assert "unit" in ex["note"]
    render = rows["render"]
    assert (render["backend"], render["model"], render["batch"]) == ("bat", "model-b", True)
    assert render["usd"] == pytest.approx(_usd(render, PRICE_B, 0.5), abs=1e-6)
    assert render["high"] is None
    assert rows["rollup_tool"]["model"] == "model-c" and rows["rollup_tool"]["usd"] is None
    assert data["unpriced_models"] == ["model-c"]
    totals = data["totals"]
    assert totals["total_tokens"] == sum(row["total_tokens"] for row in rows.values())
    assert totals["usd"] is None and totals["complete"] is True  # model-c has no price
    assert totals["high_total_tokens"] == (totals["total_tokens"] - ex["total_tokens"]
                                           + ex["high"]["total_tokens"])
    assert not _last_run(eng).exists()


def test_dry_run_json_totals_price_every_row_when_each_model_has_a_price(tmp_path):
    eng = _engagement(tmp_path)
    data = _json(_invoke(eng, "run", "--dry-run", "--json"))
    rows = data["rows"]
    assert data["unpriced_models"] == []
    assert data["totals"]["usd"] == pytest.approx(sum(row["usd"] for row in rows), abs=1e-5)
    assert data["totals"]["high_usd"] >= data["totals"]["usd"]


def test_dry_run_json_marks_a_phase_it_cannot_estimate_yet(tmp_path):
    eng = _engagement(tmp_path)
    data = _json(_invoke(eng, "run", "--dry-run", "--json", "--phase", "rollup_tool"))
    (row,) = data["rows"]
    assert row["phase"] == "rollup_tool" and row["estimable"] is False
    assert row["total_tokens"] is None and row["usd"] is None
    assert "split" in row["note"]
    assert data["totals"]["complete"] is False


def test_dry_run_json_with_a_missing_tool_prints_the_others_then_exits_2(tmp_path):
    eng = _engagement(tmp_path)
    eng.config.tools.append("ghost")
    eng.save_config()
    r = _invoke(eng, "run", "--dry-run", "--json")
    assert r.exit_code == 2
    data = _json(r)
    assert {row["tool"] for row in data["rows"]} == {"t"}
    assert "ghost" in r.stderr


def test_dry_run_json_when_everything_is_fresh_prints_empty_rows(tmp_path, stub):
    eng = _engagement(tmp_path)
    assert _invoke(eng, "run").exit_code == 0
    r = _invoke(eng, "run", "--dry-run", "--json")
    assert r.exit_code == 0, r.output
    assert "Nothing to run" not in r.stdout
    data = _json(r)
    assert data["rows"] == [] and data["would_run"] == {"t": []}
    assert data["totals"]["total_tokens"] == 0 and data["totals"]["usd"] == 0
    plain = _invoke(eng, "run", "--dry-run")
    assert "Nothing to run" in plain.stdout  # the table form is unchanged


def test_a_dry_run_leaves_the_last_run_outcome_alone(tmp_path):
    eng = _engagement(tmp_path)
    _outcome(eng, exit_code=3)
    before = _last_run(eng).read_bytes()
    assert _invoke(eng, "run", "--dry-run").exit_code == 0
    assert _invoke(eng, "run", "--dry-run", "--json").exit_code == 0
    assert _last_run(eng).read_bytes() == before


# --- cost --json -------------------------------------------------------------------------------
def _entry(tool, phase, model, *, batch=False, reasoning=0, **tokens) -> CostEntry:
    return CostEntry(tool=tool, phase=phase, backend="llm", model=model, batch=batch,
                     usage=Usage(reasoning_tokens=reasoning, **tokens), at=datetime.now(UTC))


def test_cost_json_groups_the_ledger_by_phase_and_model(tmp_path):
    eng = _engagement(tmp_path, budget={"max_tokens": 5_000})
    for e in (_entry("t", "extract", "model-a", input_tokens=1000, output_tokens=100),
              _entry("t", "extract", "model-a", input_tokens=500, output_tokens=50,
                     cache_read_tokens=200),
              _entry("t", "verify", "model-b", batch=True, input_tokens=2000, output_tokens=10,
                     reasoning=5),
              _entry("t", "extract", "model-z", input_tokens=7)):
        record_cost(eng, e)
    r = _invoke(eng, "cost", "--json")
    assert r.exit_code == 0, r.output
    data = _json(r)
    assert data["schema_version"] == 1 and data["kind"] == "usage"
    assert data["budget"] == {"max_tokens": 5_000} and data["last_run"] is None
    rows = data["rows"]
    assert [(x["phase"], x["model"], x["batch"]) for x in rows] == [
        ("extract", "model-a", False), ("verify", "model-b", True), ("extract", "model-z", False)]
    a, b, z = rows
    assert (a["input_tokens"], a["output_tokens"], a["cache_read_tokens"]) == (1500, 150, 200)
    assert a["usd"] == pytest.approx(_usd(a, PRICE_A), abs=1e-6)
    assert b["usd"] == pytest.approx(_usd(b, PRICE_B, 0.5), abs=1e-6)
    assert b["reasoning_tokens"] == 5 and z["usd"] is None
    assert data["unpriced_models"] == ["model-z"] and data["totals"]["usd"] is None
    assert data["totals"]["total_tokens"] == sum(x["total_tokens"] for x in rows) == 3867


def test_cost_json_total_matches_the_table_when_every_model_is_priced(tmp_path):
    eng = _engagement(tmp_path)
    record_cost(eng, _entry("t", "extract", "model-a", input_tokens=1_000_000,
                            output_tokens=50_000))
    data = _json(_invoke(eng, "cost", "--json"))
    assert data["totals"]["usd"] == pytest.approx(3.75)
    assert data["budget"] == {"max_tokens": None}


def test_cost_json_with_an_empty_ledger(tmp_path):
    eng = _engagement(tmp_path)
    data = _json(_invoke(eng, "cost", "--json"))
    assert data["rows"] == [] and data["totals"]["total_tokens"] == 0
    assert data["totals"]["usd"] == 0


def test_cost_json_on_a_corrupt_ledger_exits_1_and_the_table_still_exits_0(tmp_path):
    eng = _engagement(tmp_path)
    eng.cost_file.write_text("{not json", encoding="utf-8")
    r = _invoke(eng, "cost", "--json")
    assert r.exit_code == 1 and r.stdout == ""
    assert "cost ledger unreadable" in r.stderr
    assert _invoke(eng, "cost").exit_code == 0  # unchanged


# --- overrides ---------------------------------------------------------------------------------
@pytest.mark.parametrize(("spec", "expected"), [
    ("llm:model-a", (None, "llm", "model-a", None)),
    ("llm:local-model:14b", (None, "llm", "local-model:14b", None)),
    ("extract=router:org/model-x@low", ("extract", "router", "org/model-x", "low")),
    ("render=llm:model-b@max", ("render", "llm", "model-b", "max")),
    ("llm:model@v2", (None, "llm", "model@v2", None)),  # not an effort word: part of the id
])
def test_parse_model_spec(spec, expected):
    assert parse_model_spec(spec, "--model") == expected


@pytest.mark.parametrize("spec", ["llm", ":model", "llm:", "=llm:m", "nophase=llm:m",
                                  "extract=llm"])
def test_parse_model_spec_refuses(spec):
    with pytest.raises(ConfigError) as exc:
        parse_model_spec(spec, "--model")
    assert "--model" in exc.value.problems[0]


def test_env_sets_the_model_and_cap_and_flags_override_them(tmp_path):
    eng = _engagement(tmp_path, budget={"max_tokens": 1_000})
    env = {"UNVARNISH_MODEL": "llm:model-b extract=llm:model-a@low",
           "UNVARNISH_MAX_TOKENS": "7000"}
    data = _json(_invoke(eng, "run", "--dry-run", "--json", env=env))
    models = {row["phase"]: row["model"] for row in data["rows"]}
    assert models == {"extract": "model-a", "rollup_modules": "model-b",
                      "rollup_tool": "model-b", "verify": "model-b", "render": "model-b"}
    assert data["budget"] == {"max_tokens": 7000}
    assert _json(_invoke(eng, "cost", "--json", env=env))["budget"] == {"max_tokens": 7000}
    data = _json(_invoke(eng, "run", "--dry-run", "--json", "--max-tokens", "5000",
                         "--model", "render=llm:model-a", "--model", "llm:model-a", env=env))
    models = {row["phase"]: row["model"] for row in data["rows"]}
    assert set(models.values()) == {"model-a"} and data["budget"] == {"max_tokens": 5000}
    saved = (eng.root / "engagement.yaml").read_text(encoding="utf-8")
    assert "model-b" in saved and "7000" not in saved and "5000" not in saved  # never saved


def test_add_under_an_override_never_saves_it(tmp_path):
    eng = _engagement(tmp_path)
    second = tmp_path / "second"
    second.mkdir()
    (second / "b.py").write_text("x = 1\n", encoding="utf-8")
    env = {"UNVARNISH_MODEL": "llm:model-b", "UNVARNISH_MAX_TOKENS": "7000"}
    assert _invoke(eng, "add", "u", "--files", str(second), env=env).exit_code == 0
    saved = Engagement.load(eng.root).config
    assert saved.tools == ["t", "u"]
    assert saved.models.default.model == "model-a" and saved.budget.max_tokens is None


def test_json_without_dry_run_is_a_usage_error(tmp_path):
    eng = _engagement(tmp_path)
    _outcome(eng, exit_code=3, stopped_at_cap=True)
    before = _last_run(eng).read_bytes()
    r = _invoke(eng, "run", "--json")
    assert r.exit_code == 2 and "--dry-run" in r.stderr and r.stdout == ""
    assert _last_run(eng).read_bytes() == before  # a misused flag is no run: the outcome stays


@pytest.mark.parametrize(("env", "word"), [
    ({"UNVARNISH_MODEL": "nobackend:model-a"}, "UNVARNISH_MODEL"),
    ({"UNVARNISH_MODEL": "bogus=llm:model-a"}, "UNVARNISH_MODEL"),
    ({"UNVARNISH_MAX_TOKENS": "lots"}, "UNVARNISH_MAX_TOKENS"),
    ({"UNVARNISH_MAX_TOKENS": "0"}, "UNVARNISH_MAX_TOKENS"),
])
def test_a_bad_override_in_the_environment_stops_every_command(tmp_path, env, word):
    eng = _engagement(tmp_path)
    for args in (["cost"], ["status"], ["run", "--dry-run"]):
        r = _invoke(eng, *args, env=env)
        assert r.exit_code == 2, (args, r.output)
        assert word in r.stderr


def test_a_bad_model_flag_exits_2(tmp_path):
    eng = _engagement(tmp_path)
    r = _invoke(eng, "run", "--dry-run", "--model", "nobackend:model-a")
    assert r.exit_code == 2 and "--model" in r.stderr and "nobackend" in r.stderr
    r = _invoke(eng, "run", "--max-tokens", "0")
    assert r.exit_code == 2


# --- the run outcome ---------------------------------------------------------------------------
def _outcome(eng: Engagement, **kw) -> None:
    now = datetime.now(UTC)
    fields = {"started_at": now, "finished_at": now, "exit_code": 0, "stopped_at_cap": False,
              "interrupted": False, "max_tokens": None, "counted_tokens": 0, **kw}
    _last_run(eng).parent.mkdir(parents=True, exist_ok=True)
    write_artifact(_last_run(eng), RunOutcome(**fields), produced_by="run", inputs_hash="")


def _no_secrets(*texts: str) -> None:
    for text in texts:
        assert SECRET_URL not in text and KEY_VALUE not in text and KEY_ENV not in text


@pytest.mark.skipif(not (shutil.which("pandoc") and shutil.which("weasyprint")),
                    reason="export needs pandoc and weasyprint (CI installs both)")
def test_the_unattended_sequence_end_to_end(tmp_path, stub):
    eng = _engagement(tmp_path)
    env = {"UNVARNISH_MODEL": "llm:model-a", "UNVARNISH_MAX_TOKENS": "10000000"}
    estimate = _invoke(eng, "run", "--dry-run", "--json", env=env)
    assert estimate.exit_code == 0, estimate.output
    run = _invoke(eng, "run", env=env)
    assert run.exit_code == 0, run.output
    usage = _invoke(eng, "cost", "--json", env=env)
    assert usage.exit_code == 0, usage.output
    data = _json(usage)
    assert {row["model"] for row in data["rows"]} == {"model-a"}
    assert data["totals"]["total_tokens"] > 0 and data["totals"]["usd"] > 0
    last = data["last_run"]
    assert (last["exit_code"], last["stopped_at_cap"], last["interrupted"]) == (0, False, False)
    assert last["max_tokens"] == 10_000_000
    assert last["counted_tokens"] > 0 and last["started_at"] <= last["finished_at"]
    exported = _invoke(eng, "export", "--format", "html", "--format", "pdf", env=env)
    assert exported.exit_code == 0, exported.output
    assert list((eng.root / "exports").rglob("*.html")) and list(
        (eng.root / "exports").rglob("*.pdf"))
    _no_secrets(estimate.stdout, usage.stdout, _last_run(eng).read_text(encoding="utf-8"))


def test_a_capped_run_exits_3_and_records_the_cap(tmp_path, stub):
    eng = _engagement(tmp_path)
    r = _invoke(eng, "run", env={"UNVARNISH_MAX_TOKENS": "1"})
    assert r.exit_code == 3, r.output
    assert "Budget cap reached" in r.stderr  # the existing line, unchanged
    last = _json(_invoke(eng, "cost", "--json"))["last_run"]
    assert (last["exit_code"], last["stopped_at_cap"], last["interrupted"]) == (3, True, False)
    assert last["max_tokens"] == 1 and last["counted_tokens"] > 1
    _no_secrets(_last_run(eng).read_text(encoding="utf-8"))


def test_a_run_whose_last_call_crosses_the_cap_is_not_a_cap_stop(tmp_path, stub, monkeypatch):
    """The cap is checked before each call: when the last one goes over, every phase still
    finishes and the run exits 0. That is not a stop at the cap."""
    def check(self):
        if self.interrupted.is_set():
            raise RunInterrupted("interrupted")

    monkeypatch.setattr(BudgetTracker, "check", check)
    eng = _engagement(tmp_path, budget={"max_tokens": 1})
    r = _invoke(eng, "run")
    assert r.exit_code == 0, r.output
    last = read_artifact(_last_run(eng), RunOutcome).data
    assert last.counted_tokens > last.max_tokens == 1
    assert (last.exit_code, last.stopped_at_cap, last.interrupted) == (0, False, False)


def test_an_interrupted_run_is_not_a_cap_stop(tmp_path, stub, monkeypatch):
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "wait", interrupt)
    eng = _engagement(tmp_path, budget={"max_tokens": 1})
    r = _invoke(eng, "run")
    assert r.exit_code == 130, r.output
    last = read_artifact(_last_run(eng), RunOutcome).data
    assert (last.exit_code, last.stopped_at_cap, last.interrupted) == (130, False, True)


def test_a_run_refused_before_it_starts_leaves_no_previous_outcome(tmp_path):
    eng = _engagement(tmp_path)
    _outcome(eng, exit_code=3, stopped_at_cap=True)
    assert _invoke(eng, "run", "nosuch").exit_code == 2  # unknown tool
    assert not _last_run(eng).exists()
    assert _json(_invoke(eng, "cost", "--json"))["last_run"] is None
    _outcome(eng, exit_code=3, stopped_at_cap=True)
    lock = EngagementLock(eng.lock_file, command="test", stale_after=timedelta(minutes=10))
    assert lock.acquire() is None
    try:
        assert _invoke(eng, "run").exit_code == 2  # the lock is held
    finally:
        lock.release()
    assert not _last_run(eng).exists()


def test_a_failed_outcome_write_keeps_the_runs_own_exit_code(tmp_path, stub, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(cli, "write_artifact", refuse)
    eng = _engagement(tmp_path)
    r = _invoke(eng, "run", env={"UNVARNISH_MAX_TOKENS": "1"})
    assert r.exit_code == 3, r.output
    assert "Budget cap reached" in r.stderr
    assert "last-run.json" in r.stderr and not _last_run(eng).exists()


def test_a_corrupt_outcome_file_reads_as_no_outcome(tmp_path):
    eng = _engagement(tmp_path)
    _last_run(eng).parent.mkdir(parents=True, exist_ok=True)
    _last_run(eng).write_text("{oops", encoding="utf-8")
    r = _invoke(eng, "cost", "--json")
    assert r.exit_code == 0 and _json(r)["last_run"] is None
    assert "last-run.json" in r.stderr


# --- the table forms are unchanged (golden) ----------------------------------------------------
FIXED_ESTIMATES = {
    "extract": (Usage(input_tokens=1_200_000, output_tokens=140_000, cache_read_tokens=30_000),
                "200 of 210 units new or changed"),
    "rollup_modules": None,
    "rollup_tool": (Usage(input_tokens=40_000, output_tokens=6_000), "12 module digests"),
    "verify": (Usage(input_tokens=9_000, output_tokens=450), "3 high/critical model findings "
                                                              "recorded so far"),
    "render": (Usage(input_tokens=60_000, output_tokens=10_000), "20 prose blocks"),
}


def test_dry_run_table_is_unchanged(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "estimate_plan",
                        lambda ctx, planned: {p: FIXED_ESTIMATES[p] for p in planned
                                              if p in FIXED_ESTIMATES})
    eng = _engagement(tmp_path, backends={
        "llm": {"type": "anthropic", "api_key_env": KEY_ENV},
        "bat": {"type": "anthropic", "api_key_env": KEY_ENV, "batch": True},
    }, models={"default": {"backend": "llm", "model": "model-a"},
               "phases": {"render": {"backend": "bat", "model": "model-b"},
                          "rollup_tool": {"backend": "llm", "model": "model-c"}}})
    r = _invoke(eng, "run", "--dry-run", env=TABLE_ENV)
    assert r.exit_code == 0, r.output
    assert r.stdout == (GOLDEN / "dry-run-table.txt").read_text(encoding="utf-8")


def test_cost_table_is_unchanged(tmp_path):
    eng = _engagement(tmp_path, budget={"max_tokens": 5_000})
    for e in (_entry("t", "extract", "model-a", input_tokens=1000, output_tokens=100),
              _entry("t", "verify", "model-b", batch=True, input_tokens=2000, output_tokens=10,
                     reasoning=5),
              _entry("t", "extract", "model-z", input_tokens=7)):
        record_cost(eng, e)
    r = _invoke(eng, "cost", env=TABLE_ENV)
    assert r.exit_code == 0, r.output
    assert r.stdout == (GOLDEN / "cost-table.txt").read_text(encoding="utf-8")


# --- examples/one-repo.sh ----------------------------------------------------------------------
def test_the_example_script_parses():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
    assert os.access(SCRIPT, os.X_OK)


def _git_repo(tmp_path: Path) -> Path:
    repo = _source(tmp_path)
    env = {**os.environ, **GIT_ENV}
    for args in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-qm", "initial"]):
        subprocess.run(["git", *args], cwd=repo, env=env, check=True)
    return repo


def _script(tmp_path: Path, fake_llm, max_tokens: str) -> tuple[subprocess.CompletedProcess,
                                                                 Path]:
    fake_llm.autofill = True
    repo = _git_repo(tmp_path)
    eng = tmp_path / "engagement"
    env = {**os.environ, **GIT_ENV,
           "UNVARNISH": str(Path(sys.executable).parent / "unvarnish"),
           "UNVARNISH_CONFIG_DIR": str(tmp_path / "user-config"),
           "UNVARNISH_MODEL": "llm:model-a", "UNVARNISH_MAX_TOKENS": max_tokens,
           "LLM_TYPE": "anthropic", "LLM_BASE_URL": fake_llm.url, "LLM_API_KEY_ENV": KEY_ENV,
           "PRICE_INPUT_PER_MTOK": "3", "PRICE_OUTPUT_PER_MTOK": "15"}
    proc = subprocess.run(["bash", str(SCRIPT), str(repo), str(eng)], env=env,
                          capture_output=True, text=True, timeout=600)
    return proc, eng


needs_export = pytest.mark.skipif(
    not (shutil.which("pandoc") and shutil.which("weasyprint")),
    reason="export needs pandoc and weasyprint (CI installs both)")


@needs_export
def test_the_example_script_reviews_one_folder(tmp_path, fake_llm):
    proc, eng = _script(tmp_path, fake_llm, "10000000")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    estimate = json.loads((eng / "estimate.json").read_text(encoding="utf-8"))
    usage = json.loads((eng / "usage.json").read_text(encoding="utf-8"))
    assert estimate["kind"] == "estimate" and estimate["rows"]
    assert usage["last_run"]["exit_code"] == 0 and usage["totals"]["usd"] > 0
    assert list((eng / "exports").rglob("*.html")) and list((eng / "exports").rglob("*.pdf"))
    assert KEY_VALUE not in proc.stdout + proc.stderr


@needs_export
def test_the_example_script_passes_on_the_cap_stop(tmp_path, fake_llm):
    proc, eng = _script(tmp_path, fake_llm, "1")
    assert proc.returncode == 3, proc.stdout + proc.stderr
    usage = json.loads((eng / "usage.json").read_text(encoding="utf-8"))
    assert usage["last_run"]["stopped_at_cap"] is True


def test_the_example_script_refuses_without_a_model(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "UNVARNISH_MODEL"}
    proc = subprocess.run(["bash", str(SCRIPT), str(tmp_path), str(tmp_path / "e")], env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 2 and "UNVARNISH_MODEL" in proc.stderr
    assert not (tmp_path / "e").exists()


# --- examples/one-repo.sh: YAML safety and git worktrees (UNVAR-237) -----------------------------
SHIM = """#!/usr/bin/env bash
# Stands in for unvarnish: init makes the folder, every call is logged, nothing else runs.
printf '%s\\n' "$*" >> "$SHIM_LOG"
case "$1" in
  init) mkdir -p "$2" ;;
  run|cost) echo '{}' ;;
esac
exit 0
"""


def _shimmed(tmp_path: Path, src: Path, **extra: str) -> tuple[subprocess.CompletedProcess,
                                                              Path, Path]:
    shim = tmp_path / "shim.sh"
    shim.write_text(SHIM, encoding="utf-8")
    shim.chmod(0o755)
    log = tmp_path / "shim.log"
    eng = tmp_path / "engagement"
    env = {k: v for k, v in os.environ.items() if k not in ("CLIENT", "LLM_BASE_URL")}
    env.update({"UNVARNISH": str(shim), "SHIM_LOG": str(log), "UNVARNISH_MODEL": "llm:model-a",
                "UNVARNISH_MAX_TOKENS": "1000", **extra})
    proc = subprocess.run(["bash", str(SCRIPT), str(src), str(eng)], env=env,
                          capture_output=True, text=True, timeout=60)
    return proc, eng, log


def test_the_example_script_quotes_a_hostile_client_name(tmp_path):
    from unvarnish.config import load_config
    name = 'Acme "North" \\ Co: a # b'
    proc, eng, _ = _shimmed(tmp_path, _source(tmp_path), CLIENT=name,
                            LLM_BASE_URL='http://h:1/v1?a="b"\\#c')
    assert proc.returncode == 0, proc.stdout + proc.stderr
    cfg = load_config(eng / "engagement.yaml", overrides=False)
    assert cfg.client == name
    assert cfg.consultant is None
    assert cfg.backends["llm"].base_url == 'http://h:1/v1?a="b"\\#c'


@pytest.mark.parametrize("var", ["CLIENT", "LLM_BASE_URL"])
@pytest.mark.parametrize("sep", ["\n", "\r", "\t", "\x1b"])
def test_the_example_script_refuses_control_characters_in_yaml_values(tmp_path, var, sep):
    value = f'x"{sep}consultant: "Injected"' if var == "CLIENT" else f"http://h{sep}x"
    proc, eng, log = _shimmed(tmp_path, _source(tmp_path), **{var: value})
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert var in proc.stderr
    assert not (eng / "engagement.yaml").exists()
    assert not log.exists()


def test_the_example_script_adds_a_git_worktree_as_a_repo(tmp_path):
    repo = _git_repo(tmp_path)
    wt = tmp_path / "worktree"
    subprocess.run(["git", "worktree", "add", "-q", "-b", "side", str(wt)], cwd=repo,
                   env={**os.environ, **GIT_ENV}, check=True)
    assert (wt / ".git").is_file()
    proc, _, log = _shimmed(tmp_path, wt)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    add = next(line for line in log.read_text(encoding="utf-8").splitlines()
               if line.startswith("add "))
    assert "--repo" in add and "--files" not in add


def test_the_example_script_refuses_a_price_that_is_not_a_number(tmp_path):
    proc, eng, log = _shimmed(tmp_path, _source(tmp_path), PRICE_INPUT_PER_MTOK="1\nx: 2",
                              PRICE_OUTPUT_PER_MTOK="15")
    assert proc.returncode == 2 and "PRICE_INPUT_PER_MTOK" in proc.stderr
    assert not log.exists()


def _has_c_utf8() -> bool:
    found = subprocess.run(["locale", "-a"], capture_output=True, text=True, check=False).stdout
    return any(name.lower().replace("-", "") == "c.utf8" for name in found.split())


@pytest.mark.skipif(shutil.which("locale") is None or not _has_c_utf8(), reason="no C.UTF-8")
@pytest.mark.parametrize("char", ["\x80", "\x9f"])
def test_the_example_script_refuses_a_unicode_control_character(tmp_path, char):
    # A C1 control is not printable YAML; in a UTF-8 locale it is refused before init, as an
    # ASCII one is, by a character class rather than a byte range (which bash 3.2 reads by
    # the locale's collation, missing tab, newline and carriage return under glibc's en_US).
    proc, eng, log = _shimmed(tmp_path, _source(tmp_path), CLIENT=f"A{char}B",
                              LC_ALL="C.UTF-8")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "CLIENT" in proc.stderr
    assert not log.exists()
