"""UNVAR-191: a structured call that fails still spent tokens; the budget and the ledger count
them, so a cap trips on failures alone and `unvarnish cost` is right when a run goes badly."""

import threading

import pytest

from tests.stub_backend import StubBackend
from tests.test_ask_loop import _ready
from tests.test_compare_phase import _compare_stub, _two_tools
from tests.test_rollup_modules import MODULE, UNIT, _extracted
from unvarnish.ask.loop import run_question
from unvarnish.config import EngagementConfig
from unvarnish.model.base import (
    CompletionRequest,
    CompletionResponse,
    Message,
    ModelRefusal,
)
from unvarnish.model.budget import BudgetTracker, load_ledger
from unvarnish.model.structured import StructuredOutputError, complete_structured
from unvarnish.phases.base import PhaseStatus, build_context
from unvarnish.phases.compare import ComparePhase, EngagementContext
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.modelrun import ItemOutcome, call_structured, run_parallel
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.schemas.analysis import FailureRecord
from unvarnish.schemas.cost import Usage
from unvarnish.schemas.verify import Verdict

PER_CALL = Usage(input_tokens=100, output_tokens=20)  # what StubBackend reports per call


def _req() -> CompletionRequest:
    return CompletionRequest(system="s", messages=[Message(role="user", content="u")])


def _spent(stub: StubBackend, schema: str) -> Usage:
    n = stub.count(schema)
    return Usage(input_tokens=PER_CALL.input_tokens * n, output_tokens=PER_CALL.output_tokens * n)


def _ledger(eng, phase: str) -> Usage:
    acc = Usage()
    for e in load_ledger(eng).entries:
        if e.phase == phase:
            acc = acc + e.usage
    return acc


class RefusingAt(StubBackend):
    """Answers invalid JSON, then refuses on call `n`."""

    def __init__(self, n: int) -> None:
        super().__init__(default="not json")
        self.n = n

    def complete(self, req: CompletionRequest) -> CompletionResponse:
        resp = super().complete(req)
        if len(self.requests) == self.n:
            return resp.model_copy(update={"refusal_category": "cyber", "text": ""})
        return resp


# --- structured output ------------------------------------------------------------------------

def test_structured_output_error_carries_the_whole_conversation_usage():
    stub = StubBackend(default="not json")
    with pytest.raises(StructuredOutputError) as info:
        complete_structured(stub, _req(), Verdict)
    assert len(stub.requests) == 3  # two attempts and the repair call
    assert info.value.usage == _spent(stub, "Verdict")


def test_reasoning_only_failure_carries_usage():
    stub = StubBackend(default="<think>pondering {not an answer}</think>")
    with pytest.raises(StructuredOutputError) as info:
        complete_structured(stub, _req(), Verdict)
    assert len(stub.requests) == 2
    assert info.value.usage == _spent(stub, "Verdict")


@pytest.mark.parametrize("at", [1, 2, 3])
def test_model_refusal_carries_usage_of_every_call_before_and_including_it(at):
    stub = RefusingAt(at)
    with pytest.raises(ModelRefusal) as info:
        complete_structured(stub, _req(), Verdict)
    assert len(stub.requests) == at
    assert info.value.usage == _spent(stub, "Verdict")


def test_model_refusal_raised_by_a_backend_has_no_usage():
    assert ModelRefusal("harmful").usage == Usage()


# --- the shared runner ------------------------------------------------------------------------

def test_call_structured_failure_record_carries_usage():
    stub = StubBackend(default="not json")
    res, failure = call_structured(stub, _req(), Verdict, phase="verify", item_id="f1",
                                   path="a.py", stop=threading.Event())
    assert res is None and failure is not None
    assert failure.usage == _spent(stub, "Verdict")


def test_old_failure_records_still_load():
    old = FailureRecord.model_validate({"phase": "verify", "error": "x", "attempts": 3})
    assert old.usage is None


def test_run_parallel_charges_failed_items():
    tracker = BudgetTracker(None)
    spent = Usage(input_tokens=300, output_tokens=60)

    def worker(item, stop):
        return ItemOutcome(failures=[FailureRecord(phase="verify", error="x", usage=spent)])

    out = run_parallel([1, 2], worker, workers=1, budget=tracker)
    assert out.usage == spent + spent
    assert tracker.used == 2 * 360


def test_run_parallel_cap_trips_on_failures_alone():
    tracker = BudgetTracker(300)
    spent = Usage(input_tokens=300, output_tokens=60)
    calls = []

    def worker(item, stop):
        calls.append(item)
        return ItemOutcome(failures=[FailureRecord(phase="verify", error="x", usage=spent)])

    out = run_parallel([1, 2, 3], worker, workers=1, budget=tracker)
    assert out.stopped_for_budget and len(calls) == 1


# --- phases -----------------------------------------------------------------------------------

def _invalid_extract(eng, tool, max_tokens=None):
    eng.config = EngagementConfig.model_validate({
        **eng.config.model_dump(), "pipeline": {"concurrency": 1}})
    eng.save_config()
    stub = StubBackend({"UnitExtraction": "not json"})
    tracker = BudgetTracker(max_tokens)
    ctx = build_context(eng, tool, budget=tracker)
    assert InventoryPhase().run(ctx).status == PhaseStatus.ok
    assert SplitPhase().run(ctx).status == PhaseStatus.ok
    return stub, tracker, ExtractPhase(backend=stub).run(ctx)


def test_extract_charges_failed_units(ingested):
    eng, tool = ingested
    stub, tracker, res = _invalid_extract(eng, tool)
    assert res.failures and stub.count("UnitExtraction") >= 3
    spent = _spent(stub, "UnitExtraction")
    assert tracker.usage == spent and tracker.used == spent.total()
    assert _ledger(eng, "extract") == spent


def test_extract_cap_trips_on_failures_alone(ingested):
    eng, tool = ingested
    stub, tracker, res = _invalid_extract(eng, tool, max_tokens=300)
    assert res.status == PhaseStatus.stopped
    assert stub.count("UnitExtraction") == 3  # one failed unit (360 tokens) passes the cap
    assert _ledger(eng, "extract") == _spent(stub, "UnitExtraction")


def test_rollup_modules_charges_failed_modules(ingested):
    eng, tool = ingested
    stub = StubBackend({"UnitExtraction": UNIT, "ModuleRollup": "not json"})
    _extracted(eng, tool, stub)
    tracker = BudgetTracker(None)
    ctx = build_context(eng, tool, budget=tracker)
    res = RollupModulesPhase(backend=stub).run(ctx)
    assert res.failures
    spent = _spent(stub, "ModuleRollup")
    assert tracker.usage == spent and _ledger(eng, "rollup_modules") == spent


def test_rollup_tool_charges_a_failed_tool_rollup(ingested):
    eng, tool = ingested
    stub = StubBackend({"UnitExtraction": UNIT, "ModuleRollup": MODULE, "ToolRollup": "nope"})
    ctx = _extracted(eng, tool, stub)
    assert RollupModulesPhase(backend=stub).run(ctx).status == PhaseStatus.ok
    tracker = BudgetTracker(None)
    ctx = build_context(eng, tool, budget=tracker)
    res = RollupToolPhase(backend=stub).run(ctx)
    assert res.failures
    spent = _spent(stub, "ToolRollup")
    assert stub.count("ToolRollup") == 3
    assert tracker.usage == spent and _ledger(eng, "rollup_tool") == spent


def test_compare_charges_a_failed_consolidation(engagement, synthetic_repo):
    stub = _compare_stub(Consolidation="garbage")
    _two_tools(engagement, synthetic_repo, stub)
    tracker = BudgetTracker(None)
    before = len(stub.requests)
    res = ComparePhase(backend=stub).run(EngagementContext(engagement=engagement,
                                                           budget=tracker))
    assert res.failures and stub.count("Consolidation") == 3
    n = len(stub.requests) - before  # normalisation, integration and the failed proposal
    spent = Usage(input_tokens=100 * n, output_tokens=20 * n)
    assert tracker.usage == spent and _ledger(engagement, "compare") == spent


# --- ask --------------------------------------------------------------------------------------

def test_ask_charges_a_failed_question_and_the_cap_stops_the_next(engagement, synthetic_repo):
    index, tools = _ready(engagement, synthetic_repo)
    stub = StubBackend({"AskStep": "garbage"})
    tracker = BudgetTracker(300)
    res = run_question(engagement, stub, tools, index, "?", budget=tracker, effort=None,
                       max_calls=2)
    assert not res.completed
    spent = _spent(stub, "AskStep")
    assert res.usage == spent and tracker.usage == spent
    again = run_question(engagement, stub, tools, index, "?", budget=tracker, effort=None,
                         max_calls=2)
    assert again.stopped_for_budget and stub.count("AskStep") == 3


# --- config check -----------------------------------------------------------------------------

def test_a_failed_config_check_probe_reaches_the_ledger(tmp_path, fake_llm):
    from typer.testing import CliRunner

    from tests.test_cli_model_commands import _engagement
    from unvarnish.cli import app

    eng = _engagement(tmp_path, fake_llm)
    fake_llm.script("not json", "not json", "not json")
    r = CliRunner().invoke(app, ["config", "check", "-e", str(eng.root)])
    assert r.exit_code != 0 and len(fake_llm.requests) == 3, r.output
    assert _ledger(eng, "config-check") == Usage(input_tokens=300, output_tokens=60)
