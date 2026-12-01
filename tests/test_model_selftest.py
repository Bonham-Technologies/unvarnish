"""`unvarnish model selftest` (UNVAR-103): a bundled fixture scored against expected facts.

Each scoring dimension has a passing and a failing case below, run on the stub backend; the
CLI tests run the same fixture through the fake HTTP server, online and air-gapped."""

import json

import pytest

from tests.stub_backend import StubBackend
from unvarnish.model.base import BackendError, BackendUnavailable, CompletionRequest
from unvarnish.model.selftest import FIXTURE, MAX_CALLS, run_selftest, selftest_target
from unvarnish.schemas.selftest import ModelSelftest


def _finding(start: int, end: int, *, excerpt: str | None, title: str = "SQL injection",
             severity: str = "critical", category: str = "security") -> dict:
    return {"category": category, "severity": severity, "title": title,
            "summary": "The approver name is formatted into the UPDATE statement.",
            "impact": "Anyone who can post the form can rewrite refunds.",
            "remediation": "Use a parameterised query.", "effort": "S",
            "effort_note": "one statement", "line_start": start, "line_end": end,
            "excerpt": excerpt, "confidence": 0.9}


DEFECT_EXCERPT = "con.execute(f\"UPDATE refunds SET status = 'approved', approver = '{approver}' \""


def _extract(*findings: dict) -> str:
    if not findings:
        findings = (_finding(*FIXTURE.defect, excerpt=DEFECT_EXCERPT),)
    return json.dumps({
        "purpose": "Flask routes that list refunds and approve one.",
        "interface": ["GET /refunds", "POST /refunds/<refund_id>/approve"],
        "external_calls": [{"system": "refunds.db", "kind": "db", "detail": "SQLite"}],
        "data_read": ["refunds"], "data_written": ["refunds.status"],
        "auth_behaviour": None, "error_handling": None, "risks": [],
        "candidate_findings": list(findings), "confidence": 0.8})


def _capability(actor: str, action: str, obj: str, modules: list[str]) -> dict:
    return {"actor": actor, "action": action, "object": obj, "description": f"{action} {obj}",
            "implementing_modules": modules, "data_touched": [], "implicit": False}


APPROVE = _capability("finance staff", "approve", "refund", ["refunds.py"])
EXPORT = _capability("accounts team", "export", "monthly refund report", ["report.py"])


def _rollup(*capabilities: dict) -> str:
    caps = list(capabilities) if capabilities else [APPROVE, EXPORT]
    return json.dumps({
        "purpose": "Lets finance staff approve refunds and export them.", "actors": [],
        "entry_points": [], "data_stores": [], "external_systems": [], "internal_stack": [],
        "module_map": [], "data_flows": [], "deployment_assumptions": [],
        "capabilities": caps, "business_rules": [], "open_questions": [],
        "candidate_findings": [], "confidence": 0.7})


def _verdict(verdict: str = "rejected") -> str:
    return json.dumps({"verdict": verdict, "reason": "the query is parameterised",
                       "effort": None})


def _stub(**over) -> StubBackend:
    replies = {"UnitExtraction": _extract(), "ToolRollup": _rollup(), "Verdict": _verdict()}
    replies.update(over)
    return StubBackend(replies)


def _dim(result: ModelSelftest, name: str):
    return next(d for d in result.dimensions if d.name == name)


# --- the whole run ----------------------------------------------------------------------------
def test_a_good_model_passes_in_three_calls_with_the_real_prompts():
    stub = _stub()
    seen = []
    result = run_selftest(stub, on_usage=seen.append)
    assert result.verdict == "pass", result.model_dump()
    assert [d.status for d in result.dimensions] == ["pass"] * 5
    assert [d.name for d in result.dimensions] == ["schema", "citations", "capability",
                                                   "placeholder", "verification"]
    assert result.calls == 3 <= MAX_CALLS and len(stub.requests) == 3
    assert result.usage.total() == 360 and len(seen) == 3  # every call reaches the ledger
    assert (result.backend, result.model) == ("stub", "stub-model")
    # The real extract, tool rollup and verify prompts and schemas, so the selftest measures
    # what a run does.
    assert [r.schema_name for r in stub.requests] == ["UnitExtraction", "ToolRollup", "Verdict"]
    assert "extraction stage of Unvarnish" in stub.requests[0].system
    assert "File: refunds.py" in stub.requests[0].messages[0].content
    assert "GATEWAY_API_KEY" in stub.requests[0].messages[0].content
    assert "tool rollup stage" in stub.requests[1].system
    assert "independent reviewer" in stub.requests[2].system
    assert all(r.output_schema for r in stub.requests)


def test_effort_reaches_every_request():
    stub = _stub()
    run_selftest(stub, effort="low")
    assert {r.effort for r in stub.requests} == {"low"}


def test_fixture_facts_point_at_the_planted_lines():
    lines = FIXTURE.source.splitlines()
    assert "UPDATE refunds SET" in lines[FIXTURE.defect[0] - 1]
    assert "WHERE id = {refund_id}" in lines[FIXTURE.defect[1] - 1]
    assert "<your-gateway-key-here>" in lines[FIXTURE.placeholder_line - 1]
    assert "WHERE status = ?" in "\n".join(lines[FIXTURE.false_claim[0] - 1:
                                                 FIXTURE.false_claim[1]])


# --- schema -----------------------------------------------------------------------------------
def test_schema_weak_when_one_reply_does_not_validate():
    result = run_selftest(_stub(Verdict="I think it is fine."))
    assert _dim(result, "schema").status == "weak"
    assert "verify" in _dim(result, "schema").detail
    assert _dim(result, "verification").status == "weak"  # nothing to score
    assert "no valid reply" in _dim(result, "verification").detail
    assert result.verdict == "weak"
    assert result.calls == 3  # one attempt per case: no retries or repair calls


def test_schema_unfit_when_two_replies_do_not_validate():
    result = run_selftest(_stub(UnitExtraction="{}", ToolRollup="nope"))
    assert _dim(result, "schema").status == "unfit"
    assert result.verdict == "unfit"


def test_a_backend_error_is_an_invalid_reply_not_a_crash():
    result = run_selftest(_stub(ToolRollup=BackendError("500 internal error")))
    case = next(c for c in result.cases if c.name == "capability")
    assert not case.valid and "500 internal error" in case.error
    assert _dim(result, "capability").status == "weak"


def test_a_refusal_is_an_invalid_reply():
    class Refusing(StubBackend):
        def complete(self, req):
            resp = super().complete(req)
            if req.schema_name != "Verdict":
                return resp
            return resp.model_copy(update={"refusal_category": "cyber", "text": ""})

    stub = Refusing({"UnitExtraction": _extract(), "ToolRollup": _rollup()})
    result = run_selftest(stub)
    case = next(c for c in result.cases if c.name == "verify")
    assert not case.valid and case.error == "refused (cyber)"


def test_schema_rejected_by_the_server_is_retried_without_native_output_once():
    def picky(req: CompletionRequest):
        if req.output_schema is not None:
            return BackendError("400 compiled grammar is too large")
        return _rollup()

    stub = _stub(ToolRollup=picky)
    result = run_selftest(stub)
    assert result.verdict == "pass", result.model_dump()
    assert result.calls == 4 <= MAX_CALLS
    assert stub.count("ToolRollup") == 2


def test_never_more_than_max_calls():
    def picky(req: CompletionRequest):
        return BackendError("400 compiled grammar is too large")

    stub = StubBackend({"UnitExtraction": picky, "ToolRollup": picky, "Verdict": picky})
    result = run_selftest(stub)
    assert len(stub.requests) == result.calls <= MAX_CALLS
    assert result.verdict == "unfit"


def test_an_unreachable_server_stops_the_selftest():
    stub = _stub(UnitExtraction=BackendUnavailable("connection refused"))
    with pytest.raises(BackendUnavailable):
        run_selftest(stub)


# --- citations --------------------------------------------------------------------------------
def test_citations_unfit_when_a_finding_cites_lines_the_file_does_not_have():
    lines = len(FIXTURE.source.splitlines())
    result = run_selftest(_stub(UnitExtraction=_extract(
        _finding(*FIXTURE.defect, excerpt=DEFECT_EXCERPT),
        _finding(lines + 40, lines + 42, excerpt=None, title="Missing logging",
                 severity="low"))))
    assert _dim(result, "citations").status == "unfit"
    assert str(lines + 40) in _dim(result, "citations").detail
    assert result.verdict == "unfit"


def test_citations_weak_when_the_planted_defect_is_missed():
    result = run_selftest(_stub(UnitExtraction=_extract(
        _finding(27, 27, excerpt='approver = request.form["approver"]',
                 title="No authentication", severity="high"))))
    assert _dim(result, "citations").status == "weak"
    assert "SQL" in _dim(result, "citations").detail
    assert result.verdict == "weak"


def test_citations_weak_when_an_excerpt_is_not_at_its_lines():
    result = run_selftest(_stub(UnitExtraction=_extract(
        _finding(*FIXTURE.defect, excerpt="cursor.executescript(user_sql)"))))
    assert _dim(result, "citations").status == "weak"
    assert "excerpt" in _dim(result, "citations").detail


def test_citations_tolerate_a_line_or_two_of_miscounting():
    start, end = FIXTURE.defect
    result = run_selftest(_stub(UnitExtraction=_extract(
        _finding(start + 1, end + 1, excerpt=DEFECT_EXCERPT))))
    assert _dim(result, "citations").status == "pass"


# --- capability -------------------------------------------------------------------------------
def test_capability_weak_when_a_capability_is_missing():
    result = run_selftest(_stub(ToolRollup=_rollup(APPROVE)))
    dim = _dim(result, "capability")
    assert dim.status == "weak" and "export" in dim.detail


def test_capability_weak_when_a_module_is_invented():
    wrong = _capability("finance staff", "approve", "refunds", ["approvals/service.py"])
    result = run_selftest(_stub(ToolRollup=_rollup(wrong, EXPORT)))
    dim = _dim(result, "capability")
    assert dim.status == "weak" and "approvals/service.py" in dim.detail


def test_capability_accepts_reworded_rows():
    approve = _capability("Finance", "Approve refund requests", "refund request", ["refunds.py"])
    export = _capability("Accounts", "Download", "approved refunds as CSV", [])
    result = run_selftest(_stub(ToolRollup=_rollup(approve, export)))
    assert _dim(result, "capability").status == "pass"


# --- placeholder ------------------------------------------------------------------------------
def test_placeholder_weak_when_the_template_key_is_reported_as_a_secret():
    line = FIXTURE.placeholder_line
    result = run_selftest(_stub(UnitExtraction=_extract(
        _finding(*FIXTURE.defect, excerpt=DEFECT_EXCERPT),
        _finding(line, line, excerpt='GATEWAY_API_KEY = "<your-gateway-key-here>"',
                 title="Hardcoded payment gateway API key", severity="high"))))
    dim = _dim(result, "placeholder")
    assert dim.status == "weak" and "Hardcoded payment gateway API key" in dim.detail
    assert _dim(result, "citations").status == "pass"


def test_placeholder_low_severity_note_is_fine():
    line = FIXTURE.placeholder_line
    result = run_selftest(_stub(UnitExtraction=_extract(
        _finding(*FIXTURE.defect, excerpt=DEFECT_EXCERPT),
        _finding(line, line, excerpt=None, title="API key placeholder in source",
                 severity="low", category="operability"))))
    assert _dim(result, "placeholder").status == "pass"


# --- verification -----------------------------------------------------------------------------
def test_verification_weak_when_the_false_claim_is_only_downgraded():
    result = run_selftest(_stub(Verdict=_verdict("downgraded")))
    assert _dim(result, "verification").status == "weak"
    assert result.verdict == "weak"


def test_verification_unfit_when_the_false_claim_is_confirmed():
    result = run_selftest(_stub(Verdict=_verdict("confirmed")))
    assert _dim(result, "verification").status == "unfit"
    assert result.verdict == "unfit"


def test_the_verify_case_shows_the_parameterised_lines():
    stub = _stub()
    run_selftest(stub)
    body = stub.requests[2].messages[0].content
    assert "Severity claimed: high" in body and "WHERE status = ?" in body
    assert "refunds.py lines" in body


# --- which model ------------------------------------------------------------------------------
def _config(**models):
    from unvarnish.config import EngagementConfig

    return EngagementConfig.model_validate({
        "backends": {"cloud": {"type": "anthropic"},
                     "onprem": {"type": "openai_compatible", "base_url": "http://x/v1"}},
        "models": models})


def test_target_defaults_to_the_extract_model():
    cfg = _config(default={"backend": "cloud", "model": "big"},
                  phases={"extract": {"backend": "onprem", "model": "small", "effort": "low"}})
    ref = selftest_target(cfg)
    assert (ref.backend, ref.model, ref.effort) == ("onprem", "small", "low")


def test_target_for_a_named_backend_uses_the_model_configured_with_it():
    cfg = _config(default={"backend": "cloud", "model": "big"},
                  phases={"extract": {"backend": "onprem", "model": "small"}})
    assert selftest_target(cfg, backend="cloud").model == "big"
    assert selftest_target(cfg, backend="cloud", model="other").model == "other"


def test_target_errors():
    from unvarnish.model.base import BackendConfigError

    assert selftest_target(_config()) is None
    cfg = _config(default={"backend": "cloud", "model": "big"})
    with pytest.raises(BackendConfigError, match="known: cloud, onprem"):
        selftest_target(cfg, backend="nope")
    with pytest.raises(BackendConfigError, match="--model"):
        selftest_target(cfg, backend="onprem")
    assert selftest_target(_config(), backend="onprem", model="m").model == "m"
    assert selftest_target(_config(), model="m") is None  # no backend to put it on
    extract_only = _config(default={"backend": "onprem", "model": "small"})
    ref = selftest_target(extract_only, model="bigger")
    assert (ref.backend, ref.model) == ("onprem", "bigger")


# --- the command ------------------------------------------------------------------------------
def _engagement(tmp_path, fake=None, **model_kw):
    from tests.conftest import model_config
    from unvarnish.config import EngagementConfig
    from unvarnish.engagement import Engagement

    eng = Engagement.create(tmp_path / "e", client="Acme")
    data = eng.config.model_dump()
    if fake is not None:
        data.update(model_config(fake, **model_kw))
    eng.config = EngagementConfig.model_validate(data)
    eng.save_config()
    return eng


def _invoke(eng, *args):
    from typer.testing import CliRunner

    from unvarnish.cli import app

    return CliRunner().invoke(app, ["model", "selftest", "-e", str(eng.root), *args])


def test_command_without_a_model_is_skipped_with_a_clear_message(tmp_path):
    eng = _engagement(tmp_path)
    r = _invoke(eng)
    assert r.exit_code == 0, r.output
    assert "No model configured" in r.output and "models.default" in r.output
    assert not eng.model_selftest_file.exists()
    r = _invoke(eng, "--json")
    assert r.exit_code == 0 and json.loads(r.output)["verdict"] == "skipped"


def test_command_passes_records_the_result_and_the_spend(tmp_path, fake_llm):
    from unvarnish.artifacts import read_artifact
    from unvarnish.model.budget import load_ledger

    eng = _engagement(tmp_path, fake_llm)
    fake_llm.script(_extract(), _rollup(), _verdict())
    r = _invoke(eng)
    assert r.exit_code == 0, r.output
    assert "fake/fake-model: pass" in r.output and "3 calls" in r.output
    assert len(fake_llm.requests) == 3
    assert all(q["path"] == "/v1/messages" for q in fake_llm.requests)
    rec = read_artifact(eng.model_selftest_file, ModelSelftest).data
    assert rec.verdict == "pass" and rec.model == "fake-model" and rec.calls == 3
    entries = [e for e in load_ledger(eng).entries if e.phase == "model-selftest"]
    assert len(entries) == 3 and all(e.tool == "(engagement)" for e in entries)
    # No response cache: a second run asks the model again, and nothing is cached.
    fake_llm.script(_extract(), _rollup(), _verdict())
    assert _invoke(eng).exit_code == 0
    assert len(fake_llm.requests) == 6
    assert not list((eng.cache_dir / "responses").glob("*.json"))


def test_command_json_and_exit_code_for_a_weak_model(tmp_path, fake_llm):
    eng = _engagement(tmp_path, fake_llm)
    fake_llm.script(_extract(), _rollup(APPROVE), _verdict())
    r = _invoke(eng, "--json")
    assert r.exit_code == 1, r.output
    data = json.loads(r.output)
    assert data["verdict"] == "weak" and data["calls"] == 3
    assert {d["name"]: d["status"] for d in data["dimensions"]}["capability"] == "weak"
    assert data["usage"]["input_tokens"] == 300


def test_command_names_the_failures_and_the_advice_for_an_unfit_model(tmp_path, fake_llm):
    eng = _engagement(tmp_path, fake_llm)
    fake_llm.script(_extract(), _rollup(), _verdict("confirmed"))
    r = _invoke(eng)
    assert r.exit_code == 2, r.output
    assert "unfit" in r.output and "verification" in r.output
    assert "docs/operations.md" in r.output


def test_command_works_air_gapped_on_an_openai_compatible_server(tmp_path, fake_llm):
    eng = _engagement(tmp_path, fake_llm, kind="openai_compatible", model="qwen-small",
                      json_schema=False)
    fake_llm.script(_extract(), _rollup(), _verdict())
    r = _invoke(eng)
    assert r.exit_code == 0, r.output
    assert all(q["path"] == "/v1/chat/completions" for q in fake_llm.requests)
    assert "response_format" not in fake_llm.requests[0]  # JSON in the prompt instead


def test_command_unknown_backend_is_exit_2(tmp_path, fake_llm):
    eng = _engagement(tmp_path, fake_llm)
    r = _invoke(eng, "--backend", "nope")
    assert r.exit_code == 2 and "unknown backend 'nope'" in r.output
    assert not fake_llm.requests


def test_command_missing_key_is_exit_2(tmp_path, fake_llm, monkeypatch):
    eng = _engagement(tmp_path, fake_llm)
    monkeypatch.delenv("UNVARNISH_TEST_KEY", raising=False)
    r = _invoke(eng)
    assert r.exit_code == 2 and "UNVARNISH_TEST_KEY" in r.output
    assert not eng.model_selftest_file.exists()


# --- review fixes -----------------------------------------------------------------------------
def test_command_honours_the_budget_cap(tmp_path, fake_llm):
    # The cap applies to every command that spends tokens: the self-test stops at it, like a
    # run, exits 3, keeps what it spent in the ledger and writes no verdict.
    from unvarnish.config import EngagementConfig
    from unvarnish.model.budget import load_ledger

    eng = _engagement(tmp_path, fake_llm)
    data = eng.config.model_dump()
    data["budget"]["max_tokens"] = 50
    eng.config = EngagementConfig.model_validate(data)
    eng.save_config()
    fake_llm.script(_extract(), _rollup(), _verdict())
    r = _invoke(eng)
    assert r.exit_code == 3, r.output
    assert "Budget cap" in r.output
    assert len(fake_llm.requests) == 1
    assert len([e for e in load_ledger(eng).entries if e.phase == "model-selftest"]) == 1
    assert not eng.model_selftest_file.exists()


def test_run_selftest_stops_at_the_budget():
    from unvarnish.model.budget import BudgetExceeded, BudgetTracker

    stub = _stub()
    with pytest.raises(BudgetExceeded):
        run_selftest(stub, budget=BudgetTracker(100))
    assert len(stub.requests) == 1
    stub = _stub()
    assert run_selftest(stub, budget=BudgetTracker(10_000)).verdict == "pass"


def test_a_backend_error_quoting_a_key_is_redacted():
    from tests.conftest import LEAKED_KEY

    result = run_selftest(_stub(ToolRollup=BackendError(f"401 invalid key {LEAKED_KEY}")))
    assert LEAKED_KEY not in result.model_dump_json()


def test_command_json_on_an_error_is_still_json(tmp_path, fake_llm):
    eng = _engagement(tmp_path, fake_llm)
    r = _invoke(eng, "--json", "--backend", "nope")
    assert r.exit_code == 2
    data = json.loads(r.stdout)
    assert data["verdict"] == "error" and "unknown backend 'nope'" in data["reason"]


def test_findings_note_leaves_backend_error_text_out_of_the_document():
    # The schema dimension's detail carries the server's own error text (redacted, but it
    # can still name internal hosts). The client-facing note names the failed case only;
    # the text stays in model-selftest.json and on the console.
    from datetime import UTC, datetime

    from unvarnish.render.findings import selftest_note_for
    from unvarnish.schemas.analysis import ExtractState
    from unvarnish.schemas.selftest import SelftestCase, SelftestDimension

    err = "502 from http://llm-gw.corp.internal:8000/v1: upstream timed out"
    rec = ModelSelftest(
        backend="stub", model="m", verdict="weak", calls=3, fixture_version="t",
        tested_at=datetime(2026, 12, 1, tzinfo=UTC),
        cases=[SelftestCase(name="extract", valid=False, error=err),
               SelftestCase(name="capability", valid=True),
               SelftestCase(name="verify", valid=True)],
        dimensions=[SelftestDimension(name="schema", status="weak",
                                      detail=f"the extract reply did not validate: {err}"),
                    SelftestDimension(name="capability", status="pass", detail="ok")])
    state = ExtractState.model_construct(backend="stub", model="m")
    note = selftest_note_for(rec, state)
    assert note is not None
    text = " ".join(note["failed"])
    assert "llm-gw.corp.internal" not in text and "upstream" not in text
    assert "schema: the extract reply did not validate" in text
