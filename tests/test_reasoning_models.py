"""Reasoning ("thinking") models on OpenAI-compatible servers (UNVAR-179).

vLLM returns a reasoning model's thinking in the message's `reasoning` field (older releases:
`reasoning_content`) when it runs with a reasoning parser, and inline as a leading
`<think>...</think>` block when it does not; Qwen3 thinks by default and is capped only by
max_tokens. The thinking must never be parsed or cached as the answer, `reasoning: off`
sends the documented switch, the spend shows separately, and the self-test says when
reasoning eats the run. The servers are the fake HTTP server and the stub backend, with the
response shapes the vLLM and Ollama docs show."""

from pathlib import Path

import pytest
from pydantic import BaseModel
from typer.testing import CliRunner

from tests.fake_llm import FakeLLM, openai_completion
from tests.stub_backend import StubBackend
from unvarnish.config import BackendCapabilities, BackendConfig, EngagementConfig
from unvarnish.model.base import CompletionRequest, CompletionResponse, Message
from unvarnish.model.cache import CachingBackend
from unvarnish.model.openai_backend import OpenAICompatibleBackend
from unvarnish.model.reasoning import split_reasoning
from unvarnish.model.structured import (
    StructuredOutputError,
    complete_structured,
    parse_reply,
)
from unvarnish.schemas.cost import Usage


class Ok(BaseModel):
    ok: bool


THINK_WITH_BRACES = ('<think>\nThe schema wants {"ok": bool}. Maybe {"severity": "high"}? '
                     'No: {"ok": true}.\n</think>\n\n{"ok": false}')


# --- stripping ---------------------------------------------------------------------------------
def test_an_inline_think_block_with_braces_is_not_parsed_as_the_answer():
    assert parse_reply(Ok, THINK_WITH_BRACES, "stop") == Ok(ok=False)


@pytest.mark.parametrize("text", [
    '<THINK>{"ok": true}</THINK>{"ok": false}',
    '<Think >{"ok": true}</think >\n{"ok": false}',
    '  \n<think>a</think><think>{"ok": true}</think>\n```json\n{"ok": false}\n```',
    '<think>\n\n</think>\n\n{"ok": false}',  # Qwen3 with thinking switched off
    # A chat template that opens the block itself (DeepSeek-R1, QwQ): only the end is sent.
    'The user wants {"ok": true}? Check again.\n</think>\n\n{"ok": false}',
])
def test_think_block_variants_are_stripped(text):
    assert parse_reply(Ok, text, "stop") == Ok(ok=False)


def test_a_think_tag_inside_the_answer_is_kept():
    answer = '{"note": "the tool strips <think>...</think> blocks"}'
    assert split_reasoning(answer) == (answer, "")
    prose = "The handler strips </think> from replies before logging them."
    assert split_reasoning(prose) == (prose, "")
    assert split_reasoning('<think>plan</think>\n{"a": 1}') == ('{"a": 1}', "plan")


def test_an_unterminated_leading_block_is_all_reasoning_and_names_the_cause():
    text = '<think>\nFirst {"ok": true}, then let me reconsider the whole unit'
    assert split_reasoning(text) == ("", text[len("<think>"):])
    with pytest.raises(ValueError) as err:
        parse_reply(Ok, text, "length")
    msg = str(err.value)
    assert "reasoning" in msg and "reasoning: off" in msg and "truncated" not in msg


# --- the OpenAI-compatible backend ------------------------------------------------------------
def _backend(fake: FakeLLM, **kw) -> OpenAICompatibleBackend:
    return OpenAICompatibleBackend(name="onprem", model="qwen3", api_key="k",
                                   base_url=fake.url + "/v1",
                                   capabilities=BackendCapabilities(), max_retries=0, **kw)


def _req() -> CompletionRequest:
    return CompletionRequest(system="SYS", messages=[Message(role="user", content="hi")],
                             max_tokens=2000)


def _reasoned(content: str | None, *, field: str = "reasoning", reasoning: str = "plan {x}",
              reasoning_tokens: int | None = None, finish_reason: str = "stop",
              completion_tokens: int = 100):
    def reply(body):
        c = openai_completion(content or "", model=body["model"], finish_reason=finish_reason,
                              completion_tokens=completion_tokens)
        c["choices"][0]["message"]["content"] = content
        c["choices"][0]["message"][field] = reasoning
        if reasoning_tokens is not None:
            c["usage"]["completion_tokens_details"] = {"reasoning_tokens": reasoning_tokens}
        return c
    return reply


@pytest.mark.parametrize("field", ["reasoning", "reasoning_content"])
def test_the_servers_reasoning_field_is_kept_out_of_the_answer(fake_llm, field):
    fake_llm.script(_reasoned('{"ok": true}', field=field))
    resp = _backend(fake_llm).complete(_req())
    assert resp.text == '{"ok": true}' and resp.reasoning == "plan {x}"


def test_an_inline_block_is_stripped_before_the_response_cache_keeps_it(fake_llm, tmp_path):
    fake_llm.script(THINK_WITH_BRACES)
    cached = CachingBackend(_backend(fake_llm), tmp_path)
    resp = cached.complete(_req())
    assert resp.text == '{"ok": false}' and "severity" in resp.reasoning
    stored = [p.read_text(encoding="utf-8") for p in tmp_path.glob("*.json")]
    assert len(stored) == 1 and "think" not in stored[0] and "severity" not in stored[0]
    again = cached.complete(_req())
    assert again.cached and again.text == '{"ok": false}' and len(fake_llm.requests) == 1


def test_a_cached_answer_written_with_its_think_block_is_not_reused(tmp_path):
    """Replies cached before UNVAR-179 kept a leading think block in their text: they are
    asked again, and the fresh answer replaces them."""
    class Inner:
        name, model, capabilities = "onprem", "qwen3", BackendCapabilities()
        calls = 0

        def complete(self, req):
            self.calls += 1
            return CompletionResponse(text='{"ok": true}', model="qwen3",
                                      usage=Usage(output_tokens=5))

    inner = Inner()
    cached = CachingBackend(inner, tmp_path)
    tmp_path.mkdir(exist_ok=True)
    old = CompletionResponse(text=THINK_WITH_BRACES, model="qwen3")
    (tmp_path / f"{cached.key(_req())}.json").write_text(old.model_dump_json(), encoding="utf-8")
    resp = cached.complete(_req())
    assert inner.calls == 1 and resp.text == '{"ok": true}' and not resp.cached
    assert cached.complete(_req()).cached and inner.calls == 1


def test_reasoning_tokens_from_usage_are_kept_separately(fake_llm):
    fake_llm.script(_reasoned('{"ok": true}', reasoning_tokens=70))
    resp = _backend(fake_llm).complete(_req())
    assert resp.usage.output_tokens == 100 and resp.usage.reasoning_tokens == 70
    total = resp.usage + Usage(output_tokens=10, reasoning_tokens=5)
    assert total.reasoning_tokens == 75 and total.total() == resp.usage.total() + 10


def test_empty_content_with_reasoning_names_the_cause_not_truncation(fake_llm):
    fake_llm.script(*[_reasoned(None, finish_reason="length", completion_tokens=2000)] * 3)
    with pytest.raises(StructuredOutputError) as err:
        complete_structured(_backend(fake_llm), _req(), Ok)
    msg = str(err.value)
    assert "reasoning" in msg and "backends.onprem.reasoning: off" in msg
    assert "truncated" not in msg
    assert len(fake_llm.requests) == 2  # no repair call: there is no output to repair
    assert fake_llm.requests[1]["max_tokens"] > fake_llm.requests[0]["max_tokens"]


def test_reasoning_only_reply_from_the_stub_also_names_the_backend():
    stub = StubBackend({"Ok": "<think>still going"})
    with pytest.raises(StructuredOutputError) as err:
        complete_structured(stub, _req(), Ok)
    assert "backends.stub.reasoning: off" in str(err.value)


# --- reasoning: off ---------------------------------------------------------------------------
def test_reasoning_default_sends_nothing_extra(fake_llm):
    fake_llm.script('{"ok": true}')
    _backend(fake_llm).complete(_req())
    sent = fake_llm.requests[0]
    assert "chat_template_kwargs" not in sent and "reasoning_effort" not in sent


def test_reasoning_off_sends_the_vllm_and_ollama_switches(fake_llm):
    fake_llm.script('{"ok": true}')
    _backend(fake_llm, reasoning="off",
             extra_body={"chat_template_kwargs": {"custom": 1}, "top_k": 20}).complete(_req())
    sent = fake_llm.requests[0]
    assert sent["chat_template_kwargs"] == {"enable_thinking": False, "custom": 1}
    assert sent["reasoning_effort"] == "none" and sent["top_k"] == 20


def test_a_server_that_refuses_reasoning_effort_none_is_asked_again_without_it(fake_llm):
    """vLLM releases before the "none" effort reject it with a 400; the template switch is
    enough there."""
    fake_llm.script({"status": 400, "body": {"error": {
        "message": "1 validation error: reasoning_effort: Input should be 'low', 'medium' or "
                   "'high'", "type": "BadRequestError"}}}, '{"ok": true}', '{"ok": true}')
    b = _backend(fake_llm, reasoning="off")
    assert b.complete(_req()).text == '{"ok": true}'
    b.complete(_req())
    first, retry, later = fake_llm.requests
    assert first["reasoning_effort"] == "none"
    assert "reasoning_effort" not in retry and "reasoning_effort" not in later
    assert later["chat_template_kwargs"] == {"enable_thinking": False}


def test_concurrent_requests_refused_for_reasoning_effort_are_all_asked_again(fake_llm):
    """Units run in parallel: every request already in flight when the first 400 arrives
    carries reasoning_effort too, and each must be resent without it, not fail its unit."""
    import threading

    both_sent = threading.Barrier(2, timeout=10)
    refused = {"error": {"message": "reasoning_effort: Input should be 'low', 'medium' or "
                                    "'high'", "type": "BadRequestError"}}

    def reply(body):
        if "reasoning_effort" in body:
            both_sent.wait()  # both requests went out before either 400 came back
            return {"status": 400, "body": refused}
        return '{"ok": true}'

    fake_llm.script(*([reply] * 4))
    b = _backend(fake_llm, reasoning="off")
    results: list[str] = []
    errors: list[Exception] = []

    def call():
        try:
            results.append(b.complete(_req()).text)
        except Exception as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=call) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert errors == [] and results == ['{"ok": true}', '{"ok": true}']
    assert sum("reasoning_effort" in r for r in fake_llm.requests) == 2


def test_a_400_naming_reasoning_effort_after_it_was_dropped_is_not_retried(fake_llm):
    refused = {"status": 400, "body": {"error": {"message": "reasoning_effort: bad",
                                                 "type": "BadRequestError"}}}
    fake_llm.script(refused, refused)
    b = _backend(fake_llm, reasoning="off")
    from unvarnish.model.base import BackendError
    with pytest.raises(BackendError, match="bad request"):
        b.complete(_req())
    assert len(fake_llm.requests) == 2  # once with the field, once without, then it fails


def test_reasoning_setting_is_validated_and_off_survives_yaml(tmp_path: Path):
    from unvarnish.config import ConfigError, load_config

    assert BackendConfig(type="openai_compatible", base_url="http://x/v1").reasoning == "default"
    path = tmp_path / "engagement.yaml"
    path.write_text("schema_version: 1\nbackends:\n  onprem:\n    type: openai_compatible\n"
                    "    base_url: http://llm/v1\n    reasoning: off\n", encoding="utf-8")
    assert load_config(path).backends["onprem"].reasoning == "off"
    with pytest.raises(ValueError, match="default"):
        BackendConfig(type="openai_compatible", base_url="http://x/v1", reasoning="low")
    with pytest.raises(ValueError, match="openai_compatible"):
        BackendConfig(type="anthropic", reasoning="off")
    path.write_text(path.read_text(encoding="utf-8").replace("off", "on"), encoding="utf-8")
    with pytest.raises(ConfigError, match="reasoning"):
        load_config(path)


def test_build_backend_passes_the_setting(fake_llm):
    from unvarnish.model.registry import build_backend

    cfg = BackendConfig(type="openai_compatible", base_url=fake_llm.url + "/v1", reasoning="off")
    fake_llm.script('{"ok": true}')
    build_backend("onprem", cfg, "qwen3").complete(_req())
    assert fake_llm.requests[0]["chat_template_kwargs"] == {"enable_thinking": False}


# --- spend --------------------------------------------------------------------------------------
def test_cost_and_phase_messages_show_reasoning_separately(tmp_path):
    from datetime import UTC, datetime

    from unvarnish.cli import app
    from unvarnish.engagement import Engagement
    from unvarnish.model.budget import record_cost
    from unvarnish.schemas.cost import CostEntry, tokens_text

    assert tokens_text(Usage(input_tokens=10, output_tokens=5)) == "15 tokens"
    assert tokens_text(Usage(input_tokens=1000, output_tokens=900, reasoning_tokens=800)) == \
        "1,900 tokens (800 of the output reasoning)"
    eng = Engagement.create(tmp_path / "e")
    record_cost(eng, CostEntry(tool="x", phase="extract", backend="onprem", model="qwen3",
                               usage=Usage(input_tokens=1_000, output_tokens=9_000),
                               at=datetime.now(UTC)))
    r = CliRunner().invoke(app, ["cost", "-e", str(eng.root)])
    assert r.exit_code == 0 and "reasoning" not in r.output  # unchanged without reasoning
    record_cost(eng, CostEntry(tool="x", phase="verify", backend="onprem", model="qwen3",
                               usage=Usage(input_tokens=1_000, output_tokens=9_000,
                                           reasoning_tokens=7_654),
                               at=datetime.now(UTC)))
    r = CliRunner().invoke(app, ["cost", "-e", str(eng.root)], env={"COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert "reasoning" in r.output and "7,654" in r.output
    assert "7,654 of the output reasoning" in r.output


# --- the self-test ------------------------------------------------------------------------------
def _selftest_stub(reasoning_tokens: int, output_tokens: int = 1000) -> StubBackend:
    from tests.test_model_selftest import _extract, _rollup, _verdict

    class Reasoning(StubBackend):
        def _reply(self, req):
            resp = super()._reply(req)
            return resp.model_copy(update={"usage": Usage(
                input_tokens=100, output_tokens=output_tokens,
                reasoning_tokens=reasoning_tokens)})

    stub = Reasoning({"UnitExtraction": _extract(), "ToolRollup": _rollup(),
                      "Verdict": _verdict()})
    stub.name = "onprem"
    return stub


def test_selftest_reports_the_reasoning_share_and_warns_above_the_threshold():
    from unvarnish.model.selftest import REASONING_WARN_SHARE, run_selftest

    assert REASONING_WARN_SHARE == 0.5
    heavy = run_selftest(_selftest_stub(800))
    assert heavy.verdict == "pass"  # a warning, not a verdict
    assert heavy.reasoning_tokens == 2400 and heavy.reasoning_share == pytest.approx(0.8)
    assert heavy.reasoning_warning and "80%" in heavy.reasoning_warning
    assert "backends.onprem.reasoning: off" in heavy.reasoning_warning
    light = run_selftest(_selftest_stub(300))
    assert light.reasoning_share == pytest.approx(0.3) and light.reasoning_warning is None
    none = run_selftest(_selftest_stub(0))
    assert none.reasoning_share is None and none.reasoning_warning is None


def test_selftest_estimates_reasoning_the_server_does_not_count(fake_llm):
    from tests.test_model_selftest import _extract, _rollup, _verdict
    from unvarnish.model.selftest import run_selftest

    thinking = "Let me look at each line of the module carefully. " * 300
    fake_llm.script(*[_reasoned(r, reasoning=thinking, completion_tokens=5000)
                      for r in (_extract(), _rollup(), _verdict())])
    result = run_selftest(_backend(fake_llm))
    assert result.verdict == "pass", result.model_dump()
    assert result.reasoning_estimated and result.reasoning_share > 0.5
    assert "estimated" in result.reasoning_warning


def test_selftest_case_error_names_reasoning_that_used_the_allowance():
    from tests.test_model_selftest import _rollup, _verdict
    from unvarnish.model.selftest import run_selftest

    stub = StubBackend({"UnitExtraction": "<think>The first route reads", "ToolRollup": _rollup(),
                        "Verdict": _verdict()})
    result = run_selftest(stub)
    case = next(c for c in result.cases if c.name == "extract")
    assert not case.valid and "reasoning: off" in case.error


def test_selftest_command_prints_the_share_and_warning(tmp_path, fake_llm):
    from tests.conftest import model_config
    from tests.test_model_selftest import _extract, _rollup, _verdict
    from unvarnish.cli import app
    from unvarnish.engagement import Engagement

    eng = Engagement.create(tmp_path / "e", client="Acme")
    eng.config = EngagementConfig.model_validate(
        {**eng.config.model_dump(), **model_config(fake_llm, kind="openai_compatible")})
    eng.save_config()
    fake_llm.script(*[_reasoned(r, reasoning_tokens=90, completion_tokens=100)
                      for r in (_extract(), _rollup(), _verdict())])
    r = CliRunner().invoke(app, ["model", "selftest", "-e", str(eng.root)],
                           env={"UNVARNISH_TEST_KEY": "k", "COLUMNS": "200"})
    assert r.exit_code == 0, r.output
    assert "90%" in r.output and "backends.fake.reasoning: off" in r.output
    from unvarnish.artifacts import read_artifact
    from unvarnish.schemas.selftest import ModelSelftest

    rec = read_artifact(eng.model_selftest_file, ModelSelftest).data
    assert rec.reasoning_tokens == 270 and rec.reasoning_share == pytest.approx(0.9)
