"""UNVAR-200: Anthropic rejects the ToolRollup schema with a 400 "The compiled grammar is too
large", so every tool rollup on Anthropic wasted one call before falling back to JSON-in-prompt.
The Anthropic backend now sends a schema over its measured size limit in the prompt up front;
other backends keep native mode and the fallback."""

import logging

import pytest

from tests.fake_llm import FakeLLM
from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE, UNIT
from tests.test_rollup_tool import TOOL, _rolled
from unvarnish.ask.loop import AskStep
from unvarnish.config import BackendCapabilities
from unvarnish.model.anthropic_backend import (
    NATIVE_SCHEMA_MAX_PROPERTIES,
    AnthropicBackend,
    anthropic_schema_fits,
)
from unvarnish.model.base import (
    BackendError,
    CompletionRequest,
    CompletionResponse,
    Message,
)
from unvarnish.model.cache import CachingBackend
from unvarnish.model.limit import LimitedBackend
from unvarnish.model.refusal import RefusalRetryBackend
from unvarnish.model.structured import (
    complete_structured,
    first_request,
    native_mode,
    schema_properties,
    strict_schema,
)
from unvarnish.phases.base import PhaseStatus
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.schemas.analysis import UnitExtraction
from unvarnish.schemas.comparison import (
    CapabilityNormalisation,
    Consolidation,
    IntegrationGrouping,
)
from unvarnish.schemas.cost import Usage
from unvarnish.schemas.rollup import ModuleRollup
from unvarnish.schemas.toolmodel import DirectoryRollup, ToolRollup
from unvarnish.schemas.verify import Verdict

GRAMMAR_400 = ("The compiled grammar is too large, which would cause performance issues. "
               "Simplify your tool")
# Every schema a run sends with structured output, and the ToolRollup the API rejects.
ACCEPTED = [UnitExtraction, ModuleRollup, DirectoryRollup, Verdict, AskStep,
            CapabilityNormalisation, Consolidation, IntegrationGrouping]


def _grammar_limited(req: CompletionRequest) -> str | Exception:
    """The ToolRollup reply as Anthropic gives it: a 400 for the native schema, else JSON."""
    if req.output_schema is not None:
        return BackendError(f"anthropic: bad request: {GRAMMAR_400}")
    return TOOL


class AnthropicLikeStub(StubBackend):
    """A stub that knows Anthropic's schema size limit, as AnthropicBackend does."""

    name = "anthropic"

    @staticmethod
    def native_schema_ok(schema: dict) -> bool:
        return anthropic_schema_fits(schema)


# --- the schema shape -------------------------------------------------------------------
def _unions(node, defs) -> int:
    if isinstance(node, dict):
        if "$ref" in node:
            return _unions(defs[node["$ref"].split("/")[-1]], defs)
        own = 1 if "anyOf" in node else 0
        return own + sum(_unions(v, defs) for k, v in node.items() if k != "$defs")
    if isinstance(node, list):
        return sum(_unions(x, defs) for x in node)
    return 0


def test_tool_rollup_is_within_the_published_limits_but_over_the_measured_one():
    """Anthropic's published limits (24 optional and 16 union-typed parameters) do not explain
    the rejection: a strict schema has no optional parameter and ToolRollup has 3 unions. Its
    size does: 57 properties once $refs are inlined, against 35 for the largest schema seen
    or kept native (DirectoryRollup) and 26 for UnitExtraction, accepted on every run."""
    s = strict_schema(ToolRollup)
    assert _unions(s, s["$defs"]) <= 16
    assert all(sorted(d["required"]) == sorted(d["properties"])
               for d in [s, *s["$defs"].values()] if d.get("type") == "object")
    assert schema_properties(s) == 57 > NATIVE_SCHEMA_MAX_PROPERTIES
    assert not anthropic_schema_fits(s)
    for cls in ACCEPTED:
        assert schema_properties(strict_schema(cls)) <= NATIVE_SCHEMA_MAX_PROPERTIES, cls
        assert anthropic_schema_fits(strict_schema(cls)), cls


def test_schema_properties_counts_through_refs_and_survives_recursion():
    schema = {"type": "object", "properties": {
        "a": {"type": "string"},
        "b": {"type": "array", "items": {"$ref": "#/$defs/X"}},
        "c": {"anyOf": [{"$ref": "#/$defs/X"}, {"type": "null"}]}},
        "$defs": {"X": {"type": "object", "properties": {
            "p": {"type": "string"}, "self": {"$ref": "#/$defs/X"}}}}}
    assert schema_properties(schema) == 3 + 2 + 2  # X inlined twice; its self-ref once each


# --- the rejection path with the stub backend ---------------------------------------------
def test_stub_reproduces_the_rejection_and_the_fallback(ingested, caplog):
    """A backend that knows no size limit (OpenAI-compatible servers) keeps native mode: when
    the server rejects the schema, the rollup is resent once in JSON-in-prompt mode."""
    eng, tool = ingested
    stub = StubBackend({"UnitExtraction": UNIT, "ModuleRollup": MODULE,
                        "ToolRollup": _grammar_limited})
    ctx = _rolled(eng, tool, stub)
    with caplog.at_level(logging.WARNING, logger="unvarnish.structured"):
        res = RollupToolPhase(backend=stub).run(ctx)
    assert res.status == PhaseStatus.ok, res
    sent = [r for r in stub.requests if r.schema_name == "ToolRollup"]
    assert [r.output_schema is not None for r in sent] == [True, False]  # one wasted call
    assert any("schema rejected" in r.getMessage() for r in caplog.records)


def test_anthropic_sends_the_tool_rollup_schema_in_the_prompt_up_front(ingested, caplog):
    eng, tool = ingested
    stub = AnthropicLikeStub({"UnitExtraction": UNIT, "ModuleRollup": MODULE,
                              "ToolRollup": _grammar_limited})
    ctx = _rolled(eng, tool, stub)
    with caplog.at_level(logging.WARNING, logger="unvarnish.structured"):
        res = RollupToolPhase(backend=stub).run(ctx)
    assert res.status == PhaseStatus.ok, res
    sent = [r for r in stub.requests if r.schema_name == "ToolRollup"]
    assert len(sent) == 1 and sent[0].output_schema is None  # no wasted 400
    assert not any("schema rejected" in r.getMessage() for r in caplog.records)
    # the smaller schemas still go native on the same backend
    assert all(r.output_schema is not None for r in stub.requests
               if r.schema_name in ("UnitExtraction", "ModuleRollup"))


def test_anthropic_backend_never_sends_an_oversized_schema(fake_llm: FakeLLM):
    """Through the real backend and SDK: the fake API answers a native ToolRollup schema with
    the 400 the live run got, so a second request would show a wasted call."""
    def reply(body):
        if "format" in (body.get("output_config") or {}):
            return {"status": 400, "body": {"type": "error", "error": {
                "type": "invalid_request_error", "message": GRAMMAR_400}}}
        return TOOL

    fake_llm.script(reply)
    backend = AnthropicBackend(name="anthropic", model="claude-sonnet-5-5", api_key="test",
                               base_url=fake_llm.url, capabilities=BackendCapabilities(),
                               max_retries=0)
    req = CompletionRequest(system="s", messages=[Message(role="user", content="u")])
    res = complete_structured(backend, req, ToolRollup)
    assert res.parsed.purpose == "Tracks expenses." and res.attempts == 1
    assert len(fake_llm.requests) == 1
    sent = fake_llm.requests[0]
    assert "format" not in (sent.get("output_config") or {})
    assert "JSON schema" in sent["system"][0]["text"]


def test_wrappers_pass_the_limit_through_and_other_backends_keep_native_mode(tmp_path):
    import threading

    anthropic = AnthropicLikeStub()
    wrapped = CachingBackend(LimitedBackend(RefusalRetryBackend(anthropic),
                                            threading.BoundedSemaphore(1)), tmp_path)
    assert not native_mode(wrapped, ToolRollup) and native_mode(wrapped, Verdict)
    assert first_request(wrapped, CompletionRequest(system="s", messages=[]),
                         ToolRollup).output_schema is None
    plain = CachingBackend(StubBackend(), tmp_path)  # OpenAI-compatible: no known limit
    assert native_mode(plain, ToolRollup)
    assert not native_mode(StubBackend(json_schema=False), Verdict)


def test_openai_compatible_backend_keeps_native_mode_for_the_tool_rollup():
    from unvarnish.model.openai_backend import OpenAICompatibleBackend

    backend = OpenAICompatibleBackend(name="onprem", model="m", api_key="none",
                                      base_url="http://127.0.0.1:9/v1",
                                      capabilities=BackendCapabilities())
    assert native_mode(backend, ToolRollup)


@pytest.mark.parametrize("cls", ACCEPTED)
def test_smaller_schemas_stay_native_on_anthropic(cls):
    assert native_mode(AnthropicLikeStub(), cls)


# --- the prose token log ------------------------------------------------------------------
class CachedFirst(StubBackend):
    """The batch answered the first prose call (a cache hit: no tokens); the miscount rewrite
    that follows is an ordinary call that spends tokens."""

    def complete(self, req: CompletionRequest) -> CompletionResponse:
        self.requests.append(req)
        if len(self.requests) == 1:
            return CompletionResponse(text="The review found eight medium severity issues.",
                                      model=self.model, cached=True, usage=Usage())
        return CompletionResponse(text="The review found 13 medium severity issues.",
                                  model=self.model,
                                  usage=Usage(input_tokens=2846, output_tokens=782))


def test_prose_token_log_counts_the_rewrite_that_ran(caplog):
    from unvarnish.model.budget import BudgetTracker
    from unvarnish.render.prose import generate_prose

    facts = {"findings": {"total": 34, "by_severity": {"medium": 13, "low": 18, "info": 3}}}
    stub = CachedFirst()
    with caplog.at_level(logging.DEBUG, logger="unvarnish.prose"):
        out = generate_prose(stub, {"executive_summary": facts}, tone="direct", effort=None,
                             budget=BudgetTracker(None))
    assert out.usage.total() == 2846 + 782
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("prose ")]
    assert lines == ["prose executive_summary: 3628 tokens in 2 calls (1 cached)"]


def test_prose_token_log_for_one_call(caplog):
    from unvarnish.model.budget import BudgetTracker
    from unvarnish.render.prose import generate_prose

    stub = StubBackend({"prose": "A paragraph."})
    with caplog.at_level(logging.DEBUG, logger="unvarnish.prose"):
        generate_prose(stub, {"deployment": {}}, tone="direct", effort=None,
                       budget=BudgetTracker(None))
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("prose ")]
    assert lines == ["prose deployment: 120 tokens in 1 call"]

