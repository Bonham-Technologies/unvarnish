"""A JSON-in-prompt request shows its schema once (UNVAR-211): every system template that
already prints it through `{{SCHEMA}}` gets the short instruction, never the schema again;
native structured-output requests keep their exact text, so their cache keys do not move."""

import json

import pytest
from pydantic import BaseModel

from unvarnish.ask.loop import AskStep
from unvarnish.config import BackendCapabilities
from unvarnish.model.base import CompletionRequest, Message
from unvarnish.model.prompts import ask, compare, extract, rollup, verify
from unvarnish.model.structured import (
    JSON_IN_PROMPT_SHORT,
    JSON_IN_PROMPT_SUFFIX,
    first_request,
    strict_schema,
)
from unvarnish.schemas.analysis import Unit, UnitExtraction, UnitKind
from unvarnish.schemas.comparison import (
    CapabilityNormalisation,
    Consolidation,
    IntegrationGrouping,
)
from unvarnish.schemas.finding import Evidence, Finding, Source
from unvarnish.schemas.rollup import ModuleRollup
from unvarnish.schemas.toolmodel import DirectoryRollup, ToolRollup
from unvarnish.schemas.verify import Verdict


class _Backend:
    name = "b"
    model = "m"

    def __init__(self, json_schema: bool) -> None:
        self.capabilities = BackendCapabilities(json_schema=json_schema)


def _unit() -> Unit:
    return Unit(id="u1", tool="t", module_id="app.py", path="app.py", language="python",
                kind=UnitKind.function, name="main", line_start=1, line_end=2, byte_start=0,
                byte_end=10, token_estimate=3, split_method="structural")


def _finding() -> Finding:
    return Finding(tool="t", category="security", severity="high", title="T", summary="s",
                   impact="i", remediation="r", source=Source.model, model="m",
                   confidence=0.9, evidence=[Evidence(path="a.py", line_start=1, line_end=1)])


def _cases() -> dict[str, tuple[CompletionRequest, type[BaseModel]]]:
    facts = rollup.ToolFacts(tool="t", languages={}, frameworks=[], files_analysed=1,
                             source_lines=1)
    return {
        "extract": (extract.build_extract_request(_unit(), "pass", frameworks=[],
                                                  neighbourhood=[], effort=None),
                    UnitExtraction),
        "module rollup": (rollup.build_module_rollup_request("a.py", "python", 2, [], [], None),
                          ModuleRollup),
        "directory rollup": (rollup.build_directory_rollup_request("", [], None),
                             DirectoryRollup),
        "tool rollup": (rollup.build_tool_rollup_request(facts, [], [], None), ToolRollup),
        "verify": (verify.build_verify_request(_finding(), ["1 | x"], None), Verdict),
        "normalise": (compare.build_normalise_request({}, None), CapabilityNormalisation),
        "consolidate": (compare.build_consolidate_request([], [], [], None), Consolidation),
        "integrate": (compare.build_integrate_request([], None), IntegrationGrouping),
        "ask": (ask.build_ask_request(ask.build_ask_system("summary", 5),
                                      [Message(role="user", content="q")], None), AskStep),
    }


CASES = sorted(_cases())


def _schema_copies(system: str, cls: type[BaseModel]) -> int:
    schema = strict_schema(cls)
    return (system.count(json.dumps(schema, indent=1, sort_keys=True))
            + system.count(json.dumps(schema)))


@pytest.mark.parametrize("name", CASES)
def test_prompt_mode_request_shows_the_schema_once(name):
    req, cls = _cases()[name]
    sent = first_request(_Backend(json_schema=False), req, cls)
    assert sent.output_schema is None
    assert _schema_copies(sent.system, cls) == 1
    assert JSON_IN_PROMPT_SUFFIX not in sent.system
    assert sent.system == req.system + JSON_IN_PROMPT_SHORT


@pytest.mark.parametrize("name", CASES)
def test_native_mode_request_is_unchanged(name):
    req, cls = _cases()[name]
    sent = first_request(_Backend(json_schema=True), req, cls)
    # Exactly the built request with the schema attached: no field added or changed, so the
    # response cache key of every structured-output call stays as it was.
    assert sent == req.model_copy(update={"output_schema": strict_schema(cls),
                                          "schema_name": cls.__name__})
    assert sent.system == req.system


def test_a_system_without_the_schema_still_gets_it_in_prompt_mode():
    class Out(BaseModel):
        name: str

    req = CompletionRequest(system="Summarise.", messages=[Message(role="user", content="go")])
    sent = first_request(_Backend(json_schema=False), req, Out)
    assert sent.system == "Summarise." + JSON_IN_PROMPT_SUFFIX + json.dumps(strict_schema(Out))
