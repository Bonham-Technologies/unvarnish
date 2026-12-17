"""n8n workflow exports read node by node (UNVAR-232)."""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.n8n_fixtures import (
    BEARER,
    CODE,
    CREDENTIAL_NAME,
    EXPR_TOKEN,
    FLOW,
    MARKERS,
    QUERY_KEY,
    TEMPLATE_TOKEN,
    WEAK_PASSWORD,
    flow_document,
    node,
    workflow_repo,
    write_flow,
)
from tests.stub_backend import StubBackend
from tests.test_rollup_modules import MODULE
from tests.test_rollup_tool import DIRECTORY, TOOL
from tests.test_verify import _unit_reply
from unvarnish.analysis import workflows
from unvarnish.analysis.workbooks import read_file_bytes, read_file_text
from unvarnish.analysis.workflows import (
    expression_literals,
    is_workflow_candidate,
    load_workflow,
    workflow_problem,
)
from unvarnish.artifacts import read_artifact
from unvarnish.ask.index import build_index, unit_label
from unvarnish.ask.tools import AskTools
from unvarnish.export.findings_data import csv_text, load_findings, sarif_documents
from unvarnish.model.budget import BudgetTracker
from unvarnish.phases.base import PhaseRunner, build_context
from unvarnish.phases.extract import ExtractPhase
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.rollup_modules import RollupModulesPhase
from unvarnish.phases.rollup_tool import RollupToolPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.split import SplitPhase
from unvarnish.phases.verify import VerifyPhase
from unvarnish.schemas.analysis import UnitsIndex
from unvarnish.schemas.finding import Evidence, compute_finding_id, evidence_location
from unvarnish.schemas.inventory import Census
from unvarnish.schemas.scan import ScannerFindings

ROOT = Path(__file__).resolve().parents[1]
UNIT_NODES = ["Webhook", "Webhook with auth", "Fetch orders", "Internal call", "Dynamic call",
              "Run script", "SSH", "Transform", "Set auth", "AI Agent", "Calculator",
              "Lonely agent"]


# --- the view ---------------------------------------------------------------------------------

def test_the_view_has_one_block_per_node_and_code_verbatim(tmp_path):
    wf = load_workflow(write_flow(tmp_path / FLOW))
    assert wf is not None
    assert [n.name for n in wf.nodes] == [*UNIT_NODES, "Note"]
    code = wf.node("Transform")
    assert code.source == CODE + "\n" and code.language == "javascript"
    assert wf.view_line("Transform", 3) is not None
    assert wf.locate(wf.view_line("Transform", 3)) == ("Transform", 3)
    lines = wf.view.split("\n")
    assert lines[wf.view_line("Transform", 1) - 1] == "const total = items.length;"
    fetch = json.loads(wf.node("Fetch orders").source)
    assert fetch["type"] == "n8n-nodes-base.httpRequest"
    assert fetch["credentials"] == {"httpHeaderAuth": CREDENTIAL_NAME}
    assert fetch["connects_to"] == [{"node": "Transform", "as": "main"}]
    assert wf.view.endswith("\n")
    for absent in ("pinData", "staticData", "instanceId", "webhookId", '"id"', '"position"'):
        assert absent not in wf.view, absent
    assert wf.evidence(FLOW, wf.view_line("Transform", 2)) == Evidence(
        path=FLOW, workflow_node="Transform", line_start=2, line_end=2)
    assert [n.name for n in wf.unit_nodes] == UNIT_NODES  # the sticky note is no unit


def test_every_literal_under_a_secret_name_is_masked(tmp_path):
    wf = load_workflow(write_flow(tmp_path / FLOW))
    for marker in MARKERS:
        assert marker not in wf.view, marker
    shown = json.loads(wf.node("Set auth").source)["parameters"]
    assert shown["token"] == "={{ $json.token }}"  # a pure reference stays
    assert shown["apiKey"] == "={{ $json.items[0].token }}"  # an index is no literal
    assert shown["password"].startswith("[") and len(shown["password"]) == len(WEAK_PASSWORD)
    headers = shown["headers"]["parameters"]
    assert headers[0]["name"] == "Authorization" and "Bearer" not in headers[0]["value"]
    assert headers[1]["value"].startswith("[masked")  # a template literal
    fetch = json.loads(wf.node("Fetch orders").source)["parameters"]
    assert "api_key=[" in fetch["url"] and "page=1" in fetch["url"]
    assert fetch["headerParameters"]["parameters"][1]["value"] == "trace-on"
    secrets = {(s.node, s.parameter): s.plausible for s in wf.secrets}
    assert secrets[("Set auth", "password")] is False  # masked, but no finding
    assert secrets[("Fetch orders", "headerParameters.parameters[0].value")] is True
    assert secrets[("Set auth", "headers.parameters[0].value")] is True
    assert secrets[("Set auth", "headers.parameters[1].value")] is True
    assert ("Set auth", "token") not in secrets and ("Set auth", "apiKey") not in secrets
    values = {v for s in wf.secrets for v in s.values}
    assert {BEARER, EXPR_TOKEN, TEMPLATE_TOKEN} <= values


@pytest.mark.parametrize(("expr", "literal"), [
    ("={{ $json.token }}", False),
    ("={{ $json.items[0].token }}", False),
    ("={{ $json.items[ 12 ].token }}", False),
    ("={{ $credentials.x }}", False),
    ("=  {{ $json.a }}  ", False),
    ('={{ "Bearer " + "abc" }}', True),
    ("={{ `Bearer abc123` }}", True),
    ("={{ 'abc' }}", True),
    ("={{ $json.a + 42 }}", True),
    ("=Bearer {{ $json.token }}", True),
    ("={{ $json.a", True),  # unclosed: cannot be classified
    ('={{ "unterminated }}', True),
    ("=plain", True),
    ("={{ $json.a?.[0] }}", False),
    ("={{ $json.list[0][1].b }}", False),
    ("={{ $items()[1].json.t }}", False),
    ("={{ [999912345678] }}", True),  # an array literal, not an index
    ("={{ $json.a || [42] }}", True),
    ("={{ $json.a /* old-token */ }}", True),  # a comment or regex: cannot be classified
    ("={{ /abc123/.source }}", True),
])
def test_expression_literals(expr, literal):
    assert expression_literals(expr)[0] is literal


def test_a_webhook_id_never_enters_the_view_even_as_a_path(tmp_path):
    # n8n's default webhook path is the node's webhookId: the URL anyone may call
    hook = "-".join(("3f2a9c1e", "7b4d", "4e8a", "9c2f", "1a2b3c4d5e6f"))
    nodes = [node("Hook", "n8n-nodes-base.webhook", {"path": hook, "httpMethod": "POST"},
                  webhookId=hook),
             node("Call self", "n8n-nodes-base.httpRequest",
                  {"url": f"https://n8n.example.com/webhook/{hook}"})]
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(nodes, {})))
    assert wf is not None and hook not in wf.view
    assert json.loads(wf.node("Hook").source)["parameters"]["httpMethod"] == "POST"
    assert not wf.secrets  # hidden, but no literal secret


@pytest.mark.parametrize(("node_type", "parameters"), [
    ("n8n-nodes-base.httpRequest",
     {"url": "https://a.example.com/x", "specifyHeaders": "json",
      "jsonHeaders": '={\n  "Authorization": "Bearer %s"\n}'}),
    ("n8n-nodes-base.httpRequest",
     {"url": "https://a.example.com/x", "jsonHeaders": '{"Cookie": "session=%s"}'}),
    ("n8n-nodes-base.httpRequest",
     {"url": "https://a.example.com/x", "jsonBody": '{"password": "%s", "a": 1}'}),
    ("n8n-nodes-base.executeCommand",
     {"command": "curl -H 'Authorization: Bearer %s' https://a.example.com/x"}),
    ("n8n-nodes-base.httpRequest",  # a JavaScript object: a bare key
     {"url": "https://a.example.com/x", "jsonHeaders": "={{ { Authorization: 'Bearer %s' } }}"}),
    ("n8n-nodes-base.httpRequest",  # single quotes around key and value
     {"url": "https://a.example.com/x", "jsonHeaders": "={{ {'Authorization': 'Bearer %s'} }}"}),
    ("n8n-nodes-base.httpRequest",  # a template literal
     {"url": "https://a.example.com/x", "jsonHeaders": "={{ { Authorization: `Bearer %s` } }}"}),
    ("n8n-nodes-base.httpRequest",
     {"url": "https://a.example.com/x", "jsonHeaders": "={{ { \"x-api-key\": '%s' } }}"}),
    ("n8n-nodes-base.httpRequest",
     {"url": "https://a.example.com/x", "jsonBody": "={{ { password: '%s', a: 1 } }}"}),
    ("n8n-nodes-base.httpRequest",  # a form body: the name opens the string
     {"url": "https://a.example.com/x", "body": "client_secret=%s&grant_type=x"}),
])
def test_a_secret_header_or_key_inside_a_string_is_masked(tmp_path, node_type, parameters):
    token = "".join(("hz", "Q81v", "Lw3p", "Rt6m"))
    params = {k: (v % token if "%s" in v else v) for k, v in parameters.items()}
    nodes = [node("N", node_type, params)]
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(nodes, {})))
    assert wf is not None and token not in wf.view
    assert any(s.plausible and any(token in v for v in s.values) for s in wf.secrets)


@pytest.mark.parametrize("parameters", [
    {"options": {"headers": {"Authorization": "Bearer %s"}}},
    {"headers": {"authorization": "%s"}},
    {"headers": {"X-API-Key": "%s"}},
    {"headers": {"Cookie": "sid=%s"}},
    {"headers": {"Proxy-Authorization": "Basic %s"}},
])
def test_an_auth_header_as_a_key_is_masked(tmp_path, parameters):
    token = "".join(("hz", "Q81v", "Lw3p", "Rt6m"))
    params = json.loads(json.dumps(parameters).replace("%s", token))
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(
        [node("N", "n8n-nodes-base.httpRequest", {"url": "https://a.example.com/x", **params})],
        {})))
    assert wf is not None and token not in wf.view
    (secret,) = [s for s in wf.secrets if any(token in v for v in s.values)]
    assert secret.plausible and secret.header is not None
    assert secret.header.lower() in workflows.SECRET_HEADERS


@pytest.mark.parametrize("name", ["=Authorization", " Authorization ", "= api_key"])
def test_a_pair_name_is_read_as_n8n_sends_it(tmp_path, name):
    token = "".join(("hz", "Q81v", "Lw3p", "Rt6m"))
    params = {"headerParameters": {"parameters": [{"name": name, "value": f"Bearer {token}"}]}}
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(
        [node("N", "n8n-nodes-base.httpRequest", params)], {})))
    assert wf is not None and token not in wf.view


def test_an_auth_header_as_a_key_with_a_pure_reference_stays(tmp_path):
    params = {"headers": {"Authorization": "={{ $json.auth }}"}}
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(
        [node("N", "n8n-nodes-base.httpRequest", params)], {})))
    shown = json.loads(wf.node("N").source)["parameters"]
    assert shown["headers"]["Authorization"] == "={{ $json.auth }}"
    assert not wf.secrets


@pytest.mark.parametrize("prefix", ["", "https://", "="])
def test_an_external_http_finding_shows_no_more_of_the_url_than_the_view(tmp_path, prefix):
    from types import SimpleNamespace

    from unvarnish.scanners.n8n import N8nScanner

    token = "".join(("gh", "p_", "aB3dE5fG7hJ9", "kL1mN3pQ5rS7", "tU9vW1xY3zA5"))
    nodes = [node("H", "n8n-nodes-base.httpRequest",
                  {"url": f"{prefix}api.example.com/{token}/x"})]
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(nodes, {})))
    assert wf is not None and token not in wf.view
    f = N8nScanner()._http(SimpleNamespace(options={}, tool="t"), FLOW, wf.nodes[0])
    assert f is not None and token not in f.summary and "://`" not in f.summary
    # The host and the start of the path stay readable (a regex, not a substring test).
    assert re.search(r"(?<![\w.])api\.example\.com/", f.summary)


def test_a_pure_reference_inside_a_json_string_stays(tmp_path):
    nodes = [node("N", "n8n-nodes-base.httpRequest",
                  {"url": "https://a.example.com/x",
                   "jsonHeaders": '={"Authorization": "{{ $json.auth }}", "X-Trace": "on"}'})]
    wf = load_workflow(write_flow(tmp_path / FLOW, flow_document(nodes, {})))
    shown = json.loads(wf.node("N").source)["parameters"]["jsonHeaders"]
    assert shown == '={"Authorization": "{{ $json.auth }}", "X-Trace": "on"}'
    assert not wf.secrets


# --- what is and is not a workflow ------------------------------------------------------------

def test_other_json_is_never_parsed(tmp_path):
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps({"nodes": [{"type": "custom.thing", "name": "a"}],
                                 "connections": {}}), encoding="utf-8")
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"name": "n8n-nodes-x", "nodes": [], "connections": {}}),
                   encoding="utf-8")
    plain = tmp_path / "data.json"
    plain.write_text('{"a": 1}', encoding="utf-8")
    other = tmp_path / "other.json"  # a candidate's markers, not the shape
    other.write_text(json.dumps({"nodes": "n8n-nodes-base.x", "connections": []}),
                     encoding="utf-8")
    foreign = tmp_path / "foreign.json"  # the markers and the shape, no n8n node type
    foreign.write_text(json.dumps(
        {"nodes": [{"type": "custom.thing", "name": "a",
                    "parameters": {"note": "n8n-nodes-base.webhook", "password": "x"}}],
         "connections": {}}), encoding="utf-8")
    assert is_workflow_candidate(foreign)
    assert not is_workflow_candidate(pkg) and not is_workflow_candidate(plain)
    for path in (graph, pkg, plain, other, foreign):
        assert load_workflow(path) is None and workflow_problem(path) is None
        assert read_file_text(path) == path.read_text(encoding="utf-8")


def _unreadable(tmp_path: Path, kind: str) -> Path:
    path = tmp_path / f"{kind}.json"
    if kind == "truncated":
        path.write_text(json.dumps(flow_document(), indent=2)[:-60], encoding="utf-8")
    elif kind == "array":
        path.write_text(json.dumps([flow_document()]), encoding="utf-8")
    elif kind == "duplicate":
        nodes = [node("A", "n8n-nodes-base.set"), node("A", "n8n-nodes-base.set")]
        write_flow(path, flow_document(nodes, {}))
    elif kind == "badname":
        write_flow(path, flow_document([node("A\nB", "n8n-nodes-base.set")], {}))
    return path


@pytest.mark.parametrize(("kind", "why"), [
    ("truncated", "not valid JSON"), ("array", "--separate"),
    ("duplicate", "two nodes named"), ("badname", "node name"),
])
def test_an_unreadable_workflow_says_why_and_reads_as_before(tmp_path, kind, why):
    path = _unreadable(tmp_path, kind)
    assert load_workflow(path) is None
    assert why in (workflow_problem(path) or "")
    assert read_file_bytes(path) == path.read_bytes()


def test_limits_refuse_the_workflow(tmp_path, monkeypatch):
    path = write_flow(tmp_path / FLOW)
    monkeypatch.setattr(workflows, "MAX_WORKFLOW_BYTES", 100)
    assert "larger than 100 bytes" in (workflow_problem(path) or "")
    monkeypatch.setattr(workflows, "MAX_WORKFLOW_BYTES", 64_000_000)
    monkeypatch.setattr(workflows, "MAX_NODES", 3)
    path2 = write_flow(tmp_path / "f2.json")
    assert "more than 3 nodes" in (workflow_problem(path2) or "")


@pytest.mark.parametrize("first", ["unvarnish.analysis.workbooks", "unvarnish.scanners.secrets",
                                   "unvarnish.analysis.workflows"])
def test_importing_any_module_first_works(first):
    code = f"import {first}; import unvarnish.analysis.workflows as w; print(w.LANGUAGE)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=ROOT, check=False)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "n8n"


# --- the pipeline -----------------------------------------------------------------------------

def mixed_repo(root: Path) -> Path:
    workflow_repo(root)
    (root / "graph.json").write_text(json.dumps(
        {"nodes": [{"type": "custom.thing", "name": "a", "parameters": {"password": "x"}}],
         "connections": {}}, indent=2), encoding="utf-8")
    (root / "package.json").write_text(json.dumps({"name": "tool", "version": "1.0.0"}),
                                       encoding="utf-8")
    (root / "shape.json").write_text(json.dumps(
        {"nodes": "n8n-nodes-base.x", "connections": []}), encoding="utf-8")
    _unreadable(root, "truncated")
    _unreadable(root, "array")
    (root / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    return root


@pytest.fixture
def wf_tool(engagement, tmp_path):
    ingest_tool(engagement, "orders", str(mixed_repo(tmp_path / "orders")), "files")
    return engagement, "orders"


def _scan(eng, tool):
    ctx = build_context(eng, tool)
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase()]).run(ctx)
    return ctx


def test_inventory_reads_the_workflow_as_n8n_source(wf_tool):
    ctx = _scan(*wf_tool)
    census = read_artifact(ctx.paths.census, Census).data
    recs = {r.path: r for r in census.files}
    flow = recs[FLOW]
    assert (flow.classification, flow.language) == ("source", "n8n")
    wf = load_workflow(ctx.source_root / FLOW)
    assert flow.bytes == len(wf.view_bytes) and flow.lines == wf.view.count("\n")
    for other in ("graph.json", "package.json", "shape.json", "truncated.json", "array.json"):
        assert (recs[other].language, recs[other].classification) == ("json", "config")
    notes = "\n".join(census.notes)
    assert ("truncated.json: n8n workflow not read node by node (not valid JSON"
            in notes)
    assert "array.json: n8n workflow not read node by node (" in notes
    for other in ("graph.json", "package.json", "shape.json", FLOW):
        assert f"{other}:" not in notes


def test_the_inventory_hash_changes_only_for_tools_with_a_candidate(engagement, tmp_path):
    import unvarnish.phases.inventory as inv

    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "a.py").write_text("x = 1\n", encoding="utf-8")
    (plain / "graph.json").write_text('{"nodes": [], "connections": {}}', encoding="utf-8")
    deps = tmp_path / "deps"
    write_flow(deps / "node_modules" / "pkg" / "flow.json")  # inside a dependency dir
    (deps / "a.py").write_text("x = 1\n", encoding="utf-8")
    ingest_tool(engagement, "plain", str(plain), "files")
    ingest_tool(engagement, "deps", str(deps), "files")
    ingest_tool(engagement, "flows", str(workflow_repo(tmp_path / "flows")), "files")
    phase = InventoryPhase()
    hashes = {}
    for tool in ("plain", "deps", "flows"):
        ctx = build_context(engagement, tool)
        hashes[tool] = phase.inputs_hash(ctx)
        saved = inv.WORKFLOW_READER
        inv.WORKFLOW_READER = saved + "-changed"
        try:
            hashes[tool + "-changed"] = phase.inputs_hash(ctx)
        finally:
            inv.WORKFLOW_READER = saved
    assert hashes["plain"] == hashes["plain-changed"]
    assert hashes["deps"] == hashes["deps-changed"]
    assert hashes["flows"] != hashes["flows-changed"]


def test_the_inventory_is_fresh_for_a_candidate_that_is_no_workflow(engagement, tmp_path):
    # the markers but not an export's shape: a candidate before it is read and after
    root = tmp_path / "t"
    root.mkdir()
    (root / "graph.json").write_text(json.dumps(
        {"nodes": [{"type": "custom.thing", "name": "a"}], "connections": {},
         "note": "n8n-nodes-base.x"}), encoding="utf-8")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    ingest_tool(engagement, "t", str(root), "files")
    statuses = []
    for _ in range(3):
        workflows._cache.clear()  # a new process
        workflows._not_candidates.clear()
        (result,) = PhaseRunner([InventoryPhase()]).run(build_context(engagement, "t"))
        statuses.append(result.status.value)
    assert statuses == ["ok", "skipped", "skipped"]
    ctx = build_context(engagement, "t")
    assert load_workflow(ctx.source_root / "graph.json") is None
    assert is_workflow_candidate(ctx.source_root / "graph.json")  # read, still a candidate


def test_each_node_is_a_unit(wf_tool):
    ctx = _scan(*wf_tool)
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    units = [u for u in index.units if u.path == FLOW]
    assert [u.workflow_node for u in units] == UNIT_NODES
    code = next(u for u in units if u.workflow_node == "Transform")
    assert code.language == "javascript" and code.cell_lines()[0] == 1
    assert next(u for u in units if u.workflow_node == "Webhook").language == "n8n"
    wf = load_workflow(ctx.source_root / FLOW)
    for u in units:
        n = wf.node(u.workflow_node)
        assert n.byte_start <= u.byte_start < u.byte_end <= n.byte_end
    skipped = {s.path: s.reason for s in index.skipped}
    assert "not valid JSON" in skipped["truncated.json"] and "array.json" in skipped
    assert not any(u.path in ("truncated.json", "array.json") for u in index.units)
    assert "workflow_node" not in next(u for u in index.units
                                       if u.path == "app.py").model_dump()


RULES = {
    "webhook_no_auth": ("Webhook", "high"),
    "command_execution": ("Run script", "high"),
    "literal_secret": ("Fetch orders", "critical"),
    "external_http": ("Fetch orders", "low"),
    "agent_tools": ("AI Agent", "medium"),
}


def test_each_rule_cites_the_file_and_node(wf_tool):
    ctx = _scan(*wf_tool)
    findings = [f for f in read_artifact(ctx.paths.scanner_findings,
                                         ScannerFindings).data.findings if f.scanner == "n8n"]
    by_rule: dict[str, list] = {}
    for f in findings:
        rule = next(t for t in f.tags if t in RULES)
        by_rule.setdefault(rule, []).append(f)
    assert set(by_rule) == set(RULES)
    for rule, (name, severity) in RULES.items():
        hit = [f for f in by_rule[rule]
               if evidence_location(f.evidence[0]).startswith(f'{FLOW}, node "{name}"')]
        assert hit and hit[0].severity == severity, rule
    cited = {r: {f.evidence[0].workflow_node for f in fs} for r, fs in by_rule.items()}
    assert cited["webhook_no_auth"] == {"Webhook"}  # the authenticated one is not
    assert "Internal call" not in cited["external_http"]
    assert "Dynamic call" in cited["external_http"]
    fetch = next(f for f in by_rule["external_http"]
                 if f.evidence[0].workflow_node == "Fetch orders")
    assert CREDENTIAL_NAME in fetch.summary  # credential names are shown
    assert cited["agent_tools"] == {"AI Agent"}  # the agent without tools is not
    assert {f.severity for f in by_rule["command_execution"]} == {"high", "medium"}
    secrets = {f.evidence[0].workflow_node for f in by_rule["literal_secret"]}
    assert secrets == {"Fetch orders", "Set auth"}
    assert len(by_rule["literal_secret"]) == 5  # header, query key, body, expression, template
    agent = by_rule["agent_tools"][0]
    assert [e.workflow_node for e in agent.evidence] == ["AI Agent", "Calculator"]
    text = ctx.paths.scanner_findings.read_text(encoding="utf-8")
    assert not any(m in text for m in MARKERS)


def test_ordinary_json_is_split_and_scanned_as_on_main(wf_tool, monkeypatch):
    ctx = _scan(*wf_tool)
    others = ("graph.json", "package.json", "shape.json")

    def snapshot(c):
        units = read_artifact(c.paths.units_index, UnitsIndex).data.units
        found = read_artifact(c.paths.scanner_findings, ScannerFindings).data.findings
        return ([u.model_dump() for u in units if u.path in others],
                sorted((f.id, f.title) for f in found
                       if any(e.path in others for e in f.evidence)))

    before = snapshot(ctx)
    assert before[0]  # they are split
    monkeypatch.setattr(workflows, "_load", lambda path: None)
    ctx2 = build_context(*wf_tool)
    PhaseRunner([ScanPhase(), SplitPhase()]).run(ctx2, force=True)
    assert snapshot(ctx2) == before


def _verdict(req) -> str:
    return json.dumps({"verdict": "confirmed", "reason": "checked the lines"})


def test_no_literal_value_reaches_any_prompt_artifact_document_or_ask(wf_tool):
    eng, tool = wf_tool
    stub = StubBackend({"UnitExtraction": _unit_reply, "ModuleRollup": MODULE,
                        "ToolRollup": TOOL, "DirectoryRollup": DIRECTORY, "Verdict": _verdict,
                        "prose": lambda req: "PROSE"})
    ctx = build_context(eng, tool, budget=BudgetTracker(None))
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), SplitPhase(),
                 ExtractPhase(backend=stub), RollupModulesPhase(backend=stub),
                 RollupToolPhase(backend=stub), VerifyPhase(backend=stub),
                 RenderPhase(backend=stub)]).run(ctx)
    prompts = [m.content for r in stub.requests for m in r.messages] + \
              [r.system or "" for r in stub.requests]
    unit_prompts = [r.messages[0].content for r in stub.requests
                    if r.schema_name == "UnitExtraction"]
    assert any("items.length" in p and 'node "Transform", lines 1-5 of the node' in p
               for p in unit_prompts)
    for marker in MARKERS:
        assert not any(marker in p for p in prompts), marker

    for path in ctx.paths.root.rglob("*"):
        if path.is_relative_to(ctx.source_root):
            continue  # the tool's own files hold the values
        if path.is_file() and path.suffix in (".json", ".md", ".csv", ".sarif"):
            text = path.read_text(encoding="utf-8", errors="replace")
            assert not any(m in text for m in MARKERS), (path, text[:200])

    architecture = (ctx.paths.docs / "architecture.md").read_text(encoding="utf-8")
    row = next(line for line in architecture.splitlines() if line.startswith(f"| `{FLOW}`"))
    assert "n8n workflow" in row
    nodes_line = next(line for line in architecture.splitlines()
                      if line.startswith(f"**Nodes of `{FLOW}`:**"))
    for name in UNIT_NODES:
        assert name in nodes_line, name

    findings = (ctx.paths.docs / "findings.md").read_text(encoding="utf-8")
    assert f'{FLOW}, node "Webhook"' in findings
    assert CREDENTIAL_NAME in (ctx.source_root / FLOW).read_text(encoding="utf-8")
    not_analysed = findings.split("## Not analysed", 1)[1].split("\n## ", 1)[0]
    assert "truncated.json: n8n workflow not read node by node" in not_analysed

    exported = load_findings(ctx.paths)
    rows = list(csv.DictReader(io.StringIO(csv_text(exported))))
    assert any(r["Path"] == FLOW and r["Lines"].startswith('node "Webhook"') for r in rows)
    sarif = json.dumps(sarif_documents(tool, exported))
    assert '"workflowNode": "Webhook"' in sarif

    tools = AskTools(eng, build_index(eng))
    hits = tools.grep_source(r"items\.length", tool=tool)["matches"]
    assert {"path": FLOW, "node": "Transform", "line": 1,
            "text": "const total = items.length;"} in hits
    assert tools.grep_source(re.escape(CREDENTIAL_NAME), tool=tool)["matches"]
    for marker in MARKERS:  # the unreadable exports read as plain JSON, as on main
        hits = tools.grep_source(re.escape(marker), tool=tool)["matches"]
        assert not [h for h in hits if h["path"] == FLOW], marker
    index = read_artifact(ctx.paths.units_index, UnitsIndex).data
    unit = next(u for u in index.units if u.workflow_node == "Transform")
    shown = tools.get_unit(unit.id)
    assert shown["node"] == "Transform" and shown["lines"] == [1, 5]
    assert unit_label(unit) == f'{FLOW}, node "Transform", lines 1-5'
    for u in index.units:
        got = json.dumps(tools.get_unit(u.id))
        assert not any(m in got for m in MARKERS)


# --- masking for prompts ----------------------------------------------------------------------

def test_a_gitleaks_line_in_a_code_node_masks_its_view_lines(tmp_path):
    from unvarnish.scanners.secret_mask import ToolSecrets, view_lines_flagged

    path = write_flow(tmp_path / FLOW)
    raw = path.read_text(encoding="utf-8")
    wf = load_workflow(path)
    n = next(i for i, line in enumerate(raw.split("\n"), start=1) if '"jsCode"' in line)
    code = {wf.view_line("Transform", i) for i in range(1, 6)}
    lines = view_lines_flagged(raw, wf.view, [(n, n)], code)
    first = wf.view_line("Transform", 1)
    assert [(first + i, first + i) for i in range(5)] == lines
    secrets = ToolSecrets(flagged={FLOW: [(n, n)]}, view_flagged={FLOW: (wf.view, lines)})
    shown = secrets.mask_text(FLOW, wf.view)
    assert "items.length" not in shown and shown.count("\n") == wf.view.count("\n")


def test_a_skipped_workflow_still_masks_its_values_elsewhere(tmp_path):
    from unvarnish.scanners.secret_mask import load_tool_secrets
    from unvarnish.schemas.inventory import CensusTotals, FileRecord

    write_flow(tmp_path / FLOW)
    (tmp_path / "app.py").write_text(f'x = "{BEARER}"\ny = "{QUERY_KEY}"\n', encoding="utf-8")
    census = Census(tool="t", totals=CensusTotals(), files=[
        FileRecord(path=FLOW, bytes=6_000_000, lines=1, language="n8n",
                   classification="source", excluded=False, exclusion_reason=None),
        FileRecord(path="app.py", bytes=10, lines=2, language="python",
                   classification="source", excluded=False, exclusion_reason=None)])
    secrets = load_tool_secrets(tmp_path, census, tmp_path / "missing.json")
    shown = secrets.mask_text("app.py", (tmp_path / "app.py").read_text(encoding="utf-8"))
    assert BEARER not in shown and QUERY_KEY not in shown
    assert WEAK_PASSWORD not in secrets.values  # not plausible: never shared


def test_non_code_blocks_give_no_duplication_segment(tmp_path):
    from unvarnish.scanners.duplication import DuplicationScanner

    write_flow(tmp_path / FLOW)
    scanner = DuplicationScanner()
    scanner._memo, scanner._unavailable, scanner._cached = {}, set(), {}
    segs = scanner._segments(tmp_path, FLOW, "n8n")
    assert [s.language for s in segs] == ["javascript"]


def test_workflow_node_is_left_out_of_other_evidence_and_ids():
    e = Evidence(path="a.py", line_start=3)
    assert "workflow_node" not in e.model_dump()
    plain = compute_finding_id("t", "security", "x", e)
    assert plain == compute_finding_id("t", "security", "x", Evidence(path="a.py",
                                                                      line_start=3))
    placed = Evidence(path="a.py", line_start=3, workflow_node="N")
    assert compute_finding_id("t", "security", "x", placed) != plain
    assert evidence_location(placed) == 'a.py, node "N", line 3'
    assert evidence_location(Evidence(path="a.py", workflow_node="N")) == 'a.py, node "N"'


# --- the record -------------------------------------------------------------------------------

def test_the_record_names_the_new_input_type():
    fragment = (ROOT / "changelog.d" / "UNVAR-232.md").read_text(encoding="utf-8")
    assert fragment.startswith("- ") and "n8n" in fragment
    decisions = (ROOT / "docs" / "decisions.md").read_text(encoding="utf-8")
    assert "n8n workflows node by node (UNVAR-232)" in decisions
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "n8n" in readme.split("## Install", 1)[0]
    assert "| `n8n` |" in readme
