"""n8n workflow exports for the UNVAR-232 tests, built as Python objects and dumped as n8n
writes them (two-space indent). Every literal secret is assembled at runtime, so no scanner
reading this repository sees one; MARKERS are the values that must never reach a prompt, an
artifact, a document, an export or `ask`."""

from __future__ import annotations

import json
from pathlib import Path

FLOW = "flow.json"


def _join(*parts: str) -> str:
    return "".join(parts)


# A Bearer token in a header that no built-in rule recognises by its shape.
BEARER = _join("q7Rz", "Lm2v", "Xc9p", "Tw4k")
# A token inside a quoted literal of an `=` expression.
EXPR_TOKEN = _join("9f8a", "7b6c", "5d4e")
# A template literal (backticks) in an expression.
TEMPLATE_TOKEN = _join("tmpl", "Zq81", "Vb7x")
# A filter-rejected password: masked in the view, but raises no finding.
WEAK_PASSWORD = _join("change", "me")
# An api_key URL query value.
QUERY_KEY = _join("qk", "_44Hx", "Pw0Lr", "Te7")
# A secret inside a JSON body string (the generic assignment rule finds it).
BODY_SECRET = _join("bd", "Y6tQ", "w9Re", "Kc3z")
# Values that never enter the view at all.
PIN_VALUE = _join("pinned", "-row-", "Q4b8")
CREDENTIAL_ID = _join("credid", "X7k2", "Lp9m")
WEBHOOK_ID = _join("hookid", "J3n5", "Vt8w")
MARKERS = (BEARER, EXPR_TOKEN, TEMPLATE_TOKEN, WEAK_PASSWORD, QUERY_KEY, BODY_SECRET,
           PIN_VALUE, CREDENTIAL_ID, WEBHOOK_ID)
CREDENTIAL_NAME = "Orders API header"

CODE = ("const total = items.length;\n"
        "for (const item of items) {\n"
        "  item.json.total = total;\n"
        "}\n"
        "return items;")


def node(name: str, type_: str, parameters: dict | None = None, **extra) -> dict:
    out = {"parameters": parameters or {}, "id": f"id-{len(name)}-{abs(hash(name)) % 997}",
           "name": name, "type": type_, "typeVersion": 1, "position": [0, 0]}
    out.update(extra)
    return out


def flow_nodes() -> list[dict]:
    return [
        node("Webhook", "n8n-nodes-base.webhook",
             {"path": "orders", "httpMethod": "POST"}, webhookId=WEBHOOK_ID),
        node("Webhook with auth", "n8n-nodes-base.webhook",
             {"path": "secure", "authentication": "headerAuth"}),
        node("Fetch orders", "n8n-nodes-base.httpRequest", {
            "url": f"https://api.shop-partner.io/v1/orders?api_key={QUERY_KEY}&page=1",
            "sendHeaders": True,
            "headerParameters": {"parameters": [
                {"name": "Authorization", "value": f"Bearer {BEARER}"},
                {"name": "X-Trace", "value": "trace-on"},
            ]},
            "sendBody": True,
            "jsonBody": json.dumps({"customer": "c1", "password": BODY_SECRET}),
        }, credentials={"httpHeaderAuth": {"id": CREDENTIAL_ID, "name": CREDENTIAL_NAME}}),
        node("Internal call", "n8n-nodes-base.httpRequest",
             {"url": "http://10.0.0.5/api/stock"}),
        node("Dynamic call", "n8n-nodes-base.httpRequest", {"url": "={{ $json.target }}"}),
        node("Run script", "n8n-nodes-base.executeCommand",
             {"command": "=ls {{ $json.dir }}"}),
        node("SSH", "n8n-nodes-base.ssh", {"command": "uptime"}),
        node("Transform", "n8n-nodes-base.code", {"jsCode": CODE}),
        node("Set auth", "n8n-nodes-base.set", {
            "password": WEAK_PASSWORD,
            "token": "={{ $json.token }}",
            "apiKey": "={{ $json.items[0].token }}",
            "headers": {"parameters": [
                {"name": "Authorization", "value": f'={{{{ "Bearer " + "{EXPR_TOKEN}" }}}}'},
                {"name": "x-api-key", "value": f"={{{{ `Bearer {TEMPLATE_TOKEN}` }}}}"},
            ]},
        }),
        node("AI Agent", "@n8n/n8n-nodes-langchain.agent", {"text": "={{ $json.q }}"}),
        node("Calculator", "@n8n/n8n-nodes-langchain.toolCalculator"),
        node("Lonely agent", "@n8n/n8n-nodes-langchain.agent", {"text": "hello"}),
        node("Note", "n8n-nodes-base.stickyNote", {"content": "Orders flow"}),
    ]


def flow_connections() -> dict:
    main = {"main": [[{"node": "Fetch orders", "type": "main", "index": 0}]]}
    return {
        "Webhook": main,
        "Fetch orders": {"main": [[{"node": "Transform", "type": "main", "index": 0}]]},
        "Calculator": {"ai_tool": [[{"node": "AI Agent", "type": "ai_tool", "index": 0}]]},
    }


def flow_document(nodes: list[dict] | None = None, connections: dict | None = None) -> dict:
    return {
        "name": "Orders",
        "nodes": flow_nodes() if nodes is None else nodes,
        "connections": flow_connections() if connections is None else connections,
        "pinData": {"Webhook": [{"json": {"row": PIN_VALUE}}]},
        "staticData": {"lastId": PIN_VALUE},
        "meta": {"instanceId": "abc"},
        "settings": {},
    }


def write_flow(path: Path, doc: object | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = flow_document() if doc is None else doc
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def workflow_repo(root: Path) -> Path:
    """A tool of one n8n export, beside ordinary JSON and an unreadable export."""
    root.mkdir(parents=True, exist_ok=True)
    write_flow(root / FLOW)
    return root
