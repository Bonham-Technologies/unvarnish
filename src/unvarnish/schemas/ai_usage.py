"""The AI services a tool's own code uses (UNVAR-91): `inventory/ai-usage.json`."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from unvarnish.schemas.finding import node_label

Hosting = Literal["hosted", "local", "unknown"]


class AIService(BaseModel):
    """One provider (and model, when named) at one place in the code."""

    provider: str
    model: str | None = None  # the model id, when the code names one
    hosting: Hosting
    path: str
    line: int
    # In a macro workbook (UNVAR-181): the VBA module, with `line` then a line within it.
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # In an n8n export (UNVAR-232): the node, with `line` then a line within its block.
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # How the code reaches it when that differs from the provider: "OpenAI SDK" for a local
    # server called through the OpenAI client, "LangChain" for a framework adapter.
    via: str | None = None
    detected_by: Literal["import", "endpoint", "model id", "dependency"]


class AICall(BaseModel):
    """A call that sends a request to a model."""

    path: str
    line: int
    # In a macro workbook (UNVAR-181): the VBA module, with `line` then a line within it.
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # In an n8n export (UNVAR-232): the node, with `line` then a line within its block.
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)
    provider: str | None = None
    bounded: bool = True  # a token cap or a timeout was found for it


class AIToolDefinition(BaseModel):
    """A tool (function schema) handed to a model, or an agent that calls tools."""

    path: str
    line: int
    # In a macro workbook (UNVAR-181): the VBA module, with `line` then a line within it.
    vba_module: str | None = Field(default=None, exclude_if=lambda v: v is None)
    # In an n8n export (UNVAR-232): the node, with `line` then a line within its block.
    workflow_node: str | None = Field(default=None, exclude_if=lambda v: v is None)
    kind: Literal["tool", "agent"]
    name: str | None = None


def row_location(path: str, line: int, vba_module: str | None = None,
                 workflow_node: str | None = None) -> str:
    """`path:12`, or `path, Module1, line 12` in a macro workbook (UNVAR-181), or
    `path, node "Fetch orders", line 12` in an n8n export (UNVAR-232)."""
    if workflow_node:
        return f"{path}, node {node_label(workflow_node)}, line {line}"
    return f"{path}, {vba_module}, line {line}" if vba_module else f"{path}:{line}"


class AIUsage(BaseModel):
    tool: str
    services: list[AIService] = Field(default_factory=list)
    calls: list[AICall] = Field(default_factory=list)
    tool_definitions: list[AIToolDefinition] = Field(default_factory=list)

    def providers_by_hosting(self) -> dict[str, list[str]]:
        """Distinct providers per hosting kind, for the comparison's risk table."""
        out: dict[str, set[str]] = {}
        for s in self.services:
            out.setdefault(s.hosting, set()).add(s.provider)
        return {k: sorted(v) for k, v in sorted(out.items())}
