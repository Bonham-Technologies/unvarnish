"""Business context per tool (UNVAR-135): owner, team, users, criticality, status and notes
from `context` in engagement.yaml, as the consultant's interviews give them.

No model calls, and no model output ever changes them: the comparison, the brief and the
candidate verdicts read them from the configuration. They reach model prompts only as facts
in the existing payloads (`prompt_facts`), and the owner's name never does. With nothing
recorded every function here returns nothing, so an engagement without context hashes,
renders and exports as before."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from unvarnish.config import EngagementConfig, ToolBusinessContext
from unvarnish.schemas.finding import Category, Effort, Evidence, Finding, Severity, Source

if TYPE_CHECKING:
    from unvarnish.engagement import Engagement

NOT_RECORDED = "not recorded"
OWNER_TITLE = "No named owner recorded"
CONTEXT_SCANNER = "business_context"  # the `scanner` of findings derived from the context
# Joins the render inputs hash of a tool that gets the owner finding: bump when its text
# changes, so the findings documents that show it are rewritten.
OWNER_FINDING_VERSION = "2026-12-07.1"
CRITICALITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def recorded_context(config: EngagementConfig) -> dict[str, ToolBusinessContext]:
    """The context recorded for the engagement's tools, in engagement order; entries with
    nothing set and entries for tools the engagement does not have are left out."""
    return {t: c for t in config.tools
            if (c := config.context.get(t)) is not None and not c.is_empty()}


def context_part(config: EngagementConfig) -> list[str]:
    """The recorded context in an engagement phase's inputs hash (`compare`, `render_brief`):
    only when there is some, so an engagement without it hashes as before."""
    rec = recorded_context(config)
    if not rec:
        return []
    return [json.dumps({t: c.model_dump(mode="json") for t, c in rec.items()},
                       sort_keys=True)]


def criticality_rank(criticality: str | None) -> int:
    """High first, then medium, low and not recorded."""
    return CRITICALITY_ORDER.get(criticality or "", len(CRITICALITY_ORDER))


def owner_finding(tool: str) -> Finding:
    return Finding(
        tool=tool, category=Category.process, severity=Severity.low, title=OWNER_TITLE,
        summary=("The engagement's business context (`context` in `engagement.yaml`) names "
                 "no owner for this tool, while it records context for the tools under "
                 "review."),
        impact=("Nobody is on record as accountable for the tool: for fixing its findings, "
                "approving changes, or deciding whether it is kept, merged or retired."),
        remediation=("Find the person accountable for the tool and record them under "
                     f"`context.{tool}.owner` in `engagement.yaml`, or raise the missing "
                     "owner with the client as a finding in its own right."),
        evidence=[Evidence(path=".", note="engagement.yaml: context")], effort=Effort.S,
        source=Source.scanner, scanner=CONTEXT_SCANNER, tags=["business-context"])


def context_findings(tool: str, config: EngagementConfig) -> list[Finding]:
    """The findings the business context implies for one tool: "No named owner recorded"
    when the engagement records context for any of its tools (this one included) and none
    names this tool's owner. Nothing when no context is recorded."""
    rec = recorded_context(config)
    if not rec or tool not in config.tools:
        return []
    own = rec.get(tool)
    return [] if own is not None and own.owner else [owner_finding(tool)]


def owner_part(config: EngagementConfig, tool: str) -> list[str]:
    """The owner finding in the tool's render inputs hash: only when the tool gets it, so
    another tool's context reruns this tool's render only when it adds or removes the
    finding here."""
    return [f"owner-finding|{OWNER_FINDING_VERSION}"] if context_findings(tool, config) else []


def users_text(users: int | str | None) -> str:
    if users is None:
        return NOT_RECORDED
    return f"{users:,}" if isinstance(users, int) else users


def show_columns(config: EngagementConfig) -> bool:
    """Whether the brief and comparison show Owner, Users and Criticality columns: when any
    tool has one of them (or a team, shown with its owner)."""
    return any(c.owner or c.team or c.users is not None or c.criticality
               for c in recorded_context(config).values())


def table_cells(ctx: ToolBusinessContext | None) -> dict[str, str]:
    """The Owner, Users and Criticality cells for one tool, as plain text (the template
    escapes them): "not recorded" for each missing value."""
    c = ctx or ToolBusinessContext()
    owner = c.owner or NOT_RECORDED
    if c.team:
        owner += f" ({c.team})"
    return {"owner": owner, "users": users_text(c.users),
            "criticality": c.criticality or NOT_RECORDED}


def prompt_facts(ctx: ToolBusinessContext | None) -> dict | None:
    """The context a model prompt may carry for one tool: every field but the owner's name,
    which no model call needs, replaced by whether one is recorded. None when nothing is."""
    if ctx is None or ctx.is_empty():
        return None
    out: dict = {k: v for k, v in ctx.model_dump(mode="json", exclude={"owner"}).items()
                 if v is not None}
    out["owner_recorded"] = bool(ctx.owner)
    return out


def prompt_line(ctx: ToolBusinessContext | None) -> str:
    """One tool's business context for the consolidation request."""
    if ctx is None or ctx.is_empty():
        return NOT_RECORDED
    parts = [f"{k} {v}" for k, v in (("criticality", ctx.criticality),
                                       ("status", ctx.status), ("users", ctx.users),
                                       ("team", ctx.team)) if v is not None]
    parts.append("owner recorded" if ctx.owner else "no owner recorded")
    if ctx.notes:
        parts.append("notes: " + " ".join(ctx.notes.split()))
    return "; ".join(parts)


def verdict_fact(ctx: ToolBusinessContext | None) -> str:
    """The verdict's facts line for an engagement that records context."""
    if ctx is None or ctx.is_empty():
        return f"business context {NOT_RECORDED}"
    parts = [f"{k} {v}" for k, v in (("criticality", ctx.criticality),
                                       ("status", ctx.status), ("users", ctx.users))
             if v is not None]
    parts.append("owner recorded" if ctx.owner else "no owner recorded")
    return "business context: " + ", ".join(parts)


def context_warnings(eng: Engagement) -> list[str]:
    """One line naming the `context` entries for tools the engagement does not have."""
    names = set(eng.tool_names())
    strays = sorted(t for t in eng.config.context if t not in names)
    if not strays:
        return []
    return [f"context: no tool named {', '.join(strays)} in this engagement; that context is "
            "used nowhere"]
