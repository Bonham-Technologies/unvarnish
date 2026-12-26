from __future__ import annotations

import logging

from unvarnish.analysis.context import prompt_facts, table_cells
from unvarnish.analysis.effort import days_text, effort_text
from unvarnish.analysis.testquality import lines_ratio
from unvarnish.artifacts import read_artifact
from unvarnish.config import EffortDays
from unvarnish.engagement import Engagement
from unvarnish.render.diagram import Diagram, Edge, Node, to_mermaid
from unvarnish.render.findings import generated_at
from unvarnish.schemas.comparison import Comparison, RiskRow
from unvarnish.schemas.delta import Delta

log = logging.getLogger("unvarnish.compare")


def integration_diagram(cmp: Comparison, max_rows: int = 40) -> Diagram:
    rows = cmp.integration_map[:max_rows]
    nodes = [Node(id=f"tool:{t}", label=t, kind="tool") for t in cmp.tools_with_model]
    edges: list[Edge] = []
    for i, r in enumerate(rows):
        nid = f"sys{i}"
        nodes.append(Node(id=nid, label=r.name,
                          kind="store" if r.category == "data_store" else "external"))
        for e in r.entries:
            edges.append(Edge(source=f"tool:{e.tool}", target=nid, label=e.kind))
    note = (f"Showing the {len(rows)} most shared of {len(cmp.integration_map)} systems."
            if len(cmp.integration_map) > max_rows else None)
    return Diagram(title="integration map", nodes=nodes, edges=edges, note=note)


def _pct(v: float | None) -> str:
    return "—" if v is None else f"{v:.0%}"


def _cost_measures(cmp: Comparison, days: EffortDays | None) -> list[tuple[str, list[str]]]:
    """The cost-to-fix rows (UNVAR-42): bands always, engineer-days only once configured."""
    rows = cmp.risk_table
    out = [("Cost to fix (effort bands)",
            [effort_text(r.findings_by_effort) if r.findings_by_effort else "—" for r in rows])]
    if days is not None:
        out.append(("Cost to fix (engineer-days, estimate)",
                    [days_text(r.findings_by_effort, days) if r.findings_by_effort else "—"
                     for r in rows]))
    return out


def ai_services_cell(services: dict[str, list[str]] | None) -> str:
    """Providers by hosting (UNVAR-91), "none found", or "not checked" without the scanner."""
    if services is None:
        return "not checked"
    if not services:
        return "none found"
    return "; ".join(f"{hosting}: {', '.join(names)}" for hosting, names in services.items())


def _test_functions(r: RiskRow) -> str:
    if r.test_lines is None:
        return "—"
    if not r.test_lines and not r.test_functions:
        return "none"
    if r.test_functions is None:
        return "not checked"
    return f"{r.test_functions:,} ({r.assertion_free_tests} / {r.skipped_tests})"


def _review_cell(r: RiskRow) -> str:
    """The review trail measure (UNVAR-234): "no history" without git, "—" in a comparison
    written before the measure."""
    if r.review_history is None:
        return "—"
    if not r.review_history:
        return "no history"
    if r.reviewed_share is None or r.pr_share is None:
        return "no landings"
    return f"{r.reviewed_share:.0%} ({r.pr_share:.0%} by pull request)"


def model_analysis_cell(r: RiskRow) -> str:
    """"no source code" for a tool with no code: no model analysis is missing (UNVAR-265)."""
    if r.model_analysed:
        return "yes"
    return "no source code" if r.has_code is False else "**no**"


def _checked(count: int | None) -> str:
    return "not checked" if count is None else str(count)


def _risk_measures(cmp: Comparison, days: EffortDays | None = None) -> list[dict]:
    rows = cmp.risk_table
    severities = ("critical", "high", "medium", "low", "info")
    measures: list[tuple[str, list[str]]] = [
        ("Model analysis", [model_analysis_cell(r) for r in rows]),
        ("Files analysed", [f"{r.files_analysed:,}" for r in rows]),
        ("Source lines", [f"{r.source_lines:,}" for r in rows]),
        ("Largest file (lines)", [f"{r.largest_file_lines:,}" for r in rows]),
        ("Hotspot files (oversized and most changed)",
         ["—" if r.hotspot_files is None else str(r.hotspot_files) for r in rows]),
        ("Automated tests", ["present" if r.tests_present else "**none**" for r in rows]),
        # What the tests check (UNVAR-180); "—" in a comparison from before the measures.
        ("Test lines per source line",
         ["—" if r.test_lines is None else lines_ratio(r.test_lines, r.source_lines)
          for r in rows]),
        ("Test functions (no assertion / skipped)", [_test_functions(r) for r in rows]),
        ("Secrets in working tree", [str(r.secrets_current) for r in rows]),
        ("Secrets in history", [str(r.secrets_history) for r in rows]),
        ("Client-exposed credentials / open tables",
         ["not checked" if r.client_exposed_credentials is None
          else f"{r.client_exposed_credentials} / {r.open_tables}" for r in rows]),
        ("AI services used", [ai_services_cell(r.ai_services) for r in rows]),
        # What it takes to run the tool (UNVAR-253).
        ("Undocumented env vars", [_checked(r.undocumented_env) for r in rows]),
        ("Schedules", [_checked(r.schedules) for r in rows]),
        ("Bus factor", ["—" if r.bus_factor is None else str(r.bus_factor) for r in rows]),
        ("Top author share", [_pct(r.top_author_share) for r in rows]),
        ("Reviewed (from history)", [_review_cell(r) for r in rows]),
        ("Critical or high findings", [str(r.critical_or_high) for r in rows]),
    ]
    measures += [(f"Findings: {sev}", [str(r.findings_by_severity.get(sev, 0)) for r in rows])
                 for sev in severities if any(r.findings_by_severity.get(sev) for r in rows)]
    measures += _cost_measures(cmp, days)
    measures += [
        ("AI tooling indicators", [str(r.ai_indicators) for r in rows]),
        ("Dependency vulnerabilities", ["not checked" if r.dependency_vulnerabilities is None
                                        else str(r.dependency_vulnerabilities) for r in rows]),
    ]
    return [{"label": label, "cells": values} for label, values in measures]


REVIEW_FIRST_SEVERITIES = ("critical", "high", "medium", "low")
PROSE_EXCLUDED_RISK_FIELDS = {"scanner_findings_by_severity", "reviewed_share", "pr_share",
                              "review_history", "undocumented_env", "schedules", "has_code"}


def review_first_rows(cmp: Comparison) -> list[dict] | None:
    """The review-first order (UNVAR-233): the tools by their scanner findings, most critical
    first, then high, medium and low, ties by tool name; info findings and model findings do
    not count. A tool with no code comes after every tool with some, since there is no code to
    spend the review on (UNVAR-265). None for a comparison written before the counts existed."""
    if any(r.scanner_findings_by_severity is None for r in cmp.risk_table):
        return None

    def counts(r: RiskRow) -> list[int]:
        by_sev = r.scanner_findings_by_severity or {}
        return [by_sev.get(sev, 0) for sev in REVIEW_FIRST_SEVERITIES]

    ranked = sorted(cmp.risk_table, key=lambda r: (r.has_code is False,
                                                   [-n for n in counts(r)], r.tool))
    return [{"order": n, "tool": r.tool,
             **dict(zip(REVIEW_FIRST_SEVERITIES, counts(r), strict=True)),
             "model_analysed": r.model_analysed, "no_code": r.has_code is False}
            for n, r in enumerate(ranked, start=1)]


def shared_code_rows(cmp: Comparison) -> list[dict]:
    """The shared-code table (UNVAR-136), the pairs sharing the most first; pairs scanned
    with different thresholds last."""
    order = {t: n for n, t in enumerate(cmp.tools)}
    rows = sorted(cmp.shared_code or [],
                  key=lambda r: (r.share is None, -(r.share or 0.0),
                                 [order.get(t, 0) for t in r.tools]))
    return [{"tools": r.tools, "smaller": r.smaller,
             "lines": "not comparable" if r.lines is None else f"{r.lines:,}",
             "share": "different thresholds" if r.share is None else f"{r.share:.0%}"}
            for r in rows]


def trend_text(delta: Delta) -> str:
    """One tool's trend since the previous review, for the comparison's tools table."""
    c = delta.counts()
    net = c["new"] - c["resolved"]
    word = ("no change" if not (c["new"] or c["resolved"]) else
            "improved" if net < 0 else "worsened" if net > 0 else "level")
    detail = f"{c['resolved']} resolved, {c['new']} new"
    if c["accepted"]:
        detail += f", {c['accepted']} risk accepted"
    return f"{word} ({detail})"


def tool_trends(eng: Engagement, tools: list[str]) -> dict[str, str]:
    """Trend text per tool that has a delta (`run --baseline`, UNVAR-40); empty without one,
    so the document is unchanged."""
    out: dict[str, str] = {}
    for tool in tools:
        path = eng.tool_paths(tool).delta
        if not path.exists():
            continue
        try:
            out[tool] = trend_text(read_artifact(path, Delta).data)
        except Exception as exc:  # an unreadable delta costs its cell, not the document
            log.warning("ignoring unreadable %s for %s: %r", path.name, tool, exc)
    return out


def build_comparison_context(eng: Engagement, cmp: Comparison) -> dict:
    integration = integration_diagram(cmp)
    matrix_rows = [{
        "name": r.name, "actor": r.actor, "unmapped": r.unmapped, "covered": r.tools_covering,
        "cells": ["; ".join(c.labels) if c.labels else "—" for c in r.cells],
    } for r in cmp.capability_matrix]
    analysis_mode = f"{cmp.backend}/{cmp.model}" if cmp.backend else "scanners only"
    contexts = cmp.contexts or {}
    tools_reviewed: dict = {
        "client": eng.config.client,
        "tools": [s.model_dump() for s in cmp.summaries],
        # The review-first counts (UNVAR-233), the review trail (UNVAR-234) and what it takes
        # to run a tool (UNVAR-253) stay out, so the prose request is the one it was before
        # them and the response cache still answers it.
        "risk": [r.model_dump(exclude=PROSE_EXCLUDED_RISK_FIELDS) for r in cmp.risk_table],
    }
    if contexts:  # facts only, and only when recorded: the payload is otherwise as before
        tools_reviewed["business_context"] = {
            s.tool: prompt_facts(contexts.get(s.tool)) for s in cmp.summaries}
    # Only when there is one, so any other prose request is the one it was (UNVAR-265).
    no_code = [r.tool for r in cmp.risk_table if r.has_code is False]
    if no_code:
        tools_reviewed["tools_with_no_source_code"] = no_code
    prose_facts = {
        "tools_reviewed": tools_reviewed,
        "consolidation_proposal": {
            "tools": [s.tool for s in cmp.summaries],
            "consolidation": cmp.consolidation.model_dump() if cmp.consolidation else None,
            "constraints": cmp.constraints.model_dump() if cmp.constraints else None,
            "shared_capabilities": [r.name for r in cmp.capability_matrix
                                    if r.tools_covering > 1],
            "single_tool_capabilities": [r.name for r in cmp.capability_matrix
                                         if r.tools_covering == 1],
            "shared_systems": [r.name for r in cmp.integration_map if len(r.tools) > 1],
        },
    }
    return {
        "client": eng.config.client, "consultant": eng.config.consultant,
        "generated_at": generated_at(), "cmp": cmp, "tools": cmp.tools,
        "matrix_tools": cmp.tools_with_model, "matrix_rows": matrix_rows,
        "risk_measures": _risk_measures(cmp, eng.config.report.effort_days),
        "integration_mermaid": to_mermaid(integration), "diagrams": {"integration": integration},
        "analysis_mode": analysis_mode, "prose_facts": prose_facts,
        "trends": tool_trends(eng, cmp.tools),
        "shared_code_rows": shared_code_rows(cmp),
        "review_first": review_first_rows(cmp), "no_code": no_code,
        # The business context (UNVAR-135), from comparison.json: Owner, Users and
        # Criticality columns when any tool has one, and the status and notes below them.
        "context_columns": any(c.owner or c.team or c.users is not None or c.criticality
                               for c in contexts.values()),
        "context_cells": {s.tool: table_cells(contexts.get(s.tool)) for s in cmp.summaries},
        "context_notes": [{"tool": t, "status": c.status, "notes": c.notes}
                          for t, c in contexts.items() if c.status or c.notes],
    }
