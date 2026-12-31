from __future__ import annotations

from unvarnish.analysis.languages import WINDOWED_LANGUAGES
from unvarnish.phases.base import ToolContext
from unvarnish.render.diagram import context_diagram, module_diagram, to_mermaid
from unvarnish.render.findings import ai_indicators, analysis_mode, generated_at
from unvarnish.render.inputs import RenderInputs
from unvarnish.render.markdown import code_span
from unvarnish.scanners.deployment_exposure import FAMILIES, FAMILY_NOUNS, PIPELINE_FAMILIES
from unvarnish.scanners.deployment_exposure import NAME as DEPLOYMENT
from unvarnish.scanners.hardcoded_infra import OUTPUT_NOTE
from unvarnish.schemas.ai_usage import AIUsage, row_location
from unvarnish.schemas.analysis import UnitKind
from unvarnish.schemas.finding import evidence_location
from unvarnish.schemas.runtime import Place, RuntimeInventory
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.util.plural import plural

TOP_AUTHORS = 5
HARDCODED_ROWS = 30
AI_ROWS = 40
EXPOSURE_TITLES = 3  # finding titles named in the Deployment exposure paragraph
PIPELINE_PATHS = 10  # CI pipeline files named in it (UNVAR-137)
ENV_PLACES = 3  # places shown for one environment variable (UNVAR-253)


def module_mermaid_or_none(tm, diagram=None) -> str | None:
    """The module diagram, or None when the tool model has no module map to draw."""
    if not tm.module_map:
        return None
    return to_mermaid(diagram if diagram is not None else module_diagram(tm))


WORKFLOW_ROLE = "n8n workflow"


def workflow_node_rows(units: list, module_rows: list[dict], digests: dict) -> list[dict]:
    """Each n8n export's nodes, in order, from its units (UNVAR-232). A module row the tool
    rollup gave the export is marked as an n8n workflow, and one is added when the rollup
    left the export out, so the module map always lists it."""
    nodes: dict[str, list[str]] = {}
    for u in units:
        if u.workflow_node is not None and u.workflow_node not in nodes.setdefault(u.path, []):
            nodes[u.path].append(u.workflow_node)
    rows = {r["path"]: r for r in module_rows}
    for path in nodes:
        row = rows.get(path)
        if row is None:
            d = digests.get(path)
            module_rows.append({"path": path, "role": WORKFLOW_ROLE, "depends_on": [],
                                "units": d.units if d else None,
                                "lines": d.lines if d else None,
                                "findings": d.findings if d else None})
        elif WORKFLOW_ROLE not in (row["role"] or ""):
            row["role"] = f"{WORKFLOW_ROLE}: {row['role']}" if row["role"] else WORKFLOW_ROLE
    return [{"path": p, "nodes": names} for p, names in nodes.items()]


def build_architecture_context(ctx: ToolContext, inp: RenderInputs) -> dict:
    tm = inp.tool_model
    running = running_it(inp.runtime)
    if tm is None:  # no model ran, or its rollup failed: what the scanners read (UNVAR-267)
        return {"tool": ctx.meta, "client": ctx.config.client,
                "consultant": ctx.config.consultant, "generated_at": generated_at(), "tm": None,
                "running": running, "hardcoded": hardcoded_rows(inp.scan),
                "ai_services": _ai_services(inp) if uses_ai(inp.ai_usage) else None,
                "agent_setup": inp.scan.agent_setup,
                "analysis_mode": analysis_mode(inp), "no_prose": True,
                "prose_facts": {}, "diagrams": {}}
    digests = {d.path: d for d in inp.modules.modules} if inp.modules else {}
    module_rows = []
    for m in tm.module_map:
        d = digests.get(m.path)
        module_rows.append({"path": m.path, "role": m.role, "depends_on": m.depends_on,
                            "units": d.units if d else None, "lines": d.lines if d else None,
                            "findings": d.findings if d else None})
    units = inp.units
    workflow_nodes = workflow_node_rows(units.units if units else [], module_rows, digests)
    ctx_diagram = context_diagram(tm)
    mod_diagram = module_diagram(tm)
    st = inp.extract_state
    coverage = {
        "units_total": len(units.units) if units else 0,
        "units_done": st.units_done if st else 0,
        "units_failed": st.units_failed if st else 0,
        "windowed": sum(1 for u in units.units if u.kind == UnitKind.window) if units else 0,
        "modules_rolled": len(inp.modules.modules) if inp.modules else 0,
        "modules_failed": len(inp.modules.failed) if inp.modules else 0,
        "modules_without_units": len(inp.modules.skipped) if inp.modules else 0,
        "skipped_split": len(units.skipped) if units else 0,
    }
    hardcoded = hardcoded_rows(inp.scan)
    ai_services = _ai_services(inp)
    git = inp.git
    languages = sorted(inp.census.languages.items(), key=lambda kv: -kv[1])[:8]
    indicators = ai_indicators(git)
    prose_facts = {
        "purpose_and_users": {
            "tool": ctx.meta.name, "purpose": tm.purpose,
            "actors": [a.model_dump() for a in tm.actors],
            "entry_points": [e.model_dump() for e in tm.entry_points],
            "capabilities_count": len(tm.capabilities),
        },
        "deployment": {
            "deployment_assumptions": tm.deployment_assumptions,
            "internal_stack": tm.internal_stack,
            "frameworks_detected": inp.census.frameworks, "languages": dict(languages),
            "external_systems": [s.model_dump(exclude={"modules"})
                                 for s in tm.external_systems],
            "data_stores": [s.model_dump(exclude={"modules"}) for s in tm.data_stores],
        },
        "build_history": {
            "available": git.available, "reason": git.reason,
            "commit_count": git.commit_count,
            "first_commit": git.first_commit.date().isoformat() if git.first_commit else None,
            "last_commit": git.last_commit.date().isoformat() if git.last_commit else None,
            "active_days": git.active_days,
            "authors": [{"name": a.name, "commits": a.commits, "share": round(a.share, 2)}
                        for a in git.authors[:TOP_AUTHORS]],
            "author_count": len(git.authors), "bot_count": len(git.bots),
            "bus_factor": git.bus_factor, "top_author_share": git.top_author_share,
            "large_commits": len(git.large_commits),
            "large_commit_threshold": git.large_commit_threshold,
            "ai_tooling_indicators": indicators,
        },
    }
    return {
        "tool": ctx.meta, "client": ctx.config.client, "consultant": ctx.config.consultant,
        "generated_at": generated_at(), "tm": tm, "census": inp.census, "deps": inp.deps,
        "git": git, "languages": languages, "lines_only": WINDOWED_LANGUAGES,
        "module_rows": module_rows, "workflow_nodes": workflow_nodes,
        "context_mermaid": to_mermaid(ctx_diagram),
        "module_mermaid": module_mermaid_or_none(tm, mod_diagram),
        "module_diagram_note": mod_diagram.note,
        "diagrams": {"context": ctx_diagram, "modules": mod_diagram},
        "coverage": coverage, "ai_indicators": indicators, "hardcoded": hardcoded,
        "ai_services": ai_services, "deployment_exposure": deployment_exposure(inp),
        # The agent setup files and skills (UNVAR-230); None, and no section, without any.
        "agent_setup": inp.scan.agent_setup,
        "running": running, "analysis_mode": analysis_mode(inp), "prose_facts": prose_facts,
    }


def hardcoded_rows(scan: ScannerFindings) -> list[dict]:
    """The "Hardcoded in source" table: each value a finding tagged `hardcoded:` cites, up to
    HARDCODED_ROWS."""
    rows: list[dict] = []
    for f in scan.findings:
        kind = next((t.split(":", 1)[1] for t in f.tags if t.startswith("hardcoded:")), None)
        if kind is None:
            continue
        for e in f.evidence:
            if len(rows) >= HARDCODED_ROWS:
                break
            # A value found in a notebook's output: the note ends "; in cell output",
            # which the location says instead (UNVAR-133).
            value = (e.note or "").removeprefix("value: ")
            output = value.endswith(OUTPUT_NOTE)
            location = evidence_location(e, end=False)
            value = value.removesuffix(OUTPUT_NOTE)
            if len(value) > 1 and value[0] == value[-1] == "`":  # the note's code span
                value = value[1:-1]
            rows.append({"kind": kind, "value": value,
                         "location": f"{location}, output" if output else location})
    return rows


def uses_ai(usage: AIUsage | None) -> bool:
    """Whether the AI services section has anything to list."""
    return usage is not None and bool(usage.services or usage.tool_definitions)


def has_scanner_tables(scan: ScannerFindings) -> bool:
    """Whether the scan alone fills one of the scanner tables: hardcoded values, or agent
    setup files and skills."""
    return bool(hardcoded_rows(scan)) or scan.agent_setup is not None


def running_it(runtime: RuntimeInventory | None) -> dict | None:
    """The "Running it" section (UNVAR-253), from runtime.json alone; None, and no section,
    when there is nothing to show."""
    if runtime is None or runtime.is_empty():
        return None
    commands = [{"what": c.kind, "name": c.name, "command": c.command,
                 "location": f"{c.path}:{c.line}"} for c in runtime.commands]
    env = [{"name": v.name, "places": _places(v.places), "default": v.has_default,
            "documented": ", ".join(map(code_span, v.documented_in[:ENV_PLACES]))
            if v.documented else "set by the system" if v.system else "**no**"}
           for v in runtime.env]
    schedules = [{"what": s.kind, "name": s.name, "expression": s.expression,
                  "location": f"{s.path}:{s.line}"} for s in runtime.schedules]

    def signals(found: list) -> str:
        return "; ".join(f"{s.name} ({code_span(s.path + (f':{s.line}' if s.line else ''))})"
                         for s in found) or "none found"

    health = (f"**Error tracking and tracing:** {signals(runtime.error_tracking)}. "
              f"**Logging:** {signals(runtime.logging)}. **Dockerfile health check:** "
              f"{_places(runtime.healthchecks) or 'none found'}.")
    return {"commands": commands, "env": env, "schedules": schedules, "health": health}


def _places(places: list[Place]) -> str:
    more = len(places) - ENV_PLACES
    return ", ".join(code_span(p.location()) for p in places[:ENV_PLACES]) + (
        f" and {more} more" if more > 0 else "")


def _ai_services(inp: RenderInputs) -> dict | None:
    """The AI services table (UNVAR-91), from ai-usage.json alone; None when not checked."""
    usage = inp.ai_usage
    if usage is None:
        return None
    rows = [{"provider": s.provider + (f" (via {s.via})" if s.via else ""),
             "model": s.model,
             "location": row_location(s.path, s.line, s.vba_module, s.workflow_node),
             "hosting": s.hosting}
            for s in sorted(usage.services, key=lambda s: (s.provider, s.path, s.line))]
    tools = [f"{code_span(row_location(t.path, t.line, t.vba_module, t.workflow_node))} "
             f"({t.kind}{' ' + code_span(t.name) if t.name else ''})"
             for t in usage.tool_definitions]
    more = len(rows) - AI_ROWS
    return {"rows": rows[:AI_ROWS], "more": more if more > 0 else 0,
            "tools": tools[:AI_ROWS], "more_tools": max(0, len(tools) - AI_ROWS)}


def _join(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def deployment_exposure(inp: RenderInputs) -> str:
    """The "Deployment exposure" paragraph (UNVAR-98), from the scan artifact alone, ending
    with the CI pipeline files read, or that there are none (UNVAR-137)."""
    scan = inp.scan
    if DEPLOYMENT not in scan.scanners_run or any(s.name == DEPLOYMENT for s in scan.skipped):
        why = "failed" if DEPLOYMENT in scan.scanners_run else "did not run"
        return (f"Not checked: the {DEPLOYMENT} scanner {why}, so the Compose, Dockerfile, "
                "Kubernetes, Terraform and CI pipeline files were not read.")
    counts = scan.coverage.get(DEPLOYMENT, {})
    if not counts:  # the scanner ran with every family turned off
        return (f"Not checked: every file family is turned off in scanners.{DEPLOYMENT}, so "
                "the Compose, Dockerfile, Kubernetes, Terraform and CI pipeline files were not "
                "read.")
    pipelines = _pipeline_files(scan, counts)
    files = [plural(n, *FAMILY_NOUNS[f]) for f in FAMILIES if (n := counts.get(f, 0))]
    if not files:
        return ("No deployment files (Compose, Dockerfile, Kubernetes manifests, Terraform) "
                "were found, so how the tool is exposed once deployed was not analysed. "
                + pipelines)
    checked = f"The deployment files ({_join(files)}) were checked offline"
    findings = [f for f in scan.findings if f.scanner == DEPLOYMENT]
    if not findings:
        # Pipelines are cleared only when some were read (UNVAR-137).
        ci = (", and no unpinned action or CI image, pull request checkout in a privileged "
              "workflow, untrusted input in a script, broad token permissions, literal CI "
              "secret or `curl | sh`"
              if any(counts.get(f, 0) for f in PIPELINE_FAMILIES) else "")
        return (f"{checked}: no port published on all interfaces or exposed by a "
                "LoadBalancer or NodePort Service, privileged or root container, host PID, "
                "IPC or path, added SYS_ADMIN or ALL capability, literal password or Secret "
                f"value, open ingress or public storage was found{ci}. " + pipelines)
    by_severity = ", ".join(f"{n} {sev}" for sev in dict.fromkeys(f.severity for f in findings)
                            if (n := sum(1 for f in findings if f.severity == sev)))
    shown = [f.title for f in findings[:EXPOSURE_TITLES]]
    more = len(findings) - len(shown)
    listed = "; ".join(shown) + (f"; and {more} more" if more else "")
    return (f"{checked}: {plural(len(findings), 'rule')} matched ({by_severity}), "
            f"{'the most severe: ' if more else ''}{listed}. Each is a finding in findings.md "
            f"with its locations. {pipelines}")


def _pipeline_files(scan, counts: dict[str, int]) -> str:
    """Which CI pipeline files were read, that none were found, or that their families are
    turned off."""
    enabled = [f for f in PIPELINE_FAMILIES if f in counts]
    if not enabled:
        return f"CI pipeline files were not checked (turned off in scanners.{DEPLOYMENT})."
    read = scan.coverage_files.get(DEPLOYMENT, {})
    paths = [p for f in enabled for p in read.get(f, [])]
    if not paths:
        nouns = ", ".join(FAMILY_NOUNS[f][1] for f in enabled)
        return f"No CI pipeline files ({nouns}) were found."
    shown = [code_span(p) for p in paths[:PIPELINE_PATHS]]
    if len(paths) > PIPELINE_PATHS:
        shown.append(f"{len(paths) - PIPELINE_PATHS} more")
    return f"Pipeline files read: {_join(shown)}."
