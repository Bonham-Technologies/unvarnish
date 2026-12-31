from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime
from pathlib import PurePosixPath

from unvarnish.analysis.advisories import is_malicious
from unvarnish.analysis.datafiles import analysed_files, is_unread_text
from unvarnish.analysis.effort import (
    BANDS,
    NOT_ESTIMATED,
    day_range,
    effort_counts,
    fmt_days,
)
from unvarnish.analysis.hotspots import code_churn, code_files
from unvarnish.analysis.languages import WINDOWED_LANGUAGES, Classification
from unvarnish.analysis.testquality import INLINE_TEST_LANGS, count_test_lines, lines_ratio
from unvarnish.config import EffortDays
from unvarnish.phases.base import ToolContext
from unvarnish.render.inputs import RenderInputs
from unvarnish.render.markdown import code_span, plain_text
from unvarnish.scanners.client_exposure import exposure_counts
from unvarnish.scanners.dependencies import MALICIOUS_TAG, exploit_data_age_warning
from unvarnish.scanners.end_of_life import data_age_warning, eol_counts
from unvarnish.scanners.secrets import credential_counts, is_history_finding
from unvarnish.schemas.analysis import ExtractState, UnitKind
from unvarnish.schemas.delta import Delta, DeltaEntry, DeltaStatus
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    Finding,
    Severity,
    Source,
    Verification,
    evidence_location,
)
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, Dependencies
from unvarnish.schemas.rollup import ModulesIndex
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.selftest import ModelSelftest, SelftestDimension
from unvarnish.schemas.toolmodel import ToolModel
from unvarnish.schemas.verify import ModelFindings
from unvarnish.util.plural import plural

EXAMPLES_PER_REASON = 5
LANGUAGES_SHOWN = 8
HEADLINE_FINDINGS = 12
FAILED_UNITS_SHOWN = 10
TOO_LARGE_BYTES = 5_000_000


def _severity_groups(findings: list[Finding]) -> list[tuple[str, list[Finding]]]:
    groups: dict[Severity, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.severity].append(f)
    return [(sev.value, groups[sev]) for sev in sorted(groups, key=SEVERITY_ORDER.__getitem__)]


def _compact(detail_from: str) -> list[str]:
    """Severities rendered one row each: everything below `detail_from`."""
    floor = SEVERITY_ORDER[Severity(detail_from)]
    return [s.value for s in Severity if SEVERITY_ORDER[s] > floor]


def exploit_rank(f: Finding) -> tuple[int, float]:
    """Known malicious packages first (UNVAR-176: malware is already an attack, so no exploit
    likelihood orders it), then known exploited (CISA KEV), then by EPSS; findings without
    exploit data rank as neither, so without a bundle the order is what it always was
    (UNVAR-90)."""
    if MALICIOUS_TAG in f.tags:
        return (-1, 0.0)
    ex = f.exploits or []
    return (0 if any(e.kev for e in ex) else 1,
            -max((e.epss or 0.0 for e in ex), default=0.0))


def finding_order(f: Finding) -> tuple:
    """By severity, then known exploited and EPSS; scanner first at equal severity."""
    return (SEVERITY_ORDER[f.severity], exploit_rank(f), 0 if f.source == Source.scanner else 1,
            f.evidence[0].path, f.evidence[0].line_start or 0)


def merged_findings(scan: list[Finding], model: list[Finding]) -> list[Finding]:
    """Scanner and live model findings, in finding_order."""
    live = [f for f in model if f.verification != Verification.rejected]
    return sorted([*scan, *live], key=finding_order)


def ai_indicators(git: GitStats) -> list[str]:
    ai = git.ai_fingerprints
    out = list(ai.files) + [f"Co-Authored-By {name} ×{n}" for name, n in
                            ai.coauthor_trailers.items()]
    if ai.message_patterns:
        verb = "mentions" if ai.message_patterns == 1 else "mention"
        out.append(f"{plural(ai.message_patterns, 'commit message')} {verb} AI generation")
    return out


UNKNOWN_PURPOSE = ("not known: the tool-level analysis did not complete, so do not describe "
                   "what the tool does or who uses it beyond what the other facts show")


def is_history(f: Finding) -> bool:
    """A secret found only in git history (tagged by the secrets scanner)."""
    return is_history_finding(f)


SEVERITY_WORDS = ("critical", "high", "medium", "low")


def vulnerability_text(advisories: list[dict]) -> str:
    """"9 (2 high, 7 medium)": the count with its severity breakdown (spec 8.4). A known
    malicious package counts as critical, even in an inventory written before it was rated
    so (UNVAR-176)."""
    if not advisories:
        return "0"
    rated = ["critical" if is_malicious(a) else (a.get("severity") or "medium")
             for a in advisories]
    counts = {s: sum(1 for r in rated if r == s) for s in SEVERITY_WORDS}
    parts = [f"{n} {s}" for s, n in counts.items() if n]
    return f"{len(advisories)} ({', '.join(parts)})"


def hardcoded_counts(findings: list[Finding]) -> dict[str, int]:
    """Distinct hardcoded values per kind, from the hardcoded_infra findings' tags."""
    counts: dict[str, int] = {}
    for f in findings:
        kind = next((t.split(":", 1)[1] for t in f.tags if t.startswith("hardcoded:")), None)
        distinct = next((t.split(":", 1)[1] for t in f.tags if t.startswith("distinct:")), "0")
        if kind:
            counts[kind] = int(distinct)
    return counts


def analysis_mode(inp: RenderInputs) -> str:
    """The models behind the document, for its header: `backend/model` when every phase used
    the same one, else each with its phases (UNVAR-268). A phase whose artifact names no model
    (it asked none, or an older Unvarnish wrote it) is left out."""
    if inp.extract_state is None:
        return "scanners only"
    steps: list[tuple[str, ExtractState | ModulesIndex | ToolModel | ModelFindings | None]] = [
        ("extraction", inp.extract_state), ("file rollup", inp.modules),
        ("tool rollup", inp.tool_model), ("verification", inp.model_findings)]
    by_model: dict[str, list[str]] = {}
    for step, art in steps:
        if art is not None and art.model is not None:
            by_model.setdefault(f"{art.backend}/{art.model}", []).append(step)
    if inp.prose_model is not None:
        by_model.setdefault(inp.prose_model, []).append("prose")
    if len(by_model) == 1:
        return next(iter(by_model))
    return "; ".join(f"{_and(names)}: {model}" for model, names in by_model.items())


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def generated_at() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def model_gaps(inp: RenderInputs) -> dict:
    units = inp.units
    windowed = [u.path for u in units.units if u.kind == UnitKind.window] if units else []
    failed_units = [f for f in (inp.failures.items if inp.failures else [])
                    if f.phase == "extract"]
    failed_chunks = list(inp.tool_model.chunks_failed) if inp.tool_model else []
    for f in (inp.failures.items if inp.failures else []):
        if f.phase == "rollup_tool" and f.unit_id and f.unit_id.startswith("chunk"):
            label = f.unit_id.split(":", 1)[-1]
            if label not in failed_chunks:
                failed_chunks.append(label)
    tool_rollup_failed = any(
        f.phase == "rollup_tool" and f.unit_id == "tool"
        for f in (inp.failures.items if inp.failures else []))
    return {
        "failed_chunks": failed_chunks,
        "tool_rollup_failed": tool_rollup_failed,
        "windowed": {"count": len(windowed),
                     "examples": list(dict.fromkeys(windowed))[:EXAMPLES_PER_REASON]},
        "failed_units": [{"path": f.path, "error": f.error} for f in
                         failed_units[:FAILED_UNITS_SHOWN]],
        "failed_units_count": len(failed_units),
        "failed_modules": list(inp.modules.failed) if inp.modules else [],
        "modules_without_units": list(inp.modules.skipped) if inp.modules else [],
        # Files over 5 MB are listed once, under "Files too large to scan".
        "skipped_split": [s.model_dump() for s in units.skipped
                          if not s.reason.startswith("larger than")] if units else [],
        "too_large": [{"path": f.path, "size": f"{f.bytes / 1_000_000:.1f} MB"}
                      for f in inp.census.files
                      if not f.excluded and f.classification != Classification.binary
                      and f.bytes > TOO_LARGE_BYTES],
        "rejected": inp.model_findings.rejected if inp.model_findings else 0,
    }


def selftest_note(inp: RenderInputs) -> dict | None:
    """The engagement's model self-test, when it rated the model that analysed this tool weak
    or unfit (UNVAR-103); None otherwise."""
    return selftest_note_for(inp.model_selftest, inp.extract_state)


def selftest_note_for(rec: ModelSelftest | None, state: ExtractState | None) -> dict | None:
    """The note itself: the render phase hashes it, so a passing or unrelated self-test
    changes no document and re-renders nothing."""
    if rec is None or state is None or rec.verdict == "pass":
        return None
    if (rec.backend, rec.model) != (state.backend, state.model):
        return None
    return {"backend": rec.backend, "model": rec.model, "verdict": rec.verdict,
            "date": rec.tested_at.date().isoformat(),
            "failed": [f"{d.name}: {_document_detail(rec, d)}" for d in rec.failed()]}


def _document_detail(rec: ModelSelftest, d: SelftestDimension) -> str:
    """A failed dimension as the client-facing document says it. The schema dimension's
    detail quotes the server's own error text, which can name internal hosts: the document
    names the failed cases only, and the text stays in model-selftest.json and on the
    console."""
    if d.name != "schema":
        return d.detail
    bad = [c.name for c in rec.cases if not c.valid]
    if not bad:
        return d.detail
    replies = "reply" if len(bad) == 1 else "replies"
    return f"the {' and '.join(bad)} {replies} did not validate (see model-selftest.json)"


def remediation_outlook(findings: list[Finding], days: EffortDays | None) -> dict:
    """The "Remediation outlook" table: findings by effort band and severity, counted from the
    findings themselves; engineer-days only when `report.effort_days` is set (UNVAR-42)."""
    rows = []
    for sev in Severity:
        group = [f for f in findings if f.severity == sev]
        if group:
            rows.append({"severity": sev.value, "counts": effort_counts(group),
                         "total": len(group)})
    totals = effort_counts(findings)
    out: dict = {"bands": BANDS, "rows": rows, "totals": totals, "total": len(findings),
                 "days": None}
    if days is not None:
        low, high = day_range(totals, days)
        out["days"] = {"low": fmt_days(low), "high": fmt_days(high),
                       "not_estimated": totals[NOT_ESTIMATED],
                       "mapping": ", ".join(f"{b} {fmt_days(getattr(days, b))}"
                                            for b in BANDS)}
    return out


def _location(path: str | None, line: int | None) -> str:
    return f"{path}:{line}" if line else (path or "")


def _delta_row(e: DeltaEntry) -> dict:
    f, ev = e.finding, e.finding.evidence[0]
    change = []
    if e.status == DeltaStatus.changed:
        if e.group is not None:  # a group's first member is no location (UNVAR-49)
            if None not in (e.previous_count, e.count) and e.previous_count != e.count:
                change.append(f"count {e.previous_count} → {e.count}")
        elif (e.previous_path, e.previous_line) != (ev.path, ev.line_start):
            change.append(f"moved from {code_span(_location(e.previous_path, e.previous_line))}")
        if e.previous_severity and e.previous_severity != f.severity:
            change.append(f"re-rated from {e.previous_severity.value}")
    elif e.status == DeltaStatus.accepted:
        change.append("not found in this review" if e.matched_by is None and
                      e.previous_id == f.id else "still present")
    return {"title": f.title, "severity": f.severity.value, "source": f.source.value,
            "location": evidence_location(ev, end=False), "id": f.id,
            "change": "; ".join(change)}


def delta_context(delta: Delta | None) -> dict | None:
    """The "Since the previous review" section of findings.md (UNVAR-40); None without a
    baseline, so the document is unchanged."""
    if delta is None:
        return None
    info = delta.baseline
    when = [f"{info.reviewed_at:%Y-%m-%d}"] if info.reviewed_at else []
    if info.commit:
        when.append(f"commit {info.commit[:12]}")

    def rows(status: DeltaStatus) -> list[dict]:
        entries = sorted(delta.of(status), key=lambda e: (
            SEVERITY_ORDER[e.finding.severity], e.finding.evidence[0].path,
            e.finding.evidence[0].line_start or 0))
        return [_delta_row(e) for e in entries]

    by_severity = []
    for sev in Severity:
        counts = {s.value: sum(1 for e in delta.of(s) if e.finding.severity == sev)
                  for s in DeltaStatus}
        if any(counts.values()):
            by_severity.append((sev.value, counts))
    compared = " and ".join(delta.compared_sources)
    return {
        "heading": "Since the previous review" + (f" ({', '.join(when)})" if when else ""),
        "compared": f"{compared} findings" if compared else "no findings",
        "totals": delta.counts(), "by_severity": by_severity,
        "resolved": rows(DeltaStatus.resolved), "new": rows(DeltaStatus.new),
        "changed": rows(DeltaStatus.changed), "accepted": rows(DeltaStatus.accepted),
        "notes": delta.notes, "line_drift": delta.line_drift,
    }


def dependency_counts(deps: Dependencies) -> dict:
    """The declared (direct) dependencies, and what the lockfiles resolved: counts only, so a
    lockfile with thousands of packages is one row, not thousands (UNVAR-104)."""
    resolved = [d for d in deps.dependencies if d.lockfile and d.version]
    direct = sum(1 for d in resolved if d.direct)
    return {"declared": sum(1 for d in deps.dependencies if d.direct),
            "lockfiles": len(deps.lockfiles), "resolved": len(resolved),
            "direct": direct, "transitive": len(resolved) - direct}


def hotspots_context(census: Census, git: GitStats, scan: ScannerFindings,
                     findings: list[Finding], n: int) -> dict | None:
    """findings.md's "Where change concentrates" table (UNVAR-177): the `n` most changed code
    files (`report.hotspots`), each with its lines, functions over the oversized_files
    threshold and the open findings citing it; None when `n` is 0. Not a prose fact, so
    changing `n` re-renders without changing any model request."""
    if n <= 0:
        return None
    if not git.available:
        return {"unavailable": git.reason or "unknown reason", "rows": []}
    lines = {r.path: r.lines for r in census.files}
    citing: dict[str, int] = defaultdict(int)
    for f in findings:
        for path in {e.path for e in f.evidence}:
            citing[path] += 1
    checked = "oversized_files" in scan.scanners_run
    rows = [{"path": e.path, "changes": e.changes, "lines_changed": e.lines_changed,
             "lines": lines.get(e.path, 0),
             "oversized_functions": scan.oversized_functions.get(e.path, 0) if checked else None,
             "findings": citing.get(e.path, 0)}
            for e in code_churn(census, git)[:n]]
    return {"unavailable": None, "rows": rows, "files": len(code_files(census)), "n": n}


def tests_present(census: Census, scan: ScannerFindings) -> bool:
    """A live test file, or test functions the hygiene scanner measured in source files
    (Rust's `#[cfg(test)]` modules, UNVAR-227)."""
    return any(f.classification == Classification.test for f in census.files
               if not f.excluded) or bool(scan.test_quality and scan.test_quality.functions)


def suite_numbers(census: Census, scan: ScannerFindings) -> dict[str, str]:
    """findings.md's two test-quality rows (UNVAR-180): test lines against source lines, and
    the test functions tree-sitter found; "none" without test lines or measured test
    functions (Rust's inline `#[cfg(test)]` modules have functions and no test lines,
    UNVAR-227), "not checked" when the hygiene scanner did not measure them."""
    live = [f for f in census.files if not f.excluded]
    source = sum(f.lines for f in live if f.classification == Classification.source)
    test_lines = count_test_lines(census)[1]
    lines = f"{test_lines:,} / {source:,}"
    if test_lines:
        lines += f" ({lines_ratio(test_lines, source)})"
    q = scan.test_quality
    # Without test lines, only an inline language's tests (measured, or named unmeasured
    # because its grammar is missing) make a count; any other language reads "none" as before.
    inline_unmeasured = q is not None and any(
        n.split(" ", 1)[0] in INLINE_TEST_LANGS for n in q.not_measured)
    if not test_lines and (q is None or not (q.functions or inline_unmeasured)):
        functions = "none"
    elif q is None:
        functions = "not checked"
    else:
        functions = (f"{q.functions:,}; {q.assertion_free:,} with no assertion; "
                     f"{q.skipped:,} skipped")
        if q.not_measured:
            functions += "; not measured: " + ", ".join(q.not_measured)
    return {"lines": lines, "functions": functions}


def review_trail_text(git: GitStats) -> str | None:
    """The "Review trail" row of findings.md (UNVAR-234): "no history" without git, None for a
    git.json written before the review trail (no row), otherwise the counts. Numbers and
    fixed words only, so the cell needs no escaping."""
    if not git.available:
        return "no history"
    r = git.review
    if r is None:
        return None
    parts: list[str] = []
    if r.landed:
        parts.append(f"{r.reviewed} of {plural(r.landed, 'landing')} reviewed "
                     f"({r.reviewed / r.landed:.0%}): {r.pr_landed} through a pull request, "
                     f"{r.second_identity} with a second person")
        parts.append(f"{r.ai_without_second} of {plural(r.ai_landed, 'AI-co-authored landing')} "
                     "with no second person" if r.ai_landed else "no AI-co-authored landings")
    else:
        parts.append("no human landings")
    if r.bot_landed:
        parts.append(f"{plural(r.bot_landed, 'bot landing')} left out")
    if r.shallow:
        parts.append("shallow clone: older landings missing")
    parts.append("from history alone; reviews done on the hosting platform leave no trace here")
    return "; ".join(parts)


def unread_groups(census: Census) -> list[dict]:
    """The text files no phase analyses (`is_unread_text`), counted per extension, the most
    files first, with a few paths of each (UNVAR-280)."""
    groups: dict[str, list[str]] = defaultdict(list)
    for f in census.files:
        if is_unread_text(f):
            groups[PurePosixPath(f.path).suffix.lower()].append(f.path)
    return [{"extension": ext, "count": len(paths), "examples": paths[:EXAMPLES_PER_REASON]}
            for ext, paths in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))]


def build_findings_context(ctx: ToolContext, inp: RenderInputs) -> dict:
    census, metrics, git, deps, scan = inp.census, inp.metrics, inp.git, inp.deps, inp.scan
    live = [f for f in census.files if not f.excluded]
    analysed = analysed_files(census.files)
    source_lines = sum(f.lines for f in live if f.classification == Classification.source)
    # Rank application code: a 3,000-line test file is not what "largest file" should mean.
    source_paths = {f.path for f in live if f.classification == Classification.source}
    ranked = [m for m in metrics.files if m.path in source_paths] or metrics.files
    largest = sorted(ranked, key=lambda m: -m.lines)[:5]
    longest = max((m for m in ranked if m.max_function_lines),
                  key=lambda m: m.max_function_lines or 0, default=None)
    languages = sorted(census.languages.items(), key=lambda kv: -kv[1])

    from unvarnish.analysis.triage import (  # import cycle
        dismissed_kev,
        triage_findings,
        without_dismissed,
    )

    mf = inp.model_findings
    triaged = triage_findings(ctx.tool, scan.findings, mf.findings if mf else [], inp.triage,
                              inp.extra_findings)
    all_findings = triaged.findings
    # Scanner findings in the artifact's order, less those the reviewer dismissed (UNVAR-132).
    scan_live = without_dismissed(scan.findings, inp.triage)
    # credential matches only, not the suppression-file finding (UNVAR-188)
    secrets_current, secrets_history = credential_counts(scan_live)
    model_live = [f for f in all_findings if f.source == Source.model]
    by_sev = [(sev.value, n) for sev in Severity
              if (n := sum(1 for f in all_findings if f.severity == sev))]

    excluded: dict[str, list[str]] = defaultdict(list)
    for f in census.files:
        if f.excluded and f.exclusion_reason:
            excluded[f.exclusion_reason].append(f.path)
    not_analysed = [
        {"reason": reason, "count": len(paths), "examples": paths[:EXAMPLES_PER_REASON]}
        for reason, paths in sorted(excluded.items())
    ]
    binaries = [f.path for f in live if f.classification == Classification.binary]
    unread = unread_groups(census)
    skipped_at_ingest = list(ctx.meta.skipped_at_ingest)
    gaps = model_gaps(inp)
    selftest = selftest_note(inp)
    everything_analysed = not (
        selftest or
        not_analysed or skipped_at_ingest or binaries or unread or census.failures or scan.skipped
        or not git.available or scan.notes or census.notes
        or gaps["windowed"]["count"] or gaps["failed_units_count"] or gaps["failed_modules"]
        or gaps["skipped_split"] or gaps["modules_without_units"] or gaps["failed_chunks"]
        or gaps["too_large"]
        or gaps["tool_rollup_failed"]
    )
    indicators = ai_indicators(git)
    numbers = {
        "total_findings": len(all_findings),
        "by_severity": by_sev,
        "critical_or_high": sum(1 for f in all_findings
                                if f.severity in (Severity.critical, Severity.high)),
        # The business context's findings are scanner-sourced too (UNVAR-135).
        "scanner_findings": len(scan_live) + len(without_dismissed(inp.extra_findings,
                                                                   inp.triage)),
        "model_findings": None if mf is None else len(model_live),
        # Counted from the triaged findings, so dismissals are respected (UNVAR-184).
        "documentation_only": sum(1 for f in model_live if f.basis == "documentation"),
        "documentation_rerated": sum(1 for f in model_live if f.basis == "documentation"
                                     and f.triage and f.triage.original_severity),
        # what the model findings stand for as reported, before the root-cause groups
        # (UNVAR-185), so the verification counts below add up
        "model_reported": None if mf is None else sum(1 + len(f.also_seen_at)
                                                      for f in model_live),
        "verification": None if mf is None else {
            "confirmed": mf.confirmed, "downgraded": mf.downgraded,
            "rejected": mf.rejected, "unverified": mf.unverified},
        "analysis_mode": analysis_mode(inp),
        "analysed_files": len(analysed),
        "source_lines": source_lines,
        "largest_files": largest,
        "largest_file": largest[0] if largest else None,
        "longest_function": longest,
        "languages": languages[:LANGUAGES_SHOWN],
        "lines_only": WINDOWED_LANGUAGES,  # no grammar finds functions in them (UNVAR-280)
        "tests_present": tests_present(census, scan),
        "tests": suite_numbers(census, scan),
        "secrets_current": secrets_current,
        "secrets_history": secrets_history,
        "ai_indicators": indicators,
        # not in prose_facts, so the prose request and its cached answer stay (UNVAR-234)
        "review_trail": review_trail_text(git),
        "hardcoded": hardcoded_counts(scan_live),
        "client_exposure": (exposure_counts(scan_live)
                            if "client_exposure" in scan.scanners_run else None),
        "end_of_life": ({**eol_counts(scan_live), "date": deps.eol_data_date,
                         "stale": data_age_warning(scan.notes)}
                        if "end_of_life" in scan.scanners_run else None),
        "dependencies": dependency_counts(deps),
        "known_exploited": ({
            "count": (sum(1 for a in deps.advisories if a.get("kev"))
                      - dismissed_kev(scan.findings, inp.triage)),
            "advisories": len(deps.advisories), "date": deps.exploit_data_date,
            "stale": exploit_data_age_warning(scan.notes)}
            if deps.exploit_data_date else None),
    }
    tm = inp.tool_model
    prose_facts = {"executive_summary": {
        "tool": ctx.meta.name, "client": ctx.config.client,
        # Without a tool model the purpose is unknown; saying so stops the prose model
        # inventing one (a 32B model described a landing page as a code-analysis tool).
        "purpose": tm.purpose if tm else UNKNOWN_PURPOSE,
        "actors": [a.name for a in tm.actors] if tm else [],
        "size": {"files_analysed": len(analysed), "source_lines": source_lines,
                 "languages": dict(languages[:5]),
                 "largest_file": {"path": largest[0].path, "lines": largest[0].lines}
                 if largest else None},
        "findings": {"total": len(all_findings), "by_severity": dict(by_sev),
                     "scanner": numbers["scanner_findings"],
                     "model": numbers["model_findings"],
                     "verification": numbers["verification"],
                     **({"documentation_only": numbers["documentation_only"]}
                        if numbers["documentation_only"] else {})},
        "headline_findings": [{
            "title": f.title, "severity": f.severity.value, "category": f.category.value,
            "source": f.source.value, "impact": f.impact,
            "verification": f.verification.value if f.verification else "unverified",
            # only when set, so the facts of a tool without one are what they were
            **({"basis": f.basis} if f.basis else {})}
            for f in all_findings[:HEADLINE_FINDINGS]],
        "tests_present": numbers["tests_present"],
        "secrets": {"current": numbers["secrets_current"],
                    "in_history": numbers["secrets_history"]},
        "bus_factor": git.bus_factor, "top_author_share": git.top_author_share,
        "ai_tooling_indicators": indicators,
        "not_analysed": {"excluded_files": census.totals.excluded_files,
                         "failed_units": gaps["failed_units_count"],
                         "windowed_units": gaps["windowed"]["count"],
                         "failed_modules": len(gaps["failed_modules"])},
    }}
    return {
        "tool": ctx.meta, "client": ctx.config.client, "consultant": ctx.config.consultant,
        "generated_at": generated_at(), "census": census, "metrics": metrics, "git": git,
        "deps": deps, "scan": scan, "severity_groups": _severity_groups(all_findings),
        "vulnerabilities": vulnerability_text(deps.advisories),
        "compact_severities": _compact(ctx.config.report.detail_from),
        "numbers": numbers, "not_analysed": not_analysed, "binaries": binaries, "unread": unread,
        "skipped_at_ingest": skipped_at_ingest,
        "tracked_despite_gitignore": list(census.tracked_despite_gitignore),
        "model_gaps": gaps, "everything_analysed": everything_analysed,
        "model_selftest": selftest,
        "prose_facts": prose_facts, "diagrams": {}, "delta": delta_context(inp.delta),
        "outlook": remediation_outlook(all_findings, ctx.config.report.effort_days),
        "triage": triage_context(all_findings, triaged.dismissed),
        "hotspots": hotspots_context(census, git, scan, all_findings,
                                     ctx.config.report.hotspots),
        "imports": imports_context(scan),
    }


def imports_context(scan: ScannerFindings) -> list[dict]:
    """The "Imported scanner results" list of findings.md (UNVAR-178): each SARIF file the
    scan read, with its producer, version and run date. Every part is Markdown already: the
    names are charset-limited code spans, the rest escaped as inline text."""
    from unvarnish.scanners.external import past_end_text, run_date_text, span  # import cycle

    out = []
    for i in scan.imports:
        where = f"{code_span(i.file)} ({i.origin}"
        if i.configured is not None:
            where += f", from {span(i.configured, 200)}"
        where += ")"
        if i.error:
            out.append({"where": where, "what": f"not imported: {plain_text(i.error)}"})
            continue
        producer = code_span(i.producer or "unknown")
        if i.version:
            producer += f" {code_span(i.version)}"
        dropped = i.excluded + i.outside_source + i.over_cap
        counts = f"{plural(i.kept, 'result')} imported"
        if dropped:
            counts += f", {dropped} not (see Not analysed)"
        if i.suppressed:
            counts += f", {i.suppressed} marked suppressed"
        if i.skipped:
            counts += f", {i.skipped} passed or not applicable"
        if i.past_end:
            counts += f"; {past_end_text(i.past_end)}"
        out.append({"where": where,
                    "what": f"{producer}, {run_date_text(i.run_date)}; {counts}"})
    return out


def triage_context(findings: list[Finding], dismissed: list[Finding]) -> dict | None:
    """The reviewer's triage in findings.md (UNVAR-132); None without any, so the document is
    unchanged."""
    added = sum(1 for f in findings if f.source == Source.reviewer)
    rerated = sum(1 for f in findings if f.triage and f.triage.status == "re_rated")
    accepted = sum(1 for f in findings if f.triage and f.triage.status == "accepted")
    if not (added or rerated or accepted or dismissed):
        return None
    rows = [{"title": f.title, "severity": f.severity.value, "source": f.source.value,
             "location": _location(f.evidence[0].path, f.evidence[0].line_start), "id": f.id,
             "reason": f.triage.reason if f.triage else "", "by": f.triage.by if f.triage else "",
             # a root-cause group (UNVAR-185): the dismissal covers every location in it
             "covers": len(f.evidence) if f.also_seen_at else None}
            for f in dismissed]
    return {"added": added, "rerated": rerated, "accepted": accepted, "dismissed": rows}
