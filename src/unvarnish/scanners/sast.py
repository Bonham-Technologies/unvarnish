"""Code-level flaws from Opengrep (UNVAR-89), with the rule pack in the package (UNVAR-254)
and, when `scanners.sast.rules` names a local rules directory, the consultant's own rules too.

It runs when `opengrep` is on PATH; otherwise the run says "sast: not checked" under "Not
analysed". One finding per rule, with at most `max_evidence` places, excerpts redacted; a
place whose input was read elsewhere, in the same file or another, also cites where. Ignore
files and `nosem` comments in the vetted source never hide a result; they are reported as
suppressions.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection
from pathlib import Path, PurePosixPath

from unvarnish.analysis.datafiles import skipped_as_records
from unvarnish.analysis.languages import Classification
from unvarnish.analysis.workbooks import read_file_text
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.line_mask import safe_excerpt
from unvarnish.scanners.opengrep import (
    INTERFILE_MAX_BYTES,
    NO_RULES,
    TOO_LARGE,
    OpengrepRun,
    bundled_rule_ids,
    bundled_rules,
    resolve_rules,
    rule_files,
    rules_digest,
    run_bundled,
    run_opengrep,
    trace_source,
    unavailable,
)
from unvarnish.scanners.secrets import MAX_SCAN_BYTES, gitleaks_title, redact_text
from unvarnish.schemas.finding import SEVERITY_ORDER, Category, Evidence, Finding, Severity, Source
from unvarnish.util.cwe import MAX_SAST_CWE, normalise_cwe
from unvarnish.util.plural import plural

NAME = "sast"
SEVERITIES = {
    "CRITICAL": Severity.critical, "ERROR": Severity.high, "HIGH": Severity.high,
    "WARNING": Severity.medium, "MEDIUM": Severity.medium, "INFO": Severity.low,
    "LOW": Severity.low, "INVENTORY": Severity.low, "EXPERIMENT": Severity.low,
}
CATEGORIES = {
    "security": Category.security, "correctness": Category.reliability,
    "performance": Category.reliability, "best-practice": Category.maintainability,
    "maintainability": Category.maintainability, "portability": Category.reliability,
}
IGNORE_FILES = {
    ".semgrepignore": "Opengrep's ignore file; disregarded: Unvarnish runs Opengrep with "
                      "--x-ignore-semgrepignore-files",
    # Not a default name, but what a client passes with --semgrepignore-filename.
    ".opengrepignore": "an ignore file for Opengrep's --semgrepignore-filename; disregarded: "
                       "Unvarnish runs Opengrep with --x-ignore-semgrepignore-files",
}
NOSEM_NOTE = "inline nosem comment; disregarded: Unvarnish runs Opengrep with --disable-nosem"
# Opengrep's default markers: nosem, nosemgrep and (since Opengrep 1.15) noopengrep.
NOSEM_RE = re.compile(r"\b(?:nosem(?:grep)?|noopengrep)\b", re.IGNORECASE)


def _mb(size: int) -> str:
    return f"{size // 1_000_000} MB"


# What a note says of the files of each of Opengrep's reasons; it reads after "3 files".
SKIP_REASONS = {
    TOO_LARGE: f"over {_mb(MAX_SCAN_BYTES)} not scanned",
    "always_skipped": "minified (`.min.js`), which Opengrep never reads",
    "analysis_failed_parser_or_internal_error": "not scanned in full (a rule timed out or "
                                                "Opengrep could not read all the code)",
}
SKIPPED_SHOWN = 5  # paths a note names
EXCERPT_CHARS = 200
MESSAGE_CHARS = 400


def _excerpt(text: object) -> str | None:
    line = next((ln.strip() for ln in str(text or "").splitlines() if ln.strip()), "")
    return safe_excerpt(line)[:EXCERPT_CHARS] or None


def _line(pos: object) -> int | None:
    value = pos.get("line") if isinstance(pos, dict) else None
    return value if isinstance(value, int) and value > 0 else None


def bundled_on(options: dict) -> bool:
    """Whether the bundled rule pack is in force: unless `scanners.sast.bundled` is false."""
    return options.get("bundled", True) is not False


def rules_in_force(options: dict, base: Path | None) -> str:
    """The rule sets a run would use, as `unvarnish scanners list` says it."""
    parts = []
    if bundled_on(options):
        parts.append(f"the bundled pack ({plural(len(bundled_rules()), 'rule')})")
    rules, note = resolve_rules(options.get("rules"), base)
    if rules is not None:
        parts.append(f"{rules} ({plural(len(rule_files(rules)), 'rule file')})")
    text = " and ".join(parts) or "none"
    if rules is None and note != NO_RULES:
        text += f"; scanners.sast.rules is not used ({note})"
    if (why := unavailable()) is not None:
        text += f"; nothing runs: {why}"
    return text


class SastScanner:
    name = NAME
    category = Category.security

    def __init__(self) -> None:
        self.notes: list[str] = []

    def inputs_digest(self, options: dict, engagement_root: Path | None) -> str:
        """The rule files in force and the Opengrep that runs them: a change to either
        rescans."""
        return rules_digest(options.get("rules"), engagement_root, bundled=bundled_on(options))

    def run(self, ctx: ScanContext) -> list[Finding]:
        self.notes = []
        findings: list[Finding] = []
        for bundled, outcome in self._runs(ctx):
            findings += self._grouped(ctx, outcome.results, bundled)
        return findings + self._suppression(ctx)

    def _runs(self, ctx: ScanContext) -> list[tuple[bool, OpengrepRun]]:
        """Each rule set in force, run on its own: a rule file of the consultant's that
        Opengrep refuses cannot stop the bundled pack, and which set a result came from never
        depends on its rule id. Notes say what did not run."""
        rules = ctx.options.get("rules")
        configured = resolve_rules(rules, ctx.engagement_root)[1] != NO_RULES
        if not bundled_on(ctx.options) and not configured:
            self.notes.append("sast: not checked (the bundled rules are off and "
                              f"{NO_RULES})")
            return []
        if (why := unavailable()) is not None:
            self.notes.append(f"sast: not checked ({why})")
            return []
        sets: list[tuple[bool, str, OpengrepRun]] = []
        if bundled_on(ctx.options):
            sets.append((True, "the bundled rules", run_bundled(ctx.source_root)))
        if configured:
            sets.append((False, "scanners.sast.rules",
                         run_opengrep(ctx.source_root, rules, base=ctx.engagement_root)))
        errors: list[str] = []
        for bundled, label, out in sets:
            if out.note:
                named = f" with {label}" if len(sets) > 1 else ""
                self.notes.append(f"sast: not checked{named} ({redact_text(out.note)})")
            # The consultant's rules may not track across files, so an older Opengrep is no
            # news for them; a cross-file run that failed is.
            if not bundled and out.interfile_failed:
                self.notes.append(f"sast: the cross-file run with {label} failed "
                                  f"({redact_text(out.interfile_note or '')}); those rules ran "
                                  "within each file only")
            errors += out.errors
        # The bundled rules are written to track across files, so say when they could not.
        within = next((out.interfile_note for bundled, _, out in sets
                       if bundled and out.interfile_note and not out.note), None)
        if within:
            self.notes.append("sast: the interfile (cross-file) rules did not run "
                              f"({redact_text(within)}); the rules ran within each file only")
        errors = list(dict.fromkeys(errors))
        if errors:
            first = redact_text(errors[0].splitlines()[0] if errors[0] else "?")[:200]
            self.notes.append(f"sast: Opengrep reported {plural(len(errors), 'error')}; "
                              f"the first: {first}")
        self._note_unread(ctx, [(label, out) for _, label, out in sets if not out.note],
                          several=len(sets) > 1)
        return [(bundled, out) for bundled, _, out in sets if not out.note]

    def _note_unread(self, ctx: ScanContext, runs: list[tuple[str, OpengrepRun]], *,
                     several: bool) -> None:
        """Name the first-party files Opengrep did not read, by reason (UNVAR-287). A large
        data or documentation file is none: no rule here is for one."""
        unread = {r.path for r in ctx.census.files
                  if r.classification not in (Classification.data, Classification.docs)
                  } - self._skipped(ctx)
        by_reason: dict[str, set[str]] = {}
        for label, out in runs:
            for path, reason in out.skipped.items():
                why = SKIP_REASONS.get(reason) or (
                    f"skipped by Opengrep ({redact_text(reason.replace('_', ' '))[:80]})")
                by_reason.setdefault(why, set()).add(path)
            if out.large_failed:
                # The other rule set may have read them, so say which one did not.
                named = f" with {label}" if several else ""
                by_reason.setdefault(f"over {_mb(INTERFILE_MAX_BYTES)} not scanned{named} "
                                     f"({redact_text(out.large_note or '')})",
                                     set()).update(out.large_failed)
        for why, paths in sorted(by_reason.items()):
            named = sorted(paths & unread)
            if named:
                shown = ", ".join(code_span(p) for p in named[:SKIPPED_SHOWN])
                more = f" and {len(named) - SKIPPED_SHOWN} more" \
                    if len(named) > SKIPPED_SHOWN else ""
                self.notes.append(f"sast: {plural(len(named), 'file')} {why}: {shown}{more}")

    def _skipped(self, ctx: ScanContext) -> set[str]:
        return {r.path for r in ctx.census.files
                if r.excluded or r.classification in (Classification.binary,
                                                      Classification.vendored)}

    def _grouped(self, ctx: ScanContext, results: list[dict],
                 bundled: bool = False) -> list[Finding]:
        max_evidence = max(1, int(ctx.options.get("max_evidence", 25)))
        citable = {r.path for r in ctx.census.files} - self._skipped(ctx)
        by_rule: dict[str, list[dict]] = {}
        for r in results:
            if str(r.get("path") or "") not in citable:
                continue
            rule = str(r.get("check_id") or "unknown")
            if not bundled and rule.startswith("unvarnish.") and rule in bundled_rule_ids():
                rule = f"client.{rule}"  # a consultant's rule that carries one of our ids
            by_rule.setdefault(rule, []).append(r)
        out: list[Finding] = []
        for rule, items in sorted(by_rule.items()):
            places: dict[tuple[str, int | None], dict] = {}
            for r in sorted(items, key=lambda r: (r["path"], _line(r.get("start")) or 0)):
                places.setdefault((r["path"], _line(r.get("start"))), r)
            out.append(self._finding(ctx, rule, list(places.values()), max_evidence, bundled,
                                     citable))
        return out

    def _source_evidence(self, ctx: ScanContext, rule: str, result: dict, fp: str,
                         cited: set[tuple[str, int | None]], citable: Collection[str]
                         ) -> Evidence | None:
        """Where the input a result reports was read, when that is another place in a file the
        scan covers. The excerpt is the line as the file has it, redacted like every other: the
        trace's own text is a bare expression, and a value without its key is harder to
        recognise as a secret."""
        place = trace_source(result, ctx.source_root)
        if place is None or place in cited or place[0] not in citable:
            return None
        path, line = place
        try:
            full = ctx.source_root / path
            lines = read_file_text(full).split("\n") if full.stat().st_size <= MAX_SCAN_BYTES \
                else []
        except OSError:
            lines = []
        sink = result["path"] + (f":{at}" if (at := _line(result.get("start"))) else "")
        return Evidence(path=path, line_start=line, line_end=line,
                        excerpt=_excerpt(lines[line - 1]) if line <= len(lines) else None,
                        fingerprint=fp, note=f"opengrep {rule}: the input read here reaches "
                                             f"{sink}")

    def _finding(self, ctx: ScanContext, rule: str, items: list[dict],
                 max_evidence: int, bundled: bool = False,
                 citable: Collection[str] = ()) -> Finding:
        extras = [r.get("extra") if isinstance(r.get("extra"), dict) else {} for r in items]
        severity = min((SEVERITIES.get(str(e.get("severity", "")).upper(), Severity.medium)
                        for e in extras), key=lambda s: SEVERITY_ORDER[s])
        meta = next((e["metadata"] for e in extras if isinstance(e.get("metadata"), dict)), {})
        category = CATEGORIES.get(str(meta.get("category", "")).lower(), Category.security)
        # The rule's own CWE ids (UNVAR-95), as a string or a list ("CWE-89: Improper ..."),
        # from the first result's metadata like the category: one rule has one metadata block.
        # Any well-formed id is kept; the model's closed list does not apply to a rule set.
        cwe = normalise_cwe(meta.get("cwe"))[:MAX_SAST_CWE]
        # A rule's message can quote what it matched, so one from a data file (a row) is never
        # used: the rule id stands in when every message came from one (UNVAR-244).
        message = next((str(e["message"]) for r, e in zip(items, extras, strict=True)
                        if e.get("message") and not skipped_as_records(str(r["path"]))), rule)
        message = redact_text(" ".join(message.split()))[:MESSAGE_CHARS].rstrip(".")
        fp = hashlib.sha256(f"sast:{rule}".encode()).hexdigest()[:12]
        evidence: list[Evidence] = []
        # Every flagged place, so none is repeated as another's source.
        cited = {(str(r["path"]), _line(r.get("start"))) for r in items}
        for r, extra in list(zip(items, extras, strict=True))[:max_evidence]:
            start, end = _line(r.get("start")), _line(r.get("end"))
            note = f"opengrep {rule}"
            if extra.get("is_ignored"):
                note += "; marked nosem in the source, reported anyway"
            evidence.append(Evidence(path=r["path"], line_start=start, line_end=end or start,
                                     excerpt=_excerpt(extra.get("lines")), fingerprint=fp,
                                     note=note))
            if (source := self._source_evidence(ctx, rule, r, fp, cited, citable)
                    ) is not None:
                cited.add((source.path, source.line_start))
                evidence.append(source)
        files = len({r["path"] for r in items})
        shown = (f" Showing the first {max_evidence} of {len(items)}."
                 if len(items) > max_evidence else "")
        # Only the bundled rules name their finding; any other title comes from the rule id.
        title = (str(meta["title"]) if bundled and meta.get("title")
                 else gitleaks_title(rule.rsplit(".", 1)[-1]))
        false_positive = ("Dismiss a false positive in the reviewer's triage, not with a nosem "
                          "comment." if bundled else
                          "Close a false positive in the rule set, not with a nosem comment.")
        return Finding(
            tool=ctx.tool, category=category, severity=severity,
            title=f"{title} (opengrep)",
            summary=(f"Opengrep rule {rule} matched {plural(len(items), 'place')} in "
                     f"{plural(files, 'file')}: {message}.{shown}"),
            impact=("Each place matches a pattern the rule set treats as a code-level flaw; "
                    "the rule's message says what can go wrong there."),
            remediation=("Fix each place as the rule's message says, add a test that exercises "
                         f"it, and rerun the scan. {false_positive}"),
            evidence=evidence, source=Source.scanner, scanner=self.name,
            tags=["opengrep", f"group:{rule}", f"count:{len(items)}"], cwe=cwe,
            **rule_effort(ctx, self.name, "rule"),
        )

    def _suppression(self, ctx: ScanContext) -> list[Finding]:
        evidence: list[Evidence] = []
        for rec in ctx.census.files:
            name = PurePosixPath(rec.path).name
            if name in IGNORE_FILES:
                evidence.append(Evidence(path=rec.path, note=IGNORE_FILES[name]))
        skipped = self._skipped(ctx)
        for rec in ctx.census.files:
            if (rec.path in skipped or rec.bytes > MAX_SCAN_BYTES
                    or PurePosixPath(rec.path).name in IGNORE_FILES):
                continue
            try:
                text = read_file_text(ctx.source_root / rec.path)
            except OSError:
                continue
            lowered = text.lower()
            if "nosem" not in lowered and "noopengrep" not in lowered:
                continue
            for lineno, line in enumerate(text.split("\n"), start=1):
                if NOSEM_RE.search(line):
                    evidence.append(Evidence(path=rec.path, line_start=lineno,
                                             line_end=lineno, excerpt=_excerpt(line),
                                             note=NOSEM_NOTE))
        if not evidence:
            return []
        max_evidence = max(1, int(ctx.options.get("max_evidence", 25)))
        shown = (f" Showing the first {max_evidence} of {len(evidence)}."
                 if len(evidence) > max_evidence else "")
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.low,
            title="Opengrep suppressions in the source",
            summary=(f"The source tells Opengrep or Semgrep what to ignore in "
                     f"{plural(len(evidence), 'place')}: ignore files or nosem comments. "
                     f"Unvarnish's sast scan disregards them, so a flaw they hide is still "
                     f"reported when the scan runs.{shown}"),
            impact=("A suppression can silence a real flaw for everyone who relies on the "
                    "client's own scans."),
            remediation=("Review every entry. Each should name a confirmed false positive and "
                         "the reason; fix and remove entries that hide real issues."),
            evidence=evidence[:max_evidence], source=Source.scanner, scanner=self.name,
            tags=["suppression", "group:suppression", f"count:{len(evidence)}"],
            **rule_effort(ctx, self.name, "suppression"),
        )]
