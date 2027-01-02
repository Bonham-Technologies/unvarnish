from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import PurePosixPath

from unvarnish.analysis import provenance, vulndata
from unvarnish.analysis.advisories import is_malicious, malicious_ids
from unvarnish.analysis.languages import NUGET_LOCK_RE, Classification
from unvarnish.analysis.licences import copyleft, expression, satisfied
from unvarnish.analysis.notebooks import is_notebook, load_notebook, pip_installs
from unvarnish.analysis.registry import REGISTRY_NAMES
from unvarnish.export.sbom import nuget_exact
from unvarnish.render.markdown import code_span
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.effort import rule_effort
from unvarnish.scanners.end_of_life import age_phrase, max_data_age_days
from unvarnish.scanners.hardcoded_infra import scrub_text
from unvarnish.schemas.finding import (
    SEVERITY_ORDER,
    AdvisoryExploit,
    Category,
    Evidence,
    Finding,
    Severity,
    Source,
    compute_finding_id,
)
from unvarnish.schemas.inventory import DependencyRecord
from unvarnish.util.plural import is_are, plural, pluralize

LOCKFILE_NAMES: dict[str, set[str]] = {
    "pypi": {"poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock"},
    "npm": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
            "bun.lock", "bun.lockb"},
    "cargo": {"Cargo.lock"},
    "go": {"go.sum"},
    "rubygems": {"Gemfile.lock"},
    "packagist": {"composer.lock"},
    "nuget": {"packages.lock.json"},
}
EXACT_VERSION = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+][\w.]+)?$")
LOCAL_PREFIXES = ("path:", "file:", "link:", "portal:", "workspace")
GIT_PREFIXES = ("git:", "git+", "git://", "github:", "gitlab:", "bitbucket:")
GIT_PINNED_RE = re.compile(r"#(?:rev=)?[0-9a-fA-F]{7,40}$")
MAX_LISTED = 10
MALICIOUS_TAG = "malicious-package"  # findings carrying it lead their severity (UNVAR-176)
MAX_UNPINNED = 20
NAME = "dependencies"
# EPSS moves daily and the KEV catalog grows weekly, so exploit data ages faster than
# end-of-life dates (UNVAR-90); `max_data_age_days` overrides it.
DEFAULT_EXPLOIT_DATA_AGE_DAYS = 30
# The old-data note starts "<NAME>: exploit data dated <date> is <age_phrase>"; the findings
# document's "Known exploited" row reads the phrase back (exploit_data_age_warning).
EXPLOIT_AGE_NOTE_RE = re.compile(rf"^{NAME}: exploit data dated \d{{4}}-\d{{2}}-\d{{2}} is "
                                 r"(\d+ days? old, older than the \d+-day limit)")


@dataclass(frozen=True)
class Rule:
    """One kind of finding the scanner reports, as `scanners list` shows it; each can be
    switched off with `scanners.dependencies.ignore_rules` (UNVAR-134)."""
    id: str
    family: str
    severity: Severity | str  # a text where the finding's own data decides


RULES: dict[str, Rule] = {r.id: r for r in (
    Rule("advisories", "advisories", "per advisory"),
    Rule("malicious", "advisories", Severity.critical),
    Rule("unpinned", "pinning", Severity.medium),
    Rule("licences", "licences (online)", "medium or low"),
    Rule("notebook_installs", "notebooks", Severity.low),
    Rule("sources", "trust", Severity.medium),
    Rule("install_scripts", "trust", Severity.low),
    Rule("integrity", "trust", Severity.low),
    Rule("registry", "trust (online)", Severity.high),
)}


def normalise_name(name: str) -> str:
    """A Python package name as PEP 503 compares them."""
    return re.sub(r"[-_.]+", "-", name).lower()


def is_pinned(rec: DependencyRecord) -> bool:
    c = (rec.constraint or "").strip()
    if rec.ecosystem == "go":
        return True  # go.mod requires an exact version for every module
    if rec.ecosystem == "maven" and not c:
        return True  # version managed by a BOM or parent POM
    if rec.ecosystem == "nuget":
        # Restore takes the lowest version a range allows, so a bare version is the one it
        # installs; a property or a version kept elsewhere is not known to float, unless a `*`
        # follows the property.
        return not c or ("$(" in c and not c.endswith("*")) or nuget_exact(c) is not None
    if not c:
        return False
    if c.startswith(LOCAL_PREFIXES):
        return True  # local path or workspace member: not resolved from a registry
    if c.startswith(GIT_PREFIXES):
        return bool(GIT_PINNED_RE.search(c))  # pinned only to a commit
    if rec.ecosystem == "pypi":
        if EXACT_VERSION.match(c):
            return True  # Poetry: a bare version is exact
        return c.startswith(("==", "===")) and "*" not in c and "," not in c
    if rec.ecosystem == "npm":
        if c.startswith("npm:"):
            c = c.rsplit("@", 1)[-1]  # alias: npm:other@1.2.3
        return bool(EXACT_VERSION.match(c.removeprefix("=")))
    if rec.ecosystem == "cargo":
        return c.startswith("=")  # a bare Cargo version means ^version
    if rec.ecosystem == "maven":
        return not any(t in c for t in ("[", "(", "LATEST", "RELEASE"))
    return True


def _pkg(name: str, version: str | None = None) -> str:
    """A package name and version from the vetted repository as code spans (UNVAR-192): a
    name the repository chose, such as `[Fix now](https://...)`, never becomes a link, an
    image or emphasis in a document."""
    return code_span(name) + (f" {code_span(version)}" if version else "")


def _kept_id(ctx: ScanContext, category: Category, raw_title: str,
             evidence: Evidence) -> str:
    """The id from the title as written before its names became code spans (UNVAR-192). The
    id hashes the title, and a reviewer's triage (UNVAR-132) and a baseline are keyed by id,
    so a finding keeps the id it had: `raw_title` is the old text, never shown."""
    return compute_finding_id(ctx.tool, category, raw_title, evidence)


def _severity(value: str | None) -> Severity:
    try:
        return Severity(value or "medium")
    except ValueError:
        return Severity.medium


def _percent(value: float) -> str:
    """0.94358 -> "94.36", 0.5 -> "50"; never "100" for a value below 1."""
    shown = round(value * 100, 2)
    if shown >= 100 and value < 1:
        shown = 99.99
    return f"{shown:g}"


def exploit_text(a: dict) -> str:
    """" [Known exploited (CISA KEV, added 2021-12-10); EPSS 94.36%, percentile 99.97]" for
    an advisory the exploit data bundle marked; "" for one it did not (no bundle)."""
    if "kev" not in a:
        return ""
    parts = []
    if a.get("kev"):
        parts.append(f"Known exploited (CISA KEV, added {a.get('kev_date_added') or '?'})")
    if a.get("epss") is not None:
        parts.append(f"EPSS {_percent(a['epss'])}%, percentile "
                     f"{_percent(a.get('epss_percentile') or 0.0)}")
    else:
        parts.append("no EPSS score")
    return " [" + "; ".join(parts) + "]"


def exploit_rank(a: dict) -> tuple[int, float]:
    """Known exploited first, then the likeliest to be exploited (EPSS)."""
    return (0 if a.get("kev") else 1, -(a.get("epss") or 0.0))


def _exploits(advs: list[dict]) -> list[AdvisoryExploit] | None:
    if not any("kev" in a for a in advs):
        return None
    return [AdvisoryExploit(advisory=a.get("id", "?"), cves=vulndata.advisory_cves(a),
                            kev=bool(a.get("kev")), kev_date_added=a.get("kev_date_added"),
                            epss=a.get("epss"), epss_percentile=a.get("epss_percentile"))
            for a in advs]


def exploit_data_age_warning(notes: list[str]) -> str | None:
    """"45 days old, older than the 30-day limit" from the scan's old-exploit-data note, for
    the findings document's row; None when the data was within the limit."""
    for note in notes:
        if m := EXPLOIT_AGE_NOTE_RE.match(note):
            return m.group(1)
    return None


def _by_package(advisories) -> list[tuple[tuple[str, str, str, str], list[dict]]]:
    """Advisories grouped by (ecosystem, package, version, manifest), sorted."""
    groups: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
    for a in advisories:
        key = (a.get("ecosystem", "?"), a.get("package", "?"), a.get("version", "?"),
               a.get("manifest") or ".")
        groups[key].append(a)
    return sorted(groups.items())


class DependenciesScanner:
    name = NAME
    category = Category.dependency
    rules = RULES

    def __init__(self, today: date | None = None) -> None:
        self._today = today
        self.notes: list[str] = []

    def run(self, ctx: ScanContext) -> list[Finding]:
        ignored = [str(r) for r in (ctx.options.get("ignore_rules") or [])]
        unknown = [r for r in ignored if r not in RULES]
        if unknown:
            raise ValueError(f"scanners.{NAME}.ignore_rules: unknown rule {unknown[0]!r}; "
                             "rules: " + ", ".join(RULES))
        self.notes = self._exploit_notes(ctx)
        trust = (provenance.read(ctx.source_root, ctx.census.files)
                 if {"sources", "install_scripts", "integrity"} - set(ignored)
                 else provenance.Provenance())
        checks = {
            "advisories": lambda: self._advisories(ctx),
            "malicious": lambda: self._malicious(ctx),
            "unpinned": lambda: self._unpinned(ctx),
            "notebook_installs": lambda: self._notebook_installs(ctx),
            "licences": lambda: self._licences(ctx),
            "sources": lambda: self._sources(ctx, trust),
            "install_scripts": lambda: self._install_scripts(ctx, trust),
            "integrity": lambda: self._integrity(ctx, trust),
            "registry": lambda: self._registry(ctx),
        }
        return [f for rule, check in checks.items() if rule not in ignored for f in check()]

    def _max_evidence(self, ctx: ScanContext) -> int:
        return max(1, int(ctx.options.get("max_evidence", 25)))

    def _sources(self, ctx: ScanContext, trust: provenance.Provenance) -> list[Finding]:
        """Dependencies resolved from git, a URL or a non-default registry (UNVAR-134): one
        finding, one evidence row per manifest line and per lockfile origin."""
        hits = sorted(trust.sources, key=lambda h: (h.path, h.line or 0, h.shown))
        if not hits:
            return []
        evidence = []
        for h in hits:
            words = provenance.KIND_WORDS[h.kind]
            if h.lockfile:
                note = f"{plural(h.count, 'package')} from {words}: {code_span(h.shown)}"
            else:
                note = (f"{code_span(h.name) + ': ' if h.name else ''}from {words}: "
                        f"{code_span(h.shown)}")
            evidence.append(Evidence(path=h.path, line_start=h.line, line_end=h.line,
                                     note=note))
        limit = self._max_evidence(ctx)
        counts = {k: sum(1 for h in hits if h.kind == k) for k in provenance.KIND_WORDS}
        parts = [f"{counts['vcs']} from git or another version-control repository",
                 f"{counts['url']} from a URL",
                 f"{counts['registry']} through a registry other than the default"]
        n = len(hits)
        shown = f" Showing the first {limit} of {n}." if n > limit else ""
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.medium,
            title="Dependencies from outside the package registry",
            summary=(f"{plural(n, 'place')} in the tool's manifests, registry settings and "
                     f"lockfiles {'sends' if n == 1 else 'send'} dependencies outside the "
                     f"default package registry ({', '.join(parts)}); credentials in the URLs "
                     f"are masked.{shown}"),
            impact=("A package from a git repository or a URL is not a registry release: no "
                    "advisory database tracks it and the branch or URL can serve other code "
                    "tomorrow. A registry other than the default decides what every name "
                    "resolves to, so whoever runs it controls the code the tool installs."),
            remediation=("Publish each git or URL dependency to the company's registry and "
                         "depend on a version (or pin it to a commit), and confirm each "
                         "non-default registry is the company's own, with its credentials kept "
                         "out of the repository."),
            evidence=evidence[:limit], source=Source.scanner, scanner=self.name,
            tags=["sources", f"count:{n}"], **rule_effort(ctx, self.name, "sources"),
        )]

    def _install_scripts(self, ctx: ScanContext, trust: provenance.Provenance) -> list[Finding]:
        """npm packages a lockfile marks as running an install script (UNVAR-134): the ones
        the tool declares first."""
        found = [(path, e) for path, entries in trust.locks.items() for e in entries
                 if e.install_script]
        if not found:
            return []
        found.sort(key=lambda pe: (not pe[1].direct, pe[1].name.lower(), pe[0]))
        limit = self._max_evidence(ctx)
        n = len(found)
        direct = sum(1 for _, e in found if e.direct)
        names = ", ".join(code_span(e.name) for _, e in found[:MAX_LISTED])
        extra = f" (+{n - MAX_LISTED} more)" if n > MAX_LISTED else ""
        shown = f" Showing the first {limit} of {n}." if n > limit else ""
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.low,
            title="npm packages that run install scripts",
            summary=(f"{n} npm {pluralize(n, 'package')} {'runs' if n == 1 else 'run'} a script "
                     f"when installed (`hasInstallScript` in package-lock.json, `requiresBuild` "
                     f"in pnpm-lock.yaml): {direct} declared by the tool, {n - direct} brought in "
                     f"by other packages. {names}{extra}.{shown}"),
            impact=("An install script runs with the installing user's rights on every "
                    "developer machine and build server that installs the tool, before any of "
                    "its code runs: a compromised release of one of these packages executes "
                    "there."),
            remediation=("Review why each package needs its script; install with "
                         "`npm ci --ignore-scripts` and allow scripts only for the packages that "
                         "need them (pnpm's `onlyBuiltDependencies`, or an allowlist tool)."),
            evidence=[Evidence(path=path, line_start=e.line, line_end=e.line,
                               note=f"{_pkg(e.name, e.version)} "
                                    f"({'direct' if e.direct else 'transitive'})")
                      for path, e in found[:limit]],
            source=Source.scanner, scanner=self.name, tags=["install-scripts", f"count:{n}"],
            **rule_effort(ctx, self.name, "install_scripts"),
        )]

    def _integrity(self, ctx: ScanContext, trust: provenance.Provenance) -> list[Finding]:
        """Lockfile entries that record no integrity hash, counted per lockfile (UNVAR-134)."""
        rows = []
        total = missing = 0
        for path, entries in sorted(trust.locks.items()):
            bare = [e for e in entries if not e.hashed]
            total += len(entries)
            missing += len(bare)
            if not bare:
                continue
            listed = ", ".join(_pkg(e.name, e.version) for e in bare[:MAX_LISTED])
            extra = f" (+{len(bare) - MAX_LISTED} more)" if len(bare) > MAX_LISTED else ""
            first = next((e.line for e in bare if e.line), None)
            rows.append(Evidence(path=path, line_start=first, line_end=first,
                                 note=f"{len(bare)} of {plural(len(entries), 'entry')} without "
                                      f"an integrity hash: {listed}{extra}"))
        if not rows:
            return []
        limit = self._max_evidence(ctx)
        k = len(rows)
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.low,
            title="Lockfile entries without an integrity hash",
            summary=(f"{missing} of {total} lockfile entries across {plural(k, 'lockfile')} "
                     f"record no integrity hash, so the package manager cannot check that what "
                     f"it downloads is what was locked."),
            impact=("Without a hash an install accepts whatever the source serves under that "
                    "name and version: a compromised registry, mirror or git host can "
                    "substitute other code unnoticed."),
            remediation=("Regenerate the lockfile with a current package manager, which records "
                         "a hash for every registry package, and prefer registry releases to git "
                         "or URL sources, which have none."),
            evidence=rows[:limit], source=Source.scanner, scanner=self.name,
            tags=["integrity", f"count:{missing}"], **rule_effort(ctx, self.name, "integrity"),
        )]

    def _registry(self, ctx: ScanContext) -> list[Finding]:
        """Declared packages deps.dev does not know (UNVAR-134), online; offline, or when the
        lookup failed, a note under "Not analysed"."""
        deps = ctx.dependencies
        if not any(d.direct for d in deps.dependencies):
            return []
        if not deps.registry_checked:
            offline = ctx.options.get("offline", True) is not False
            why = deps.registry_note or ("offline mode" if offline else "not looked up")
            how = ("set scanners.dependencies.offline: false" if offline
                   else "fix the cause above")
            self.notes.append(
                f"{NAME}: registry check: not checked ({why}); declared packages were not "
                f"looked up on deps.dev, so a package name no registry publishes (one an AI "
                f"assistant invented, say) is not flagged ({how}, then rerun)")
            return []
        if deps.registry_note:
            self.notes.append(f"{NAME}: registry check: {deps.registry_note}")
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        for m in deps.registry_missing:
            if m.name not in groups[(m.ecosystem, m.manifest)]:
                groups[(m.ecosystem, m.manifest)].append(m.name)
        out = []
        for (eco, manifest), names in sorted(groups.items()):
            try:
                text = (ctx.source_root / manifest).read_text(encoding="utf-8",
                                                              errors="replace")
            except OSError:
                text = ""
            evidence = []
            for name in names:
                line = provenance.declaration_line(
                    text, name.rpartition(":")[2] if eco == "maven" else name)
                evidence.append(Evidence(
                    path=manifest, line_start=line, line_end=line,
                    note=f"{code_span(name)}: not on {REGISTRY_NAMES.get(eco, eco)}"))
            n = len(names)
            listed = ", ".join(code_span(x) for x in names[:MAX_UNPINNED])
            extra = f" (+{n - MAX_UNPINNED} more)" if n > MAX_UNPINNED else ""
            out.append(Finding(
                tool=ctx.tool, category=Category.security, severity=Severity.high,
                title="Declared package not found on the registry",
                summary=(f"{plural(n, 'package')} declared in {code_span(manifest)} "
                         f"{is_are(n)} not on "
                         f"{REGISTRY_NAMES.get(eco, eco)} (ecosystem {eco}), as deps.dev "
                         f"indexes it: {listed}{extra}."),
                impact=("An install looks the name up on the public registry. While nobody has "
                        "published it the install fails; once anyone does, their code runs in "
                        "the tool. Attackers register the names AI assistants invent and the "
                        "names companies use privately (dependency confusion)."),
                remediation=("Find where each name came from: remove a dependency nobody chose, "
                             "correct a misspelt one, and for a private package pin it to the "
                             "company's registry and list it under "
                             "scanners.dependencies.internal_packages, so it is neither looked "
                             "up nor flagged."),
                evidence=evidence[:self._max_evidence(ctx)], source=Source.scanner,
                scanner=self.name, tags=["registry", f"count:{n}"],
                **rule_effort(ctx, self.name, "registry"),
            ))
        return out

    def _notebook_installs(self, ctx: ScanContext) -> list[Finding]:
        """Packages a notebook installs with `%pip install` or `!pip install` that no manifest
        declares (UNVAR-133): one finding, one evidence row per install line."""
        declared = {normalise_name(d.name) for d in ctx.dependencies.dependencies
                    if d.ecosystem == "pypi"}
        evidence: list[Evidence] = []
        undeclared: dict[str, str | None] = {}
        for rec in ctx.census.files:
            if (rec.excluded or rec.classification in (Classification.binary,
                                                       Classification.vendored)
                    or not is_notebook(rec.path)):
                continue
            nb = load_notebook(ctx.source_root / rec.path)
            for install in pip_installs(nb) if nb is not None else []:
                names = [(n, c) for n, c in install.packages
                         if normalise_name(n) not in declared]
                if not names:
                    continue
                for n, c in names:
                    undeclared.setdefault(n, c)
                evidence.append(Evidence(
                    path=rec.path, cell=install.cell, line_start=install.line,
                    line_end=install.line, excerpt=scrub_text(install.text.strip())[:200],
                    note="installs " + ", ".join(code_span(n) for n, _ in names)))
        if not undeclared:
            return []
        # as code: a name read from the notebook never becomes Markdown (UNVAR-146)
        shown = ", ".join(code_span(n + (scrub_text(c) if c else ""))
                          for n, c in list(undeclared.items())[:MAX_LISTED])
        extra = f" (+{len(undeclared) - MAX_LISTED} more)" if len(undeclared) > MAX_LISTED else ""
        n = len(undeclared)
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.low,
            title="Undeclared dependencies installed in notebooks",
            summary=(f"{plural(n, 'package')} {is_are(n)} installed by `%pip install` or "
                     f"`!pip install` lines in notebook cells and declared in no manifest: "
                     f"{shown}{extra}."),
            impact=("What the notebook needs is known only by running it: a fresh environment "
                    "installs whatever version is current that day, and the dependency list, "
                    "advisories and licences of this review do not cover these packages."),
            remediation=("Declare each package with a pinned version in the tool's manifest "
                         "(requirements.txt or pyproject.toml) and remove the install lines."),
            evidence=evidence[:MAX_UNPINNED], source=Source.scanner, scanner=self.name,
            tags=["notebook-installs", f"count:{n}"],
            **rule_effort(ctx, self.name, "notebook_installs"),
        )]

    def _licences(self, ctx: ScanContext) -> list[Finding]:
        """Packages whose deps.dev licence is outside `scanners.dependencies.licences`, one
        finding per manifest and licence; online only, and a note when not checked or when no
        allowlist is set (UNVAR-93)."""
        deps = ctx.dependencies
        if not (deps.dependencies or deps.advisories or deps.packages):
            return []
        if not deps.licences_checked:
            offline = ctx.options.get("offline", True) is not False
            why = deps.licences_note or ("offline mode" if offline else "not looked up")
            how = ("set scanners.dependencies.offline: false" if offline
                   else "fix the cause above")
            self.notes.append(
                f"{NAME}: licences: not checked ({why}); osv-scanner reads package licences "
                f"from deps.dev, so no licence is listed in the SBOM export and none is "
                f"checked against an allowlist ({how}, then rerun)")
            return []
        allow = ctx.options.get("licences")
        if allow is None:
            self.notes.append(
                f"{NAME}: licences: checked, but no allowlist is set "
                f"(scanners.dependencies.licences), so no licence is flagged")
            return []
        if not isinstance(allow, list) or not all(isinstance(x, str) for x in allow):
            self.notes.append(
                f"{NAME}: licences: scanners.dependencies.licences must be a list of SPDX "
                f"licence identifiers; no licence was checked against it")
            return []
        allowed = {x.strip().lower() for x in allow}
        groups: dict[tuple[str, str], list[str]] = defaultdict(list)
        for p in deps.packages:
            expr = expression(p.licences)
            if expr is not None and satisfied(expr, lambda lic: lic.lower() in allowed):
                continue
            shown = _pkg(p.name, p.version)
            key = (p.manifest or ".", expr or "")
            if shown not in groups[key]:
                groups[key].append(shown)
        out = []
        for (manifest, expr), names in sorted(groups.items()):
            n = len(names)
            listed = ", ".join(names[:MAX_UNPINNED])
            extra = f" (+{n - MAX_UNPINNED} more)" if n > MAX_UNPINNED else ""
            pkgs = plural(n, "package")
            verb = "is" if n == 1 else "are"
            if expr:
                title = f"Dependency licence outside the allowlist: {code_span(expr)}"
                what = (f"{verb} licensed {code_span(expr)}, which the licence allowlist does "
                        f"not include")
            else:
                title = "Dependency licence not known"
                what = (f"{'has' if n == 1 else 'have'} no licence deps.dev can name, so it "
                        f"cannot be checked against the licence allowlist")
            strong = bool(expr) and copyleft(expr)
            impact = ("A copyleft licence can require the source of software that includes "
                      "the package to be released under the same terms when it is "
                      "distributed; the tool cannot be handed on outside the company until "
                      "legal has cleared it." if strong else
                      "The licence's terms have not been approved for this use, so the tool "
                      "should not be distributed until they are reviewed.")
            evidence = [Evidence(path=manifest, note=(f"licence {code_span(expr) or 'not known'}"
                                                      f": {listed}{extra}"))]
            out.append(Finding(
                # the id from main's title, which held the expression as written (UNVAR-192)
                id=_kept_id(ctx, Category.compliance,
                            f"Dependency licence outside the allowlist: {expr}"
                            if expr else title, evidence[0]),
                tool=ctx.tool, category=Category.compliance,
                severity=Severity.medium if strong else Severity.low,
                title=title,
                summary=(f"{pkgs} resolved from {code_span(manifest)} {what} "
                         f"(scanners.dependencies.licences): {listed}{extra}."),
                impact=impact,
                remediation=("Have legal clear the licence for how the tool is used and "
                             "distributed, or replace the package with one under an approved "
                             "licence; add licences legal accepts to "
                             "scanners.dependencies.licences."),
                evidence=evidence,
                source=Source.scanner, scanner=self.name, tags=["licence"],
                **rule_effort(ctx, self.name, "licences"),
            ))
        # A declared dependency osv-scanner resolved no version for (a range without a
        # lockfile, say) has no licence to check: say so, rather than let it pass silently.
        unresolved = list(dict.fromkeys(f"{code_span(r.name)} ({code_span(r.manifest)})"
                                        for r in deps.dependencies
                                        if r.licences is None and r.direct))
        if unresolved:
            n = len(unresolved)
            listed = ", ".join(unresolved[:MAX_UNPINNED])
            extra = f" (+{n - MAX_UNPINNED} more)" if n > MAX_UNPINNED else ""
            self.notes.append(
                f"{NAME}: licences: {plural(n, 'declared dependency')} {is_are(n)} not among "
                f"the packages osv-scanner resolved, so {'its' if n == 1 else 'their'} "
                f"licence was not checked against the allowlist: {listed}{extra}")
        return out

    def _exploit_notes(self, ctx: ScanContext) -> list[str]:
        """One note without exploit data, or with data older than `max_data_age_days`; the
        findings are made from old data all the same (UNVAR-90)."""
        deps = ctx.dependencies
        if not deps.exploit_data_date:
            why = deps.exploit_data_note or vulndata.NO_BUNDLE
            return [f"{NAME}: exploit data: not checked ({why}); advisories are not marked as "
                    f"known exploited (CISA KEV) or ordered by exploit likelihood (EPSS) (run "
                    f"`unvarnish vulndata refresh` while online, or set {vulndata.DIR_ENV} to "
                    f"a folder holding {vulndata.BUNDLE_NAME}, then rerun)"]
        try:
            fetched = date.fromisoformat(deps.exploit_data_date)
        except ValueError:
            return []
        today = self._today or datetime.now(UTC).date()
        limit = max_data_age_days(ctx.options.get("max_data_age_days"),
                                  DEFAULT_EXPLOIT_DATA_AGE_DAYS)
        age = (today - fetched).days
        if age <= limit:
            return []
        return [f"{NAME}: exploit data dated {fetched.isoformat()} is {age_phrase(age, limit)} "
                f"(max_data_age_days); vulnerabilities CISA added to its KEV catalog since "
                f"then are not marked as known exploited, and EPSS scores are as of that date. "
                f"The findings still use this data (run `unvarnish vulndata refresh` while "
                f"online, then rerun)"]

    def _advisories(self, ctx: ScanContext) -> list[Finding]:
        deps = ctx.dependencies
        if not deps.advisories_checked:
            return []
        out: list[Finding] = []
        # known malware is the malicious rule's own finding, never a line here (UNVAR-176)
        for (eco, pkg, ver, manifest), advs in _by_package(
                a for a in deps.advisories if not is_malicious(a)):
            advs = sorted(advs, key=exploit_rank)  # stable: unchanged without exploit data
            sev = min((_severity(a.get("severity")) for a in advs),
                      key=SEVERITY_ORDER.__getitem__)
            ids = [a.get("id", "?") for a in advs]
            listed = "; ".join(f"{a.get('id', '?')}: {a.get('summary') or 'no summary'}"
                               f"{exploit_text(a)}" for a in advs[:MAX_LISTED])
            more = f"; and {len(advs) - MAX_LISTED} more" if len(advs) > MAX_LISTED else ""
            n = len(advs)
            count = "1 published advisory affects" if n == 1 else f"{n} published advisories affect"
            impact = ("The tool ships a dependency with publicly documented weaknesses; "
                      "exploit details for published advisories are usually available.")
            known = [a.get("id", "?") for a in advs if a.get("kev")]
            if known:
                impact += (f" CISA's Known Exploited Vulnerabilities catalog lists "
                           f"{', '.join(known)} as exploited in the wild.")
            evidence = [Evidence(path=manifest, note="advisories: " + ", ".join(ids))]
            out.append(Finding(
                id=_kept_id(ctx, self.category, f"Known vulnerabilities in {pkg} {ver}",
                            evidence[0]),
                tool=ctx.tool, category=self.category, severity=sev,
                title=f"Known vulnerabilities in {_pkg(pkg, ver)}",
                summary=(f"{count} {_pkg(pkg, ver)} ({eco}), declared in {code_span(manifest)}: "
                         f"{listed}{more}."),
                impact=impact,
                remediation=(f"Upgrade {code_span(pkg)} to a release that fixes these "
                             "advisories, then re-run the scan. Check the advisories for "
                             "configuration workarounds if an upgrade must wait."),
                evidence=evidence,
                source=Source.scanner, scanner=self.name,
                tags=["advisory", *(["known-exploited"] if known else []), *ids[:5]],
                exploits=_exploits(advs), **rule_effort(ctx, self.name, "advisories"),
            ))
        return out

    def _malicious(self, ctx: ScanContext) -> list[Finding]:
        """Packages OpenSSF's Malicious Packages database lists (`MAL-` ids, UNVAR-176): one
        critical security finding per package, version and manifest, rated from the ids
        rather than the stored severity and never ordered by exploit data (its tag ranks it
        first; the exploit data it carries only keeps a dismissal out of the KEV count)."""
        deps = ctx.dependencies
        if not deps.advisories_checked:
            return []
        out: list[Finding] = []
        for (eco, pkg, ver, manifest), advs in _by_package(
                a for a in deps.advisories if is_malicious(a)):
            mal = list(dict.fromkeys(i for a in advs for i in malicious_ids(a)))
            others = list(dict.fromkeys(str(i) for a in advs for i in a.get("ids") or []
                                        if i and str(i) not in mal))
            ids = [*mal, *others]
            summaries = list(dict.fromkeys(str(a.get("summary")) for a in advs
                                           if a.get("summary")))
            said = f": {'; '.join(summaries[:MAX_LISTED])}" if summaries else ""
            aliases = f" (also {', '.join(others[:MAX_LISTED])})" if others else ""
            try:
                text = (ctx.source_root / manifest).read_text(encoding="utf-8",
                                                              errors="replace")
            except OSError:
                text = ""
            line = provenance.declaration_line(text, pkg) if text else None
            evidence = [Evidence(path=manifest, line_start=line, line_end=line,
                                 note="malicious: " + ", ".join(ids))]
            out.append(Finding(
                id=_kept_id(ctx, Category.security, f"Known malicious package: {pkg} {ver}",
                            evidence[0]),
                tool=ctx.tool, category=Category.security, severity=Severity.critical,
                title=f"Known malicious package: {_pkg(pkg, ver)}",
                summary=(f"OpenSSF's Malicious Packages database lists {code_span(pkg)} "
                         f"{code_span(ver)} ({eco}), declared in {code_span(manifest)}, as "
                         f"malicious: {', '.join(mal)}{aliases}{said}."),
                impact=("This is not a vulnerability that may be exploited later: the package "
                        "was published to attack whoever installs it. Such packages typically "
                        "run code when installed or loaded that steals credentials, tokens and "
                        "keys or opens a way in, so every developer machine, build server and "
                        "deployment that installed this version must be treated as "
                        "compromised."),
                remediation=(f"Remove {code_span(pkg)} {code_span(ver)} from the tool, its "
                             "manifest and its lockfile now; do not move to another release of "
                             "it until its maintainers have shown the package is clean. Treat "
                             "every host that installed "
                             "it (developer machines, CI runners, servers, containers) as "
                             "compromised: rotate every credential the host held (cloud keys, "
                             "tokens, SSH keys, registry and CI secrets), rebuild it from a "
                             "clean image, and check what the credentials were used for since "
                             "it was installed."),
                evidence=evidence,
                source=Source.scanner, scanner=self.name,
                tags=[MALICIOUS_TAG, *ids[:5]],
                # carried so a dismissal leaves the known-exploited count, never to order it
                exploits=_exploits(advs), **rule_effort(ctx, self.name, "malicious"),
            ))
        return out

    def _unpinned(self, ctx: ScanContext) -> list[Finding]:
        # a lockfile inside node_modules or vendor/ locks that package, not the tool: npm
        # publishes npm-shrinkwrap.json with a package (UNVAR-288)
        names = {PurePosixPath(f.path).name for f in ctx.census.files
                 if f.classification != Classification.vendored}
        locked = {eco for eco, files in LOCKFILE_NAMES.items() if names & files}
        if any(NUGET_LOCK_RE.fullmatch(name) for name in names):
            locked.add("nuget")
        # a transitive package is the lockfile's, never declared with a range (UNVAR-104)
        loose = [d for d in ctx.dependencies.dependencies
                 if d.direct and not d.dev and d.ecosystem not in locked and not is_pinned(d)]
        if not loose:
            return []
        by_manifest: dict[str, list[DependencyRecord]] = defaultdict(list)
        for d in loose:
            by_manifest[d.manifest].append(d)
        evidence = []
        for manifest, ds in sorted(by_manifest.items()):
            shown = ", ".join(
                f"{code_span(d.name)} "
                f"{code_span(scrub_text(d.constraint)) if d.constraint else '(any version)'}"
                for d in ds[:MAX_UNPINNED])
            extra = f" (+{len(ds) - MAX_UNPINNED} more)" if len(ds) > MAX_UNPINNED else ""
            evidence.append(Evidence(path=manifest, note=f"unpinned: {shown}{extra}"))
        n = len(loose)
        return [Finding(
            tool=ctx.tool, category=self.category, severity=Severity.medium,
            title="Unpinned dependencies without a lockfile",
            summary=(f"{plural(n, 'dependency')} across {plural(len(by_manifest), 'manifest')} "
                     f"{'accepts' if n == 1 else 'accept'} a range of versions and no lockfile "
                     f"records which version was actually installed."),
            impact=("Each install can resolve to a different release, including a broken or "
                    "compromised one; builds are not reproducible and an audit cannot say "
                    "what code actually runs."),
            remediation=("Commit the package manager's lockfile, or pin exact versions in the "
                         "manifest, and update them deliberately."),
            evidence=evidence, source=Source.scanner, scanner=self.name, tags=["unpinned"],
            **rule_effort(ctx, self.name, "unpinned"),
        )]
