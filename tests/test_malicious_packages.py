"""Known malicious packages (UNVAR-176).

OSV records from OpenSSF's Malicious Packages database have ids starting `MAL-` and usually
no CVSS or database severity. A dependency whose advisory ids or aliases include one is its
own critical security finding, not a medium line in the grouped advisory finding.

`tests/data/osv/malicious-packages.json` is a recorded report in the shape
`osv-scanner scan source --format json` emits, built from the existing advisory fixtures'
shape rather than a live run (no network here). MAL-2025-47141 for @ctrl/tinycolor 4.1.1 is
the real record's id and summary; the other ids, packages and texts are made up. It holds a
MAL-only group, a MAL id grouped with its GHSA alias, and a MAL group with a CVE beside an
ordinary advisory of the same package."""

from __future__ import annotations

import csv
import gzip
import json
from datetime import date
from pathlib import Path

from unvarnish.analysis.advisories import is_malicious, malicious_ids, parse_osv
from unvarnish.analysis.vulndata import annotate
from unvarnish.export.findings_data import csv_text, sarif_documents
from unvarnish.export.sbom import cyclonedx_document
from unvarnish.render.findings import finding_order, vulnerability_text
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.dependencies import RULES, DependenciesScanner
from unvarnish.scanners.effort import EFFORT_RULES
from unvarnish.schemas.finding import (
    AdvisoryExploit,
    Category,
    Evidence,
    Finding,
    Severity,
    Source,
)
from unvarnish.schemas.git import GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, Metrics

FIXTURE = Path(__file__).parent / "data" / "osv" / "malicious-packages.json"
TINY = "Known malicious package: `@ctrl/tinycolor` `4.1.1`"
COLOUR = "Known malicious package: `colour-helpers` `2.0.7`"
REQESTS = "Known malicious package: `reqests` `2.31.0`"
PACKAGE_LOCK = """{
  "name": "tool",
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"@ctrl/tinycolor": "4.1.1", "colour-helpers": "2.0.7"}},
    "node_modules/@ctrl/tinycolor": {"version": "4.1.1"},
    "node_modules/colour-helpers": {"version": "2.0.7"}
  }
}
"""
REQUIREMENTS = "flask==2.3.2\nreqests==2.31.0\n"


def recorded_report(root: Path) -> dict:
    """The fixture with each source path under `root`, as osv-scanner reports absolute paths."""
    report = json.loads(FIXTURE.read_text(encoding="utf-8"))
    for result in report["results"]:
        result["source"]["path"] = str(root / result["source"]["path"])
    return report


def _tool_root(tmp_path: Path) -> Path:
    (tmp_path / "package-lock.json").write_text(PACKAGE_LOCK, encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
    return tmp_path


def _deps(root: Path, advisories: list[dict] | None = None) -> Dependencies:
    return Dependencies(tool="alpha", dependencies=[], advisories_checked=True,
                        advisories=(advisories if advisories is not None
                                    else parse_osv(recorded_report(root), root)))


def _ctx(root: Path, deps: Dependencies, **options) -> ScanContext:
    return ScanContext(tool="alpha", source_root=root,
                       census=Census(tool="alpha", totals=CensusTotals(), files=[]),
                       metrics=Metrics(tool="alpha", files=[]),
                       git=GitStats(tool="alpha", available=False), dependencies=deps,
                       options=options)


def _findings(root: Path, deps: Dependencies | None = None, **options) -> dict[str, Finding]:
    found = DependenciesScanner(today=date(2026, 12, 10)).run(
        _ctx(root, deps or _deps(root), **options))
    return {f.title: f for f in found}


# --- the recorded report -------------------------------------------------------------------------

def test_malicious_ids_come_from_the_id_and_the_aliases():
    assert malicious_ids({"id": "MAL-2025-47141"}) == ["MAL-2025-47141"]
    assert malicious_ids({"id": "GHSA-x", "ids": ["GHSA-x", "MAL-2025-90001"]}) == [
        "MAL-2025-90001"]
    assert malicious_ids({"id": "GHSA-x", "ids": ["GHSA-x", "CVE-2024-1"]}) == []
    assert not is_malicious({"id": "PYSEC-2024-1"}) and is_malicious({"ids": ["MAL-2024-1"]})


def test_parse_osv_rates_every_group_with_a_mal_id_critical(tmp_path):
    out = {a["id"]: a for a in parse_osv(recorded_report(tmp_path), tmp_path)}
    assert set(out) == {"MAL-2025-47141", "GHSA-2c8m-5w4q-9fhx", "MAL-2024-31337",
                        "GHSA-7h5r-q3xw-c4m9", "GHSA-m2qf-hxjv-5gpq"}
    # MAL-only, with no CVSS and no database severity
    assert out["MAL-2025-47141"]["severity"] == "critical"
    assert out["MAL-2025-47141"]["manifest"] == "package-lock.json"
    # a MAL id grouped with its GHSA alias
    assert out["GHSA-2c8m-5w4q-9fhx"]["ids"] == ["GHSA-2c8m-5w4q-9fhx", "MAL-2025-90001"]
    assert out["GHSA-2c8m-5w4q-9fhx"]["severity"] == "critical"
    # a MAL id grouped with a CVE; the package's ordinary advisory keeps its own rating
    assert "CVE-2024-99001" in out["MAL-2024-31337"]["ids"]
    assert out["MAL-2024-31337"]["severity"] == "critical"
    assert out["GHSA-7h5r-q3xw-c4m9"]["severity"] == "high"
    assert out["GHSA-m2qf-hxjv-5gpq"]["severity"] == "high"


# --- criteria 1, 2 and 5: its own finding -------------------------------------------------------

def test_each_malicious_package_is_its_own_critical_security_finding(tmp_path):
    root = _tool_root(tmp_path)
    found = _findings(root)
    for title in (TINY, COLOUR, REQESTS):
        f = found[title]
        assert f.severity == Severity.critical and f.category == Category.security
        assert f.scanner == "dependencies" and f.source == Source.scanner
        assert "malicious-package" in f.tags and "advisory" not in f.tags
        assert f.cwe == ["CWE-506"]
    tiny = found[TINY]
    assert "MAL-2025-47141" in tiny.summary and "Malicious code in @ctrl/tinycolor" in tiny.summary
    assert "`package-lock.json`" in tiny.summary
    assert "MAL-2025-90001" in found[COLOUR].summary


def test_malicious_findings_carry_manifest_file_and_line_evidence(tmp_path):
    root = _tool_root(tmp_path)
    found = _findings(root)
    tiny, colour, reqests = found[TINY], found[COLOUR], found[REQESTS]
    assert (tiny.evidence[0].path, tiny.evidence[0].line_start) == ("package-lock.json", 5)
    assert (colour.evidence[0].path, colour.evidence[0].line_start) == ("package-lock.json", 5)
    assert (reqests.evidence[0].path, reqests.evidence[0].line_start) == ("requirements.txt", 2)
    assert "MAL-2025-47141" in tiny.evidence[0].note
    assert "MAL-2025-90001" in colour.evidence[0].note
    assert "GHSA-2c8m-5w4q-9fhx" in colour.evidence[0].note
    # a manifest that is not on disk still gives its path, without a line
    gone = _findings(tmp_path / "elsewhere", _deps(root))
    assert gone[TINY].evidence[0].path == "package-lock.json"
    assert gone[TINY].evidence[0].line_start is None


def test_malicious_advisories_are_not_folded_into_the_grouped_advisory_finding(tmp_path):
    root = _tool_root(tmp_path)
    found = _findings(root)
    grouped = [f for f in found.values() if f.title.startswith("Known vulnerabilities in")]
    assert sorted(f.title for f in grouped) == ["Known vulnerabilities in `flask` `2.3.2`",
                                                "Known vulnerabilities in `reqests` `2.31.0`"]
    reqests = found["Known vulnerabilities in `reqests` `2.31.0`"]
    assert reqests.severity == Severity.high
    assert "GHSA-7h5r-q3xw-c4m9" in reqests.summary
    for f in grouped:
        assert "MAL-" not in f.summary and "MAL-" not in f.evidence[0].note
        assert not any(t.startswith("MAL-") for t in f.tags)


def test_remediation_says_remove_and_rotate_never_upgrade(tmp_path):
    for f in (f for f in _findings(_tool_root(tmp_path)).values()
              if f.title.startswith("Known malicious package")):
        text = f.remediation.lower()
        assert "remove" in text and "rotate every credential" in text
        assert "upgrade" not in text and "upgrade" not in (f.effort_note or "").lower()


def test_malicious_findings_are_not_ordered_by_epss(tmp_path):
    """Exploit data marks the CVE in the mixed group, but the malicious finding is ordered
    ahead of every other finding of its severity whatever the EPSS or KEV data says."""
    root = _tool_root(tmp_path)
    bundle = tmp_path / "vulndata.gz"
    header = {"format": 1, "fetched": "2026-12-09", "kev_source": "test",
              "epss_source": "test", "kev": {"CVE-2023-30861": "2024-01-02"}}
    with gzip.open(bundle, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps(header) + "\n")
        fh.write("CVE-2024-99001,0.00010,0.01000\nCVE-2023-30861,0.97000,0.99900\n")
    advisories, fetched, why = annotate(parse_osv(recorded_report(root), root), bundle)
    assert fetched == "2026-12-09", why
    deps = _deps(root, advisories)
    deps.exploit_data_date = fetched
    found = _findings(root, deps)
    flask = found["Known vulnerabilities in `flask` `2.3.2`"]
    assert flask.severity == Severity.critical and "known-exploited" in flask.tags
    ordered = sorted(found.values(), key=finding_order)
    assert {f.title for f in ordered[:3]} == {COLOUR, REQESTS, TINY}
    assert ordered[3] is flask


def test_malicious_is_a_rule_with_a_band_and_can_be_listed(tmp_path):
    assert RULES["malicious"].severity == Severity.critical
    assert "malicious" in EFFORT_RULES["dependencies"]
    root = _tool_root(tmp_path)
    # switching the ordinary advisories off leaves the malicious packages reported
    found = _findings(root, ignore_rules=["advisories"])
    assert {TINY, COLOUR, REQESTS} <= set(found)
    assert not any(t.startswith("Known vulnerabilities") for t in found)
    assert not any(t.startswith("Known malicious")
                   for t in _findings(root, ignore_rules=["malicious"]))


def test_an_inventory_from_before_the_rating_still_gives_a_critical_finding(tmp_path):
    """dependencies.json written before this change stored the MAL group as medium; the scan,
    which reruns, rates it from the ids, not the stored severity."""
    root = _tool_root(tmp_path)
    old = [dict(a, severity="medium") for a in parse_osv(recorded_report(root), root)]
    found = _findings(root, _deps(root, old))
    assert found[TINY].severity == Severity.critical
    assert vulnerability_text(old).startswith("5 (3 critical")


# --- criterion 4: CycloneDX, SARIF and CSV ------------------------------------------------------

def test_cyclonedx_lists_the_malicious_package_under_its_mal_id(tmp_path):
    from tests.test_sbom_licences import schema_errors

    root = _tool_root(tmp_path)
    doc = cyclonedx_document("alpha", _deps(root), timestamp=_now())
    assert schema_errors(doc) == []
    vulns = {v["id"]: v for v in doc["vulnerabilities"]}
    assert {"MAL-2025-47141", "MAL-2025-90001", "MAL-2024-31337"} <= set(vulns)
    assert "GHSA-2c8m-5w4q-9fhx" not in vulns  # listed under its MAL id, with this as a ref
    colour = vulns["MAL-2025-90001"]
    assert {r["id"] for r in colour["references"]} == {"GHSA-2c8m-5w4q-9fhx"}
    mixed = vulns["MAL-2024-31337"]
    assert {r["id"] for r in mixed["references"]} == {"PYSEC-2024-777", "CVE-2024-99001"}
    for vid in ("MAL-2025-47141", "MAL-2025-90001", "MAL-2024-31337"):
        v = vulns[vid]
        assert v["ratings"][0]["severity"] == "critical"
        assert "malicious" in v["ratings"][0]["justification"].lower()
        assert v["cwes"] == [506]
        assert "rotate every credential" in v["recommendation"]
        assert v["source"]["url"].endswith(f"/vulnerability/{vid}")
    assert vulns["GHSA-7h5r-q3xw-c4m9"]["ratings"][0]["severity"] == "high"
    assert "cwes" not in vulns["GHSA-7h5r-q3xw-c4m9"]
    # an inventory from before this change (stored medium, GHSA first) gives the same
    old = [dict(a, severity="medium") for a in parse_osv(recorded_report(root), root)]
    again = {v["id"]: v for v in cyclonedx_document("alpha", _deps(root, old),
                                                    timestamp=_now())["vulnerabilities"]}
    assert again["MAL-2025-90001"]["ratings"][0]["severity"] == "critical"


def test_sarif_and_csv_carry_the_malicious_finding(tmp_path):
    from tests.test_export_sarif_csv import SCHEMA, schema_errors

    findings = list(_findings(_tool_root(tmp_path)).values())
    [doc] = sarif_documents("alpha", findings)
    assert schema_errors(doc, SCHEMA) == []
    run = doc["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = [r for r in run["results"]
               if rules[r["ruleId"]]["shortDescription"]["text"].startswith("Known malicious")]
    assert len(results) == 3
    tiny = next(r for r in results if "MAL-2025-47141" in r["message"]["text"])
    assert tiny["level"] == "error"
    region = tiny["locations"][0]["physicalLocation"]
    assert region["artifactLocation"]["uri"] == "package-lock.json"
    assert region["region"]["startLine"] == 5
    rule = rules[tiny["ruleId"]]
    assert rule["properties"]["security-severity"] == "9.5"
    assert "external/cwe/cwe-506" in rule["properties"]["tags"]
    rows = list(csv.DictReader(csv_text(findings).splitlines(keepends=True)))
    row = next(r for r in rows if r["Summary"] == TINY)
    assert (row["Severity"], row["Category"], row["Path"], row["Lines"], row["CWE"]) == (
        "critical", "security", "package-lock.json", "5", "CWE-506")


# --- criterion 3: the leadership brief and the candidate verdicts --------------------------------

def _crowd(tool: str, n: int) -> list[Finding]:
    """n critical findings, each a known-exploited advisory with a high EPSS score."""
    return [Finding(tool=tool, category=Category.dependency, severity=Severity.critical,
                    title=f"Known vulnerabilities in pkg{k} 1.0", summary="s", impact="i",
                    remediation="r", source=Source.scanner, scanner="dependencies",
                    evidence=[Evidence(path="a.txt", line_start=1)],
                    exploits=[AdvisoryExploit(advisory=f"GHSA-{k}", cves=[f"CVE-2024-{k}"],
                                              kev=True, kev_date_added="2024-01-01",
                                              epss=0.97, epss_percentile=0.999)])
            for k in range(n)]


def test_brief_top_risks_and_fix_now_include_the_malicious_package(engagement, synthetic_repo,
                                                                   tmp_path):
    from tests.test_compare_phase import _compare_stub, _two_tools
    from unvarnish.phases.compare import load_tool_inputs
    from unvarnish.render.brief import TOP_FINDINGS, build_brief_context

    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    alpha, beta = (load_tool_inputs(engagement, t) for t in ("alpha", "beta"))
    before = build_brief_context(engagement, [alpha, beta], [])
    fix_now = before["plan"][0]["count"]
    tiny = _findings(_tool_root(tmp_path))[TINY]
    alpha.scan.findings += [*_crowd("alpha", TOP_FINDINGS + 2), tiny]
    ctx = build_brief_context(engagement, [alpha, beta], [])
    assert ctx["top"][0]["title"] == TINY and ctx["top"][0]["severity"] == "critical"
    assert ctx["top"][0]["location"] == "package-lock.json:5"
    assert ctx["plan"][0]["label"] == "Fix now"
    assert ctx["plan"][0]["count"] == fix_now + TOP_FINDINGS + 3
    assert TINY in [t["title"] for t in ctx["prose_facts"]["portfolio_summary"][
        "highest_findings"]]


def test_candidate_verdicts_count_the_malicious_package_as_critical(engagement, synthetic_repo,
                                                                    tmp_path):
    """The rules key off the critical count, so a malicious package alone makes a tool `fix`
    (rule 4) where it would otherwise have nothing critical or high."""
    from tests.test_compare_phase import _compare_stub, _two_tools
    from unvarnish.analysis.comparison import risk_row
    from unvarnish.analysis.verdict import tool_verdicts, verdict_inputs
    from unvarnish.phases.compare import load_tool_inputs

    _two_tools(engagement, synthetic_repo, _compare_stub(), model_for=())
    alpha = load_tool_inputs(engagement, "alpha")
    alpha.scan.findings = [f for f in alpha.scan.findings
                           if f.severity not in (Severity.critical, Severity.high)]

    def verdict(i):
        risk = risk_row(i.tool, i.census, i.metrics, i.git, i.scan, i.model_findings, i.deps,
                        model_analysed=False, triage=i.triage, extra=i.extra)
        vin = verdict_inputs(i, risk)
        return vin, tool_verdicts([vin], [], None, normalised=True)[0]

    clean, v = verdict(alpha)
    assert clean.by_severity.get("critical", 0) == 0 and v.rule != 4
    alpha.scan.findings.append(_findings(_tool_root(tmp_path))[TINY])
    vin, v = verdict(alpha)
    assert vin.by_severity["critical"] == 1
    assert (v.verdict, v.rule) == ("fix", 4)
    assert "1 critical, 0 high findings" in v.facts


def _now():
    from datetime import UTC, datetime
    return datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def test_scanner_text_version_is_bumped_so_scans_rerun_once():
    from unvarnish.phases.scan import SCANNER_TEXT_VERSION

    assert SCANNER_TEXT_VERSION == "2026-12-15.11"


def test_dismissing_a_malicious_package_takes_its_kev_advisory_out_of_the_count(tmp_path):
    """A MAL group whose CVE CISA lists counts in the known-exploited total; dismissing its
    finding as a false positive takes it out again, as for any advisory finding (UNVAR-132).
    The exploit data it carries for that never orders it."""
    from unvarnish.analysis.triage import dismissed_kev
    from unvarnish.config import TriageConfig, TriageEntry

    root = _tool_root(tmp_path)
    bundle = tmp_path / "vulndata.gz"
    header = {"format": 1, "fetched": "2026-12-09", "kev_source": "test",
              "epss_source": "test", "kev": {"CVE-2024-99001": "2024-01-02"}}
    with gzip.open(bundle, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps(header) + "\n")
        fh.write("CVE-2024-99001,0.00010,0.01000\nCVE-2023-30861,0.97000,0.99900\n")
    advisories, fetched, why = annotate(parse_osv(recorded_report(root), root), bundle)
    assert fetched == "2026-12-09", why
    assert sum(1 for a in advisories if a.get("kev")) == 1
    deps = _deps(root, advisories)
    deps.exploit_data_date = fetched
    found = _findings(root, deps)
    reqests = found[REQESTS]
    triage = TriageConfig(findings={reqests.id: TriageEntry(
        status="false_positive", reason="A test record.")})
    assert dismissed_kev(list(found.values()), triage) == 1
    ordered = sorted(found.values(), key=finding_order)
    assert {f.title for f in ordered[:3]} == {COLOUR, REQESTS, TINY}
