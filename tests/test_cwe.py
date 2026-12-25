"""CWE ids on findings, carried into the documents, CSV and SARIF (UNVAR-95)."""

from __future__ import annotations

import csv
import io
import json
import logging
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from unvarnish.analysis.delta import match_findings
from unvarnish.artifacts import read_artifact
from unvarnish.export.findings_data import CSV_COLUMNS, csv_text, sarif_documents
from unvarnish.model.structured import strict_schema
from unvarnish.phases.base import PhaseRunner, PhaseStatus, build_context
from unvarnish.phases.extract import to_findings
from unvarnish.phases.git import GitPhase
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.rollup_modules import to_module_findings
from unvarnish.phases.rollup_tool import merge_similar_findings, to_tool_findings
from unvarnish.phases.scan import ScanPhase
from unvarnish.phases.verify import dedupe_findings
from unvarnish.scanners import builtin_scanners
from unvarnish.scanners.cwe import CWE_RULES, NO_CWE
from unvarnish.scanners.effort import EFFORT_RULES, rule_effort
from unvarnish.scanners.sast import SastScanner
from unvarnish.schemas.analysis import CandidateFinding, Unit, UnitExtraction
from unvarnish.schemas.finding import Category, Evidence, Finding, Severity, Source
from unvarnish.schemas.scan import ScannerFindings
from unvarnish.schemas.toolmodel import ToolCandidateFinding
from unvarnish.util.cwe import (
    CWE_IDS,
    CWE_MODEL_EXTRA,
    CWE_TOP25_2024,
    normalise_cwe,
    parse_cwe,
)

CWE_ID = re.compile(r"^CWE-[1-9]\d*$")
WEAKNESS_CATEGORIES = {Category.security, Category.data_handling, Category.dependency}
GOLDEN = Path(__file__).parent / "golden"


def _f(**kw) -> Finding:
    base = dict(tool="t", category=Category.security, severity=Severity.high, title="T",
                summary="s", impact="i", remediation="r", source=Source.scanner,
                scanner="secrets", evidence=[Evidence(path="a.py", line_start=1)])
    return Finding(**{**base, **kw})


# --- criterion 1: one table, complete for the weakness scanners ------------------------------

def test_every_weakness_rule_has_a_cwe_or_a_reason():
    weakness = {s.name for s in builtin_scanners() if s.category in WEAKNESS_CATEGORIES}
    assert weakness == {"secrets", "dependencies", "client_exposure", "end_of_life",
                        "hidden_text", "sast", "ai_usage", "deployment_exposure",
                        "sensitive_data", "n8n"}
    missing = [f"{s}.{r}" for s in sorted(weakness) for r in EFFORT_RULES[s]
               if not CWE_RULES.get(s, {}).get(r) and (s, r) not in NO_CWE]
    assert not missing, f"rules with no CWE and no reason in NO_CWE: {missing}"


def test_no_cwe_is_pinned_with_reasons():
    assert set(NO_CWE) == {("secrets", "suppression"), ("sast", "suppression"),
                           ("sast", "rule"), ("dependencies", "licences"),
                           ("ai_usage", "unbounded_calls"), ("n8n", "external_http"),
                           ("bus_factor", "unreviewed_history"),
                           ("runtime", "undocumented_env"), ("runtime", "no_error_tracking"),
                           ("hidden_text", "reviewer_text")}
    assert all(reason.strip() and "\n" not in reason for reason in NO_CWE.values())
    assert NO_CWE["secrets", "suppression"] == "reports a suppression, not a weakness"
    assert NO_CWE["sast", "suppression"] == "reports a suppression, not a weakness"
    assert NO_CWE["sast", "rule"] == "CWE comes from each opengrep rule's metadata"
    for scanner, rule in NO_CWE:  # a rule with a reason has no id as well
        assert not CWE_RULES.get(scanner, {}).get(rule)


def test_mixed_scanners_are_pinned_per_rule():
    assert CWE_RULES["hardcoded_infra"] == {"email": ("CWE-200",)}
    assert CWE_RULES["dependencies"]["registry"] == ("CWE-829",)
    for rule in ("prompt_injection", "output_sink", "agent_tools"):
        assert CWE_RULES["ai_usage"][rule]


def test_table_keys_exist_and_ids_are_well_formed():
    for scanner, rules in CWE_RULES.items():
        assert scanner in EFFORT_RULES
        for rule, ids in rules.items():
            assert rule in EFFORT_RULES[scanner], f"{scanner}.{rule} is not a rule"
            assert isinstance(ids, tuple) and ids, f"{scanner}.{rule}: empty; use NO_CWE"
            assert all(CWE_ID.match(i) for i in ids), f"{scanner}.{rule}: {ids}"
            assert list(ids) == normalise_cwe(list(ids))  # sorted, unique, canonical
    for scanner, rule in NO_CWE:
        assert rule in EFFORT_RULES[scanner], f"NO_CWE: {scanner}.{rule} is not a rule"


def test_table_spot_checks():
    assert CWE_RULES["secrets"]["credential"] == ("CWE-798",)
    assert CWE_RULES["client_exposure"]["unauthenticated_routes"] == ("CWE-306",)
    assert CWE_RULES["deployment_exposure"]["gha_script_injection"] == ("CWE-94",)
    assert CWE_RULES["dependencies"]["advisories"] == ("CWE-1395",)
    assert CWE_RULES["ai_usage"]["prompt_injection"] == ("CWE-1427",)
    literals = [r for r in EFFORT_RULES["deployment_exposure"] if r.endswith("_secret_literal")]
    assert len(literals) == 4
    assert all(CWE_RULES["deployment_exposure"][r] == ("CWE-798",) for r in literals)


def test_closed_list_is_the_top_25_every_table_id_and_the_ruled_extras():
    assert len(CWE_TOP25_2024) == 25 and len(set(CWE_TOP25_2024)) == 25
    assert {"CWE-79", "CWE-89", "CWE-798", "CWE-306", "CWE-862"} <= set(CWE_TOP25_2024)
    table = {i for rules in CWE_RULES.values() for ids in rules.values() for i in ids}
    assert CWE_MODEL_EXTRA == ("CWE-346",)  # UNVAR-186; each one is a ruling in decisions.md
    assert set(CWE_TOP25_2024) | table | set(CWE_MODEL_EXTRA) == set(CWE_IDS)
    assert list(CWE_IDS) == normalise_cwe(list(CWE_IDS))


def test_rule_effort_adds_a_cwe_only_where_the_table_has_one():
    ctx = SimpleNamespace(options={})
    assert rule_effort(ctx, "secrets", "credential")["cwe"] == ["CWE-798"]
    assert "cwe" not in rule_effort(ctx, "hygiene", "no_tests")
    assert "cwe" not in rule_effort(ctx, "sast", "suppression")


# --- schema: additive, normalised, never fails a load ----------------------------------------

OLD = {"tool": "t", "category": "security", "severity": "high", "title": "T", "summary": "s",
       "impact": "i", "remediation": "r", "source": "scanner", "evidence": [{"path": "a.py"}]}


def test_old_findings_load_and_dump_without_the_field():
    f = Finding.model_validate(OLD)
    assert f.cwe == []
    assert "cwe" not in f.model_dump() and '"cwe"' not in f.model_dump_json()
    sf = ScannerFindings.model_validate({"tool": "t", "findings": [OLD]})
    assert sf.findings[0].cwe == []


def test_the_id_does_not_depend_on_the_cwe():
    assert Finding.model_validate({**OLD, "cwe": ["CWE-798"]}).id == \
        Finding.model_validate(OLD).id


@pytest.mark.parametrize(("raw", "expected"), [
    ("798", ["CWE-798"]), (798, ["CWE-798"]), ("cwe-798", ["CWE-798"]),
    ("CWE-89: Improper Neutralization of Special Elements", ["CWE-89"]),
    (["CWE-89", "CWE-20", "798", "cwe-89"], ["CWE-20", "CWE-89", "CWE-798"]),
    (["SQL injection", "", None, "CWE-0", 0, -3, True], []),
    (None, []), ("nonsense", []), ({"x": 1}, []), (3.5, []),
])
def test_finding_cwe_is_normalised(raw, expected):
    assert Finding.model_validate({**OLD, "cwe": raw}).cwe == expected


def test_a_finding_with_a_cwe_dumps_and_round_trips():
    f = Finding.model_validate({**OLD, "cwe": "CWE-798"})
    assert f.model_dump(mode="json")["cwe"] == ["CWE-798"]
    assert Finding.model_validate_json(f.model_dump_json()) == f


def test_parse_cwe_takes_one_well_formed_id():
    assert parse_cwe("CWE-79") == "CWE-79" and parse_cwe("79") == "CWE-79"
    assert parse_cwe("cwe-0079") == "CWE-79"
    for bad in ("", "xss", "CWE-", "CWE-0", "CWE-79, CWE-89", "-5"):
        assert parse_cwe(bad) is None, bad


@pytest.mark.parametrize("raw", [
    "1" * 5000, "CWE-" + "1" * 5000, "see CWE-79 and CWE-" + "9" * 5000, ["CWE-79", "7" * 5000],
    10 ** 5000, "CWE-1\u0667", "\u0667\u0669",  # Arabic-Indic digits are not an id
], ids=["digits", "prefixed", "in-text", "in-list", "int", "mixed-digits", "arabic-indic"])
def test_odd_digits_never_fail_a_load(raw):
    """int() over more than 4300 digits raises; a hostile artifact or rule must still load."""
    got = Finding.model_validate({**OLD, "cwe": raw}).cwe
    assert got in ([], ["CWE-79"])
    assert parse_cwe(raw) is None
    c = CandidateFinding.model_validate(_cand(cwe=raw))
    assert c.cwe in ([], ["CWE-79"])
    ctx = SimpleNamespace(tool="t", options={}, source_root=Path("."))
    assert SastScanner()._finding(ctx, "rules.x", [_sast_item("a.py", 1, raw)], 25).cwe == got


# --- criterion 2: the model's ids come from a closed list -------------------------------------

def _cand(**kw) -> dict:
    return {"category": "security", "severity": "high", "title": "SQL injection",
            "summary": "s", "impact": "i", "remediation": "r", "line_start": 2, "line_end": 3,
            "confidence": 0.8, **kw}


def test_candidate_keeps_known_ids_and_drops_others_with_a_log(caplog):
    with caplog.at_level(logging.WARNING, logger="unvarnish.cwe"):
        c = CandidateFinding.model_validate(_cand(cwe=["CWE-89", "CWE-99999", "CWE-1427"]))
    assert c.cwe == ["CWE-89", "CWE-1427"]
    assert "CWE-99999" in caplog.text
    assert CandidateFinding.model_validate(_cand(cwe="89")).cwe == ["CWE-89"]
    assert CandidateFinding.model_validate(_cand(cwe=None)).cwe == []
    assert CandidateFinding.model_validate(_cand()).cwe == []
    t = ToolCandidateFinding.model_validate({**_cand(cwe=["CWE-306", "CWE-4"]),
                                             "paths": ["a.py"]})
    assert t.cwe == ["CWE-306"]


def test_a_finding_citing_cwe_346_keeps_it(caplog):
    """UNVAR-186: the case-study run's model proposed CWE-346 (Origin Validation Error) for a
    missing postMessage origin check, and it was dropped as off the list."""
    assert "CWE-346" in CWE_IDS
    with caplog.at_level(logging.WARNING, logger="unvarnish.cwe"):
        c = CandidateFinding.model_validate(_cand(cwe=["CWE-346"]))
        t = ToolCandidateFinding.model_validate({**_cand(cwe="cwe-346"), "paths": ["app.py"]})
    assert c.cwe == ["CWE-346"] and t.cwe == ["CWE-346"]
    assert "CWE-346" not in caplog.text
    [f], _ = to_findings([c], _unit(), "t", "m")
    assert f.cwe == ["CWE-346"]
    items = strict_schema(UnitExtraction)["$defs"]["CandidateFinding"]["properties"]["cwe"]
    assert "CWE-346" in items["items"]["enum"]


def test_strict_schema_offers_the_closed_list():
    schema = strict_schema(UnitExtraction)
    cand = schema["$defs"]["CandidateFinding"]
    assert "cwe" in cand["required"]
    items = cand["properties"]["cwe"]["items"]
    assert items["enum"] == list(CWE_IDS)


def _unit() -> Unit:
    return Unit(id="u1", tool="t", module_id="m1", path="app.py", language="python",
                kind="function", line_start=1, line_end=10, byte_start=0, byte_end=100,
                token_estimate=10, split_method="structural")


def test_the_conversion_sites_carry_the_cwe():
    c = CandidateFinding.model_validate(_cand(cwe=["CWE-89"]))
    [f], _ = to_findings([c], _unit(), "t", "m")
    assert f.cwe == ["CWE-89"]
    [f], _ = to_module_findings([c], "app.py", 10, "t", "m")
    assert f.cwe == ["CWE-89"]
    tc = ToolCandidateFinding.model_validate({**_cand(cwe=["CWE-306"]), "paths": ["app.py"]})
    [f], _ = to_tool_findings([tc], {"app.py"}, "t", "m")
    assert f.cwe == ["CWE-306"]


def test_merges_take_the_union():
    a = _f(source=Source.model, scanner=None, title="Admin routes lack authentication",
           cwe=["CWE-306"], evidence=[Evidence(path="a.py")])
    b = _f(source=Source.model, scanner=None, title="Admin routes lack authentication",
           cwe=["CWE-862", "CWE-306"], evidence=[Evidence(path="a.py"), Evidence(path="b.py")])
    [merged] = merge_similar_findings([a, b])
    assert merged.cwe == ["CWE-306", "CWE-862"]
    a2 = _f(source=Source.model, scanner=None, cwe=["CWE-89"])
    b2 = _f(source=Source.model, scanner=None, cwe=["CWE-20"],
            evidence=[Evidence(path="a.py", line_start=5)])
    [kept] = dedupe_findings([a2, b2])
    assert kept.cwe == ["CWE-20", "CWE-89"]


# --- sast: the rule's own metadata -----------------------------------------------------------

def _sast_item(path: str, line: int, cwe: object) -> dict:
    return {"check_id": "rules.x", "path": path, "start": {"line": line},
            "end": {"line": line},
            "extra": {"message": "m", "severity": "ERROR", "lines": "x",
                      "metadata": {"category": "security", "cwe": cwe}}}


@pytest.mark.parametrize(("cwe", "expected"), [
    ("CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
     ["CWE-89"]),
    (["CWE-79: XSS", "CWE-1333: ReDoS", "CWE-79"], ["CWE-79", "CWE-1333"]),
    ([f"CWE-{n}" for n in (9, 8, 7, 6, 5, 4, 3, 2)],  # capped at 5, lowest first
     ["CWE-2", "CWE-3", "CWE-4", "CWE-5", "CWE-6"]),
    (None, []), ("no id here", []),
])
def test_sast_reads_the_rules_cwe(cwe, expected):
    ctx = SimpleNamespace(tool="t", options={}, source_root=Path("."))
    f = SastScanner()._finding(ctx, "rules.x", [_sast_item("a.py", 1, cwe)], 25)
    assert f.cwe == expected


# --- the scan, its hash and the delta --------------------------------------------------------

def test_scan_gives_weakness_findings_their_cwe(ingested):
    eng, tool = ingested
    ctx = build_context(eng, tool)
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results)
    findings = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data.findings
    by_title = {f.title: f for f in findings}
    assert by_title["AWS access key ID in git history"].cwe == ["CWE-798"]
    assert by_title["No automated tests"].cwe == []
    raw = json.loads(ctx.paths.scanner_findings.read_text(encoding="utf-8"))
    no_tests = next(f for f in raw["data"]["findings"] if f["title"] == "No automated tests")
    assert "cwe" not in no_tests


def test_cwe_table_is_in_the_scan_inputs_hash(ingested, monkeypatch):
    eng, tool = ingested
    ctx = build_context(eng, tool)
    before = ScanPhase().inputs_hash(ctx)
    monkeypatch.setitem(CWE_RULES["secrets"], "credential", ("CWE-259",))
    assert ScanPhase().inputs_hash(ctx) != before


def test_a_cwe_appearing_is_not_a_change_in_the_delta():
    old = _f()
    new = _f(cwe=["CWE-798"])
    [entry] = match_findings([old], [new], 5)
    assert entry.status == "persistent"


# --- criterion 3 and 4: documents, CSV and SARIF ---------------------------------------------

def test_findings_document_shows_the_cwe():
    """The golden findings.md is checked byte for byte by test_baseline_delta."""
    text = (GOLDEN / "findings.md").read_text(encoding="utf-8")
    secrets = [ln for ln in text.splitlines() if "source: scanner (secrets)" in ln]
    assert secrets and all("· CWE-798 · id `" in ln for ln in secrets)
    others = [ln for ln in text.splitlines() if "source: scanner (bus_factor)" in ln]
    assert others and not any("CWE-" in ln for ln in others)


def test_csv_has_a_cwe_column_after_triage():
    assert CSV_COLUMNS[-3:] == ("Triage", "CWE", "AlsoSeenAt")  # AlsoSeenAt: UNVAR-185
    text = csv_text([_f(cwe=["CWE-798", "CWE-259"]), _f(title="U", cwe=[])])
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][-2] == "CWE"
    assert rows[1][-2] == "CWE-259; CWE-798" and rows[2][-2] == ""


def _rules(findings: list[Finding]) -> list[dict]:
    [doc] = sarif_documents("t", findings)
    return doc["runs"][0]["tool"]["driver"]["rules"]


def test_sarif_rules_carry_cwe_tags_unioned_across_findings():
    a = _f(cwe=["CWE-798"], evidence=[Evidence(path="a.py", line_start=1)])
    b = _f(cwe=["CWE-259", "CWE-798"], evidence=[Evidence(path="b.py", line_start=1)])
    [rule] = _rules([a, b])
    tags = rule["properties"]["tags"]
    assert [t for t in tags if t.startswith("external/")] == ["external/cwe/cwe-259",
                                                              "external/cwe/cwe-798"]
    [plain] = _rules([_f(title="Other")])
    assert not any(t.startswith("external/") for t in plain["properties"]["tags"])


def test_sarif_dependency_rules_get_a_security_severity():
    dep = _f(category=Category.dependency, scanner="dependencies", severity=Severity.high,
             title="Known-vulnerable package")
    [rule] = _rules([dep])
    assert rule["properties"]["security-severity"] == "8.0"
    assert "security" in rule["properties"]["tags"]
    info = _f(category=Category.dependency, scanner="dependencies", severity=Severity.info,
              title="Advisory without a score")
    [rule] = _rules([info])
    assert "security-severity" not in rule["properties"]
    proc = _f(category=Category.process, scanner="bus_factor", title="Bus factor")
    [rule] = _rules([proc])
    assert "security-severity" not in rule["properties"]
    assert "security" not in rule["properties"]["tags"]


def test_sarif_with_cwe_tags_and_dependency_rules_is_schema_valid():
    from tests.test_export_sarif_csv import SCHEMA, schema_errors

    findings = [_f(cwe=["CWE-798", "CWE-259"]),
                _f(cwe=["CWE-798"], evidence=[Evidence(path="b.py", line_start=1)]),
                _f(category=Category.dependency, scanner="dependencies", title="Old package",
                   cwe=["CWE-1395"]),
                _f(category=Category.dependency, scanner="dependencies", severity=Severity.info,
                   title="Advisory without a score")]
    [doc] = sarif_documents("t", findings)
    assert schema_errors(doc, SCHEMA) == []


# --- criterion 6: ask filters by CWE ---------------------------------------------------------

def test_ask_get_findings_filters_by_cwe(engagement, synthetic_repo):
    from tests.test_ask_tools import _tools
    from unvarnish.ask.loop import AskStep, call_args
    from unvarnish.ask.tools import TOOL_SPECS

    t = _tools(engagement, synthetic_repo)
    hits = t.get_findings(cwe="CWE-798")["findings"]
    assert hits and all("CWE-798" in f["cwe"] for f in hits)
    assert t.get_findings(cwe="798")["total"] == len(hits)
    assert t.get_findings(cwe="sql injection")["error"].startswith("malformed CWE id")
    everything = t.get_findings()["findings"]
    assert any("cwe" not in f for f in everything)  # a finding without one shows none
    out = t.dispatch("get_findings", {"cwe": "CWE-798", "tool": "alpha"})
    assert out["findings"] and all(f["tool"] == "alpha" for f in out["findings"])
    assert "cwe?" in TOOL_SPECS["get_findings"]
    name, args = call_args(AskStep(action="call", tool="get_findings", cwe="CWE-89"), None)
    assert name == "get_findings" and args["cwe"] == "CWE-89"


# --- prompt versions: only the prompts whose schema or text changed are bumped ---------------

# Versions and fingerprints on main before UNVAR-95 (b9e184c), from test_remediation_effort's
# _prompts(). The CWE field changes the extract and rollup schemas and the ask tool list.
# The prose entry is main's before UNVAR-188, whose fingerprint also covers the prose blocks.
BEFORE_CWE = {"extract": ("2026-11-10.1", "7ccc27823c2de5b6"),
              "rollup_module": ("2026-11-10.1", "2191cff1909d4c21"),
              "rollup_tool": ("2026-11-10.1", "1e6f775f448b2677"),
              "verify": ("2026-11-10.1", "bef7e77e73e89061"),
              "compare": ("2026-11-10.1", "008c946eea13cb45"),
              "ask": ("2026-10-17.1", "5da38c5cab521d36"),
              "prose": ("2026-10-18.1", "d7c90fc2a4d7c7e4")}


def test_prompt_versions_bumped_exactly_where_the_cwe_changed_the_prompt():
    from tests.test_remediation_effort import _prompts

    now = _prompts()
    changed = {n for n, (_, fp) in now.items() if fp != BEFORE_CWE[n][1]}
    # UNVAR-188 added the credential-count rule to two prose blocks.
    assert changed == {"extract", "rollup_module", "rollup_tool", "ask", "prose"}
    for name, (version, _) in now.items():
        old = BEFORE_CWE[name][0]
        assert (version > old) if name in changed else (version == old), name


# Versions and fingerprints on main before UNVAR-186 (97db56e). CWE-346 joins the schema's
# enum, which the extract and rollup system prompts carry.
BEFORE_CWE_346 = {"extract": ("2026-12-09.1", "d514edc342ef323e"),
                  "rollup_module": ("2026-12-09.1", "1d5579bdca0d8f58"),
                  "rollup_tool": ("2026-12-09.1", "f1c2ed6435a60fbe"),
                  "verify": ("2026-11-10.1", "bef7e77e73e89061"),
                  "compare": ("2026-11-10.1", "008c946eea13cb45"),
                  "ask": ("2026-12-09.1", "306d60ba3cc853e7"),
                  "prose": ("2026-12-10.1", "b80bad6502ccc1bc")}


def test_prompt_versions_bumped_where_cwe_346_changed_the_prompt():
    from tests.test_remediation_effort import _prompts

    now = _prompts()
    changed = {n for n, (_, fp) in now.items() if fp != BEFORE_CWE_346[n][1]}
    assert {"extract", "rollup_module", "rollup_tool"} <= changed
    for name in changed:
        assert now[name][0] > BEFORE_CWE_346[name][0], name
