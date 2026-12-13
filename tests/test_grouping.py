"""Findings that share one root cause, grouped after verification (UNVAR-185)."""

from __future__ import annotations

import random

from unvarnish.analysis.grouping import group_root_causes
from unvarnish.analysis.languages import Classification
from unvarnish.schemas.finding import (
    AlsoSeen,
    Category,
    Evidence,
    Finding,
    Severity,
    Source,
    Verification,
)
from unvarnish.schemas.inventory import Census, CensusTotals, FileRecord


def _f(title: str, path: str, line: int | None = 1, *, severity: Severity = Severity.medium,
       cwe: list[str] | None = None, category: Category = Category.security,
       verification: Verification | None = Verification.not_required,
       source: Source = Source.model, tags: list[str] | None = None) -> Finding:
    return Finding(tool="t", category=category, severity=severity, title=title, summary="s",
                   impact="i", remediation="r", source=source, model="m",
                   verification=verification, cwe=cwe or [], tags=tags or [],
                   evidence=[Evidence(path=path, line_start=line, line_end=line)])


def _census(*records: tuple[str, Classification]) -> Census:
    return Census(tool="t", totals=CensusTotals(), files=[
        FileRecord(path=p, bytes=1, lines=1, language=None, classification=c, excluded=False,
                   exclusion_reason=None) for p, c in records])


CENSUS = _census(("src/editor.js", Classification.source),
                 ("tests/editor.test.js", Classification.test),
                 ("README.md", Classification.docs), ("CHANGELOG.md", Classification.docs),
                 ("docs/plan.md", Classification.docs))


def _editor() -> list[Finding]:
    """One design choice (the editor trusts its framing parent and posts to *) as five
    findings in code, a test and three documents, with varied titles and CWEs."""
    return [
        _f("Editor trusts its framing parent and posts messages to *", "src/editor.js", 40,
           cwe=["CWE-346"]),
        _f("Test asserts the editor posts messages to any origin", "tests/editor.test.js", 12,
           cwe=["CWE-346", "CWE-942"]),
        _f("README documents that the editor posts messages to *", "README.md", 30,
           severity=Severity.high, cwe=["CWE-346", "CWE-942"]),
        _f("Changelog: editor now trusts framing parent and posts messages to *",
           "CHANGELOG.md", 7, cwe=["CWE-346"]),
        _f("Plan: editor posts messages to * from its framing parent", "docs/plan.md", 3,
           cwe=["CWE-1385", "CWE-346"]),
    ]


def test_one_pattern_in_code_tests_and_docs_is_one_finding_with_every_location():
    findings = _editor()
    out = group_root_causes(findings, CENSUS)
    assert len(out) == 1
    g = out[0]
    assert g.id == findings[0].id  # the code finding is the primary and keeps its id
    assert g.evidence[0] == findings[0].evidence[0]
    assert [e.path for e in g.evidence] == [
        "src/editor.js", "tests/editor.test.js", "README.md", "CHANGELOG.md", "docs/plan.md"]
    # tests before documents, then by severity, then by path
    assert [a.id for a in g.also_seen_at] == [f.id for f in findings[1:]]
    assert g.cwe == ["CWE-346", "CWE-942", "CWE-1385"]  # the union
    assert "occurrences:5" in g.tags


def test_a_docs_members_higher_severity_does_not_lift_the_group():
    out = group_root_causes(_editor(), CENSUS)
    assert out[0].severity == Severity.medium
    readme = next(a for a in out[0].also_seen_at if a.path == "README.md")
    assert readme.severity == Severity.high and readme.location() == "README.md:30"


def test_different_categories_and_unrelated_titles_stay_apart():
    a = _f("Editor posts messages to any origin", "src/editor.js", cwe=["CWE-346"])
    b = _f("Editor posts messages to any origin", "src/editor.js", 50,
           category=Category.reliability, cwe=["CWE-346"])
    c = _f("Database connection pool never closed", "src/db.js", cwe=["CWE-404"])
    assert len(group_root_causes([a, b, c], CENSUS)) == 3


def test_two_code_findings_sharing_a_cwe_in_two_files_stay_separate():
    a = _f("SQL built from the search box", "src/search.js", severity=Severity.high,
           cwe=["CWE-89"])
    b = _f("Report filter concatenated into a query", "src/report.js", severity=Severity.high,
           cwe=["CWE-89"])
    assert len(group_root_causes([a, b], CENSUS)) == 2


def test_same_titled_code_findings_in_two_files_stay_two_findings():
    """Two code files with one title are two places to fix (two credentials to rotate), so
    they never merge without a file in common; a document restating it joins the first."""
    a = _f("Hardcoded credential", "src/a.js", severity=Severity.high, cwe=["CWE-798"])
    b = _f("Hardcoded credential", "src/b.js", severity=Severity.high, cwe=["CWE-798"])
    near = _f("Hardcoded credentials", "src/c.js", severity=Severity.high, cwe=["CWE-798"])
    doc = _f("Hardcoded credential", "README.md", severity=Severity.high, cwe=["CWE-798"])
    out = group_root_causes([doc, near, b, a], CENSUS)
    assert sorted(f.evidence[0].path for f in out) == ["src/a.js", "src/b.js", "src/c.js"]
    first = next(f for f in out if f.id == a.id)
    assert [m.id for m in first.also_seen_at] == [doc.id]
    same_file = _f("Hardcoded credential", "src/a.js", 90, severity=Severity.high)
    assert len(group_root_causes([a, same_file], CENSUS)) == 1


def test_similar_titles_in_two_code_files_stay_apart():
    """Title-word Jaccard of 0.5 or more is not enough across code files: each is its own
    fix, with its own summary, remediation and verification."""
    pairs = [("Missing authentication on admin endpoint", "src/admin.js",
              "Missing authentication on export endpoint", "src/export.js", "CWE-306"),
             ("SQL injection in login", "src/login.js",
              "SQL injection in search", "src/search.js", "CWE-89")]
    for t1, p1, t2, p2, cwe in pairs:
        a = _f(t1, p1, severity=Severity.high, cwe=[cwe])
        b = _f(t2, p2, severity=Severity.high, cwe=[cwe])
        assert len(group_root_causes([a, b], CENSUS)) == 2, (t1, t2)
        # in one file, the same pair is one finding
        same = _f(t2, p1, 80, severity=Severity.high, cwe=[cwe])
        assert len(group_root_causes([a, same], CENSUS)) == 1, (t1, t2)


def test_a_shared_cwe_merges_unlike_titles_only_with_a_shared_cited_file():
    a = _f("Session cookie lacks the Secure flag", "src/server.js", 10, cwe=["CWE-614"])
    b = _f("Login response sets a plain-HTTP token", "src/server.js", 90, cwe=["CWE-614"])
    assert len(group_root_causes([a, b], CENSUS)) == 1
    b_other_cwe = _f(b.title, "src/server.js", 90, cwe=["CWE-319"])
    assert len(group_root_causes([a, b_other_cwe], CENSUS)) == 2
    b_elsewhere = _f(b.title, "src/login.js", 90, cwe=["CWE-614"])
    assert len(group_root_causes([a, b_elsewhere], CENSUS)) == 2
    # a cited file in common counts, not only the first evidence's
    b_cites = _f(b.title, "src/login.js", 90, cwe=["CWE-614"])
    b_cites.evidence.append(Evidence(path="src/server.js", line_start=12, line_end=12))
    assert len(group_root_causes([a, b_cites], CENSUS)) == 1


def test_a_shared_cwe_and_some_title_words_do_not_merge_two_code_files():
    """The plan's "shared CWE and 30% of title words" clause: across code files the shared
    file rule refuses it; in one file the shared file admits the pair on its CWE alone."""
    a = _f("Editor trusts its framing parent", "src/editor.js", cwe=["CWE-346"])
    b = _f("Uploader trusts any parent origin", "src/upload.js", cwe=["CWE-346"])
    assert len(group_root_causes([a, b], CENSUS)) == 2


def test_a_test_member_with_another_title_and_a_shared_cwe_joins_and_keeps_its_severity():
    code = _f("Server accepts requests without authentication", "src/server.js",
              cwe=["CWE-306"])
    test = _f("Fixture spins up an open endpoint", "tests/editor.test.js",
              severity=Severity.high, cwe=["CWE-306"])
    out = group_root_causes([test, code], CENSUS)
    assert len(out) == 1 and out[0].id == code.id and out[0].severity == Severity.medium
    assert out[0].also_seen_at == [AlsoSeen(
        id=test.id, title=test.title, severity=Severity.high, path="tests/editor.test.js",
        line_start=1, line_end=1, cwe=["CWE-306"])]


def test_rejected_and_scanner_findings_are_never_grouped():
    findings = _editor()
    findings[1].verification = Verification.rejected
    scanner = _f(findings[0].title, "src/editor.js", 41, source=Source.scanner,
                 verification=None)
    out = group_root_causes([*findings, scanner], CENSUS)
    assert len(out) == 3
    rejected = next(f for f in out if f.id == findings[1].id)
    assert not rejected.also_seen_at and len(rejected.evidence) == 1
    assert next(f for f in out if f.source == Source.scanner).also_seen_at == []
    group = next(f for f in out if f.id == findings[0].id)
    assert findings[1].id not in {a.id for a in group.also_seen_at}


def test_a_docs_only_group_takes_its_best_docs_member():
    docs = _editor()[2:]
    out = group_root_causes(docs, CENSUS)
    assert len(out) == 1
    assert out[0].id == docs[0].id  # README's high outranks the medium documents
    assert out[0].severity == Severity.high


def test_a_tests_member_leads_a_group_without_code():
    findings = _editor()[1:]
    out = group_root_causes(findings, CENSUS)
    assert len(out) == 1 and out[0].evidence[0].path == "tests/editor.test.js"
    assert out[0].severity == Severity.medium  # README's high does not lift it


def test_the_primary_is_the_most_severe_code_finding_and_confirmed_wins_a_tie():
    low = _f("Editor posts messages to *", "src/editor.js", 10, severity=Severity.low)
    unconfirmed = _f("Editor posts messages to *", "src/editor.js", 20, severity=Severity.high,
                     verification=None)
    confirmed = _f("Editor posts messages to *", "src/editor.js", 30, severity=Severity.high,
                   verification=Verification.confirmed)
    out = group_root_causes([low, unconfirmed, confirmed], CENSUS)
    assert len(out) == 1
    g = out[0]
    assert g.id == confirmed.id and g.severity == Severity.high
    assert g.verification == Verification.confirmed
    assert [a.id for a in g.also_seen_at] == [unconfirmed.id, low.id]


def test_without_a_census_the_path_decides_code_tests_or_docs():
    out = group_root_causes(_editor(), None)
    assert len(out) == 1 and out[0].evidence[0].path == "src/editor.js"


def test_grouping_is_deterministic_whatever_the_input_order():
    expected = group_root_causes(_editor(), CENSUS)
    for seed in range(6):
        shuffled = _editor()
        random.Random(seed).shuffle(shuffled)
        assert group_root_causes(shuffled, CENSUS) == expected


def test_occurrence_tags_are_summed_and_shared_evidence_kept_once():
    a = _f("Editor posts messages to *", "src/editor.js", 40, tags=["occurrences:3"])
    b = _f("Editor posts messages to *", "src/other.js", 9, tags=["occurrences:2"])
    b.evidence.append(Evidence(path="src/editor.js", line_start=40, line_end=40))
    out = group_root_causes([a, b], CENSUS)
    assert len(out) == 1
    assert out[0].tags == ["occurrences:5"]
    assert [(e.path, e.line_start) for e in out[0].evidence] == [("src/editor.js", 40),
                                                                 ("src/other.js", 9)]


def test_a_finding_without_members_is_unchanged_and_dumps_as_before():
    f = _f("Editor posts messages to *", "src/editor.js")
    out = group_root_causes([f], CENSUS)
    assert out == [f]
    assert "also_seen_at" not in out[0].model_dump()


def test_a_documentation_capped_leader_takes_no_member_with_code_evidence():
    """UNVAR-184 caps a finding resting on documentation alone at low and labels it; a later
    document finding that also cites code is not capped, so it must not join that group and
    sit, with its code evidence, under a low "documentation" label."""
    plan = _f("Render server has no authentication", "docs/plan.md", 3, severity=Severity.low,
              cwe=["CWE-306"])
    plan.basis = "documentation"
    # low as the model rated it, so the capped plan (same severity, earlier path) leads
    mixed = _f("Render server has no authentication", "docs/server.md", 9,
               severity=Severity.low, cwe=["CWE-306"])
    mixed.evidence.append(Evidence(path="server/render.js", line_start=20, line_end=20))
    census = _census(("docs/plan.md", Classification.docs),
                     ("docs/server.md", Classification.docs),
                     ("server/render.js", Classification.source))
    out = group_root_causes([plan, mixed], census)
    assert len(out) == 2
    assert {f.id for f in out} == {plan.id, mixed.id}
    assert all(not f.also_seen_at for f in out)


def test_a_documentation_capped_leader_still_groups_other_capped_documents():
    a = _f("Render server has no authentication", "docs/plan.md", 3, severity=Severity.low)
    b = _f("Render server has no authentication", "docs/server.md", 9, severity=Severity.low)
    a.basis = b.basis = "documentation"
    census = _census(("docs/plan.md", Classification.docs),
                     ("docs/server.md", Classification.docs))
    out = group_root_causes([a, b], census)
    assert len(out) == 1 and out[0].basis == "documentation"
    assert [s.id for s in out[0].also_seen_at] == [b.id]
