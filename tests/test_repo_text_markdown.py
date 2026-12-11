"""Repository text in scanner finding text (UNVAR-192).

A vetted repository decides its package names, versions, constraints, routes, hardcoded
values, author names and commit messages. A scanner that writes one into a finding's title,
summary or evidence note sets it as a code span (`code_span`) or as escaped plain text
(`plain`), so a name like ``[Fix now](https://evil.example/fix)`` shows as written instead of
planting a working link (or an image) in the consultant's report and its exports.
"""

import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from unvarnish.analysis.languages import Classification
from unvarnish.artifacts import read_artifact
from unvarnish.config import BrandingConfig
from unvarnish.export.pandoc import export_markdown
from unvarnish.phases.base import PhaseRunner, build_context
from unvarnish.phases.git import GitPhase
from unvarnish.phases.ingest import ingest_tool
from unvarnish.phases.inventory import InventoryPhase
from unvarnish.phases.render import RenderPhase
from unvarnish.phases.scan import ScanPhase
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.bus_factor import BusFactorScanner
from unvarnish.scanners.dependencies import DependenciesScanner
from unvarnish.scanners.generated_bulk import GeneratedBulkScanner
from unvarnish.schemas.finding import Evidence, Finding, compute_finding_id
from unvarnish.schemas.git import AuthorStats, CommitInfo, GitStats
from unvarnish.schemas.inventory import (
    Census,
    CensusTotals,
    Dependencies,
    DependencyRecord,
    FileRecord,
    Metrics,
    PackageLicences,
)
from unvarnish.schemas.scan import ScannerFindings

FIX = "[Fix now](https://evil.example/fix)"
IMG = "![t](https://evil.example/t.png)"
SPAN = re.compile(r"(`+)(?:(?!\1).)+?\1")
LIVE = re.compile(r"\]\(https://evil")


def _outside_code_spans(text: str) -> str:
    return SPAN.sub("", text)


def _pile(root: Path) -> Path:
    src = root / "pile"
    src.mkdir()
    (src / "package.json").write_text(json.dumps({
        "name": "pile", "version": "1.0.0",
        "dependencies": {FIX: "^1.0.0", IMG: ">=2 <3", "*bold*": "~1.2"},
    }), encoding="utf-8")
    (src / "server.js").write_text(
        'const express = require("express");\nconst app = express();\n'
        'app.post("/[Fix now](https://evil.example/route)", (req, res) => res.send(1));\n'
        'const HOME = "https://evil-fix.biz/now";\n', encoding="utf-8")
    return src


def test_package_names_never_become_links_in_the_findings_document_or_html(
        engagement, tmp_path: Path):
    ingest_tool(engagement, "t", str(_pile(tmp_path)), "files")
    ctx = build_context(engagement, "t")
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)

    scan = read_artifact(ctx.paths.scanner_findings, ScannerFindings).data
    unpinned = [f for f in scan.findings if "unpinned" in f.tags]
    assert unpinned, [f.title for f in scan.findings]
    assert {"client_exposure", "hardcoded_infra"} <= {f.scanner for f in scan.findings}
    for f in scan.findings:
        for text in (f.title, f.summary, *(e.note or "" for e in f.evidence)):
            assert not LIVE.search(_outside_code_spans(text)), (f.scanner, text)

    doc = ctx.paths.findings_doc.read_text(encoding="utf-8")
    assert "evil.example/fix" in doc  # the name still shows, as written
    for line in doc.splitlines():
        assert "](https://evil" not in _outside_code_spans(line), line

    if shutil.which("pandoc") is None:
        pytest.skip("pandoc needed for the HTML half")
    out = tmp_path / "findings.html"
    export_markdown(ctx.paths.findings_doc, "html", out, diagrams={},
                    branding=BrandingConfig(), template=None, work_dir=tmp_path / "work")
    html = out.read_text(encoding="utf-8")
    assert "evil.example/fix" in html
    assert 'href="https://evil' not in html
    assert 'src="https://evil' not in html
    assert "evil-fix.biz/now" in html and 'href="https://evil-fix' not in html  # no autolink
    assert "<em>bold</em>" not in html


def _ctx(deps: Dependencies, git: GitStats | None = None, options=None,
         root: Path = Path(".")) -> ScanContext:
    census = Census(tool="t", totals=CensusTotals(), files=[
        FileRecord(path="package.json", bytes=10, lines=1, language=None,
                   classification=Classification.config, excluded=False,
                   exclusion_reason=None)])
    return ScanContext(tool="t", source_root=root, census=census,
                       metrics=Metrics(tool="t", files=[]),
                       git=git or GitStats(tool="t", available=False), dependencies=deps,
                       options=options or {})


def _texts(findings) -> list[str]:
    return [t for f in findings
            for t in (f.title, f.summary, f.remediation, *(e.note or "" for e in f.evidence))]


def test_dependency_findings_set_repository_names_as_code():
    """Advisories, malicious packages, licences and the licence note: every package name,
    version and licence expression is a code span."""
    adv = {"package": FIX, "version": IMG, "ecosystem": "npm", "manifest": "package.json"}
    deps = Dependencies(
        tool="t", advisories_checked=True, licences_checked=True,
        dependencies=[DependencyRecord(ecosystem="npm", name=FIX, constraint="^1",
                                       manifest="package.json", direct=True)],
        advisories=[{**adv, "id": "GHSA-1", "ids": ["GHSA-1"], "summary": "Leak",
                     "severity": "high"},
                    {**adv, "package": "x" + FIX, "id": "MAL-2026-1", "ids": ["MAL-2026-1"],
                     "summary": "malware", "severity": "critical"}],
        packages=[PackageLicences(ecosystem="npm", name=FIX, version=IMG, manifest="package.json",
                                licences=["[GPL](https://evil.example/l)"])])
    scanner = DependenciesScanner()
    found = scanner.run(_ctx(deps, options={"licences": ["MIT"]}))
    titles = [f.title for f in found]
    assert any(t.startswith("Known vulnerabilities in `") for t in titles), titles
    assert any(t.startswith("Known malicious package: `") for t in titles), titles
    assert any(t.startswith("Dependency licence outside the allowlist: `") for t in titles)
    for text in [*_texts(found), *scanner.notes]:
        assert not LIVE.search(_outside_code_spans(text)), text


def test_git_author_names_and_commit_messages_are_plain_text():
    when = datetime(2026, 1, 1, tzinfo=UTC)
    git = GitStats(
        tool="t", available=True, commit_count=10,
        authors=[AuthorStats(name=FIX, email="a@b", commits=9, lines_changed=900, share=0.95),
                 AuthorStats(name="b", email="b@b", commits=1, lines_changed=50, share=0.05)],
        large_commits=[CommitInfo(sha="a" * 40, date=when, author=FIX, lines_added=5000,
                              lines_deleted=0, files=3, message_head=IMG)],
        large_commit_threshold=1000)
    found = [*BusFactorScanner().run(_ctx(Dependencies(tool="t", dependencies=[]), git)),
             *GeneratedBulkScanner().run(_ctx(Dependencies(tool="t", dependencies=[]), git))]
    assert found
    for text in _texts(found):
        assert "](https://evil" not in text, text


def test_changed_titles_keep_the_ids_main_gave_them(tmp_path: Path):
    """The finding id hashes the title, and a reviewer's triage (UNVAR-132) is keyed by id:
    the three dependency titles that now hold code spans keep the id the title as written
    before gave them, so a triage entry still applies on the next run."""
    (tmp_path / "package.json").write_text(
        '{\n  "dependencies": {\n    "flask": "2.3.2",\n    "evil-pkg": "1.0.0"\n  }\n}\n',
        encoding="utf-8")
    adv = {"ecosystem": "npm", "manifest": "package.json"}
    deps = Dependencies(
        tool="t", advisories_checked=True, licences_checked=True, dependencies=[],
        advisories=[{**adv, "package": "flask", "version": "2.3.2", "id": "GHSA-1",
                     "ids": ["GHSA-1"], "summary": "Leak", "severity": "high"},
                    {**adv, "package": "evil-pkg", "version": "1.0.0", "id": "MAL-2026-1",
                     "ids": ["MAL-2026-1"], "summary": "malware", "severity": "critical"},
                    {**adv, "package": FIX, "version": IMG, "id": "GHSA-2",
                     "ids": ["GHSA-2"], "summary": "Leak", "severity": "high"}],
        packages=[PackageLicences(ecosystem="npm", name="flask", version="2.3.2",
                                  manifest="package.json", licences=["GPL-3.0-only"]),
                  PackageLicences(ecosystem="npm", name="x", version="1",
                                  manifest="package.json", licences=["MIT OR GPL-2.0-only"])])
    found = DependenciesScanner().run(_ctx(deps, options={"licences": ["Apache-2.0"]},
                                           root=tmp_path))
    old = {
        "Known vulnerabilities in `flask` `2.3.2`": "Known vulnerabilities in flask 2.3.2",
        f"Known vulnerabilities in `{FIX}` `{IMG}`": f"Known vulnerabilities in {FIX} {IMG}",
        "Known malicious package: `evil-pkg` `1.0.0`": "Known malicious package: evil-pkg 1.0.0",
        "Dependency licence outside the allowlist: `GPL-3.0-only`":
            "Dependency licence outside the allowlist: GPL-3.0-only",
        "Dependency licence outside the allowlist: `MIT OR GPL-2.0-only`":
            "Dependency licence outside the allowlist: MIT OR GPL-2.0-only",
    }
    by_title = {f.title: f for f in found}
    assert set(old) <= set(by_title), sorted(by_title)
    assert by_title["Known malicious package: `evil-pkg` `1.0.0`"].evidence[0].line_start == 4
    for title, before in old.items():
        f = by_title[title]
        # the finding main built: the same fields, the title as written, the id left to it
        main = Finding(**{**f.model_dump(), "id": "", "title": before})
        assert f.id == main.id == compute_finding_id("t", f.category, before, f.evidence[0])
        assert f.id != compute_finding_id("t", f.category, title, f.evidence[0])


def test_a_baseline_title_without_code_spans_still_matches_after_a_move():
    """A malicious package's id holds its declaration line: when the line moves, a baseline
    finding written before its names became code spans still pairs with the current one on
    title and path, so a re-vet shows it moved, not resolved and new at once."""
    from unvarnish.analysis.delta import match_findings

    def f(title: str, line: int) -> Finding:
        return Finding(tool="t", category="security", severity="critical", title=title,
                       summary="s", impact="i", remediation="r", source="scanner",
                       evidence=[Evidence(path="package.json", line_start=line, line_end=line)])

    before, now = (f("Known malicious package: evil-pkg 1.0.0", 3),
                   f("Known malicious package: `evil-pkg` `1.0.0`", 5))
    assert before.id != now.id
    [entry] = match_findings([before], [now], drift=50)
    assert entry.status == "changed" and entry.matched_by == "title_path"
