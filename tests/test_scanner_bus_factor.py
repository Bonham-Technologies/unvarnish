from pathlib import Path

from unvarnish.scanners import builtin_scanners
from unvarnish.scanners.base import ScanContext
from unvarnish.scanners.bus_factor import BusFactorScanner
from unvarnish.schemas.finding import Severity
from unvarnish.schemas.git import AuthorStats, GitStats
from unvarnish.schemas.inventory import Census, CensusTotals, Dependencies, Metrics


def _ctx(git: GitStats, share: float = 0.9) -> ScanContext:
    return ScanContext(
        tool="t", source_root=Path("."), census=Census(tool="t", files=[], totals=CensusTotals()),
        metrics=Metrics(tool="t", files=[]), git=git,
        dependencies=Dependencies(tool="t", dependencies=[]),
        options={"single_author_share": share},
    )


def _git(shares: list[float], commits: int = 10) -> GitStats:
    authors = [AuthorStats(name=f"A{i}", email=f"a{i}@x", commits=max(commits // len(shares), 1),
                           lines_changed=int(s * 1000), share=s) for i, s in enumerate(shares)]
    cumulative, bus = 0.0, 0
    for a in authors:
        cumulative += a.share
        bus += 1
        if cumulative >= 0.8:
            break
    return GitStats(tool="t", available=True, commit_count=commits, authors=authors,
                    bus_factor=bus, top_author_share=shares[0])


def test_single_author_concentration_is_high():
    findings = BusFactorScanner().run(_ctx(_git([0.97, 0.03])))
    assert [f.title for f in findings] == ["Single-author concentration"]
    assert findings[0].severity == Severity.high
    assert "97%" in findings[0].summary
    assert findings[0].evidence[0].path == "."


def test_low_bus_factor_is_medium():
    findings = BusFactorScanner().run(_ctx(_git([0.85, 0.10, 0.05])))
    assert [f.title for f in findings] == ["Low bus factor"]
    assert findings[0].severity == Severity.medium


def test_balanced_team_has_no_finding():
    assert BusFactorScanner().run(_ctx(_git([0.4, 0.35, 0.25]))) == []


def test_skips_without_history():
    assert BusFactorScanner().run(_ctx(GitStats(tool="t", available=False))) == []
    assert BusFactorScanner().run(_ctx(_git([1.0], commits=1))) == []


def test_builtin_registry_order():
    assert [s.name for s in builtin_scanners()] == [
        "secrets", "oversized_files", "duplication", "hygiene", "bus_factor",
        "dependencies",
        "hardcoded_infra", "vendored_bulk", "generated_bulk", "client_exposure", "end_of_life",
        "hidden_text",
        "sast",
        "ai_usage",
        "deployment_exposure",
        "n8n",
        "runtime",
        "sensitive_data",
    ]


# --- the review trail (UNVAR-234) ---------------------------------------------------------------

from unvarnish.schemas.git import ReviewStats  # noqa: E402


def _reviewed(landed: int, reviewed: int, *, ai_unreviewed: int = 0, shallow: bool = False,
              shares: list[float] | None = None) -> GitStats:
    g = _git(shares or [0.4, 0.35, 0.25], commits=max(landed, 2))
    g.review = ReviewStats(landed=landed, pr_landed=reviewed, second_identity=0,
                           reviewed=reviewed, ai_landed=ai_unreviewed,
                           ai_unreviewed=ai_unreviewed, bot_landed=2, shallow=shallow)
    return g


def _review_findings(git: GitStats, **options) -> list:
    ctx = _ctx(git)
    ctx.options.update(options)
    return [f for f in BusFactorScanner().run(ctx) if "unreviewed_history" in f.effort_note]


def test_unreviewed_history_is_low_under_the_threshold():
    findings = _review_findings(_reviewed(20, 5))
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.low
    assert f.effort == "M" and f.cwe == []
    assert "5 of 20 landings" in f.summary and "25%" in f.summary and "50%" in f.summary
    assert "2 bot landings" in f.summary
    assert "hosting platform" in f.impact
    assert f.evidence[0].path == "."


def test_unreviewed_history_is_medium_with_unreviewed_ai_landings():
    findings = _review_findings(_reviewed(20, 5, ai_unreviewed=3))
    assert [f.severity for f in findings] == [Severity.medium]
    assert "3 AI-co-authored landings" in findings[0].summary


def test_no_unreviewed_history_finding_at_or_over_the_threshold():
    assert _review_findings(_reviewed(20, 10)) == []
    assert _review_findings(_reviewed(20, 5), min_reviewed_share=0.2) == []


def test_no_unreviewed_history_finding_with_few_landings_a_shallow_clone_or_no_review():
    assert _review_findings(_reviewed(9, 0)) == []
    assert _review_findings(_reviewed(5, 0), min_landings=5) != []
    assert _review_findings(_reviewed(20, 0, shallow=True)) == []
    assert _review_findings(_git([0.4, 0.35, 0.25], commits=20)) == []  # git.json before it


def test_concentration_and_unreviewed_history_are_both_reported():
    findings = BusFactorScanner().run(_ctx(_reviewed(20, 0, shares=[0.97, 0.03])))
    assert [f.title for f in findings] == ["Single-author concentration",
                                           "Little review trail in the history"]
