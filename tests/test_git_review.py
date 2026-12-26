"""The review trail (UNVAR-234): how changes reached the default branch, read from history alone.

Every case builds a real throwaway repository: the landings are HEAD's first-parent line, a
landing is a pull request landing when it is a merge (not a back-merge) or a squash ending
`(#n)`, and it has a second identity when a committer, merger or review trailer names someone
other than its author."""

from __future__ import annotations

import itertools
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.conftest import GIT_ENV, _git
from unvarnish.artifacts import read_artifact
from unvarnish.engagement import Engagement
from unvarnish.phases.base import PhaseStatus, build_context
from unvarnish.phases.git import GIT_STATS_VERSION, GitPhase, parse_log
from unvarnish.phases.ingest import ingest_tool
from unvarnish.schemas.git import GitStats, ReviewStats

ALICE = ("Alice", "alice@example.com")
BOB = ("Bob", "bob@example.com")
CAROL = ("Carol", "carol@example.com")
GITHUB = ("GitHub", "noreply@github.com")
DEPENDABOT = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")

_TICK = itertools.count()
_NAMES = itertools.count()
START = datetime(2026, 1, 1, tzinfo=UTC)


def _env(author: tuple[str, str], committer: tuple[str, str] | None = None) -> dict[str, str]:
    date = (START + timedelta(hours=next(_TICK))).isoformat()
    committer = committer or author
    return {"GIT_AUTHOR_NAME": author[0], "GIT_AUTHOR_EMAIL": author[1],
            "GIT_COMMITTER_NAME": committer[0], "GIT_COMMITTER_EMAIL": committer[1],
            "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / f"repo{next(_NAMES)}"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    return repo


def _c(repo: Path, message: str, author: tuple[str, str] = ALICE,
       committer: tuple[str, str] | None = None) -> None:
    n = next(_TICK)
    (repo / f"f{n}.txt").write_text(f"{n}\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message, env=_env(author, committer))


def _merge(repo: Path, branch: str, message: str, merger: tuple[str, str],
           committer: tuple[str, str] | None = None) -> None:
    _git(repo, "merge", "--no-ff", "-q", "-m", message, branch, env=_env(merger, committer))


def _branch(repo: Path, name: str, start: str = "main") -> None:
    _git(repo, "checkout", "-q", "-b", name, start)


def _checkout(repo: Path, name: str) -> None:
    _git(repo, "checkout", "-q", name)


def _stats(engagement: Engagement, repo: Path) -> GitStats:
    name = f"t{next(_NAMES)}"
    ingest_tool(engagement, name, str(repo), "repo")
    ctx = build_context(engagement, name)
    result = GitPhase().run(ctx)
    assert result.status == PhaseStatus.ok, result.message
    return read_artifact(ctx.paths.git, GitStats).data


def _review(engagement: Engagement, repo: Path) -> ReviewStats:
    review = _stats(engagement, repo).review
    assert review is not None
    return review


def _counts(r: ReviewStats) -> tuple[int, int, int, int]:
    return r.landed, r.pr_landed, r.second_identity, r.reviewed


# --- the three histories of the acceptance criteria --------------------------------------------

def test_direct_pushes_show_no_review(engagement, tmp_path):
    repo = _repo(tmp_path)
    for i in range(3):
        _c(repo, f"alice {i}", ALICE)
    for i in range(2):
        _c(repo, f"bob {i}", BOB)
    r = _review(engagement, repo)
    assert _counts(r) == (5, 0, 0, 0)
    assert r.reviewed_share == 0.0 and r.pr_share == 0.0
    assert r.shallow is False and r.bot_landed == 0


def test_no_ff_merges_by_another_person_are_reviewed_pr_landings(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "initial", ALICE)
    for n in (1, 2):
        _branch(repo, f"feat{n}")
        _c(repo, f"feature {n} part 1", ALICE)
        _c(repo, f"feature {n} part 2", ALICE)
        _checkout(repo, "main")
        _merge(repo, f"feat{n}", f"Merge pull request #{n} from acme/feat{n}", BOB)
    # one more merged by its own author: a pull request, but no second person
    _branch(repo, "feat3")
    _c(repo, "feature 3", ALICE)
    _checkout(repo, "main")
    _merge(repo, "feat3", "Merge branch 'feat3'", ALICE)
    r = _review(engagement, repo)
    # initial + three merges; the feature commits are not landings of their own
    assert _counts(r) == (4, 3, 2, 3)
    assert r.reviewed_share == 0.75


def test_squash_merges_with_the_platform_committer_count_as_pr_landings_only(engagement,
                                                                            tmp_path):
    repo = _repo(tmp_path)
    for n in range(1, 5):
        _c(repo, f"Add feature {n} (#{n + 10})", ALICE, committer=GITHUB)
    r = _review(engagement, repo)
    assert _counts(r) == (4, 4, 0, 4)
    assert r.pr_share == 1.0 and r.second_share == 0.0


# --- second identities --------------------------------------------------------------------------

def test_a_committer_other_than_the_author_is_a_second_identity(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "applied with git am", ALICE, committer=BOB)
    _c(repo, "own commit", ALICE)
    r = _review(engagement, repo)
    assert _counts(r) == (2, 0, 1, 1)


def test_review_trailers_count_but_not_under_the_authors_other_email(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "one\n\nReviewed-by: Carol <carol@example.com>\n", ALICE)
    _c(repo, "two\n\nApproved-by: Alice <alice@home.example>\n", ALICE)
    _c(repo, "three\n\nSigned-off-by: Bob <bob@example.com>\n"
       "Co-authored-by: Bob <bob@example.com>\n", ALICE)
    _c(repo, "four\n\nAcked-by: Bob <bob@example.com>\n", ALICE)
    r = _review(engagement, repo)
    # Carol and Bob count; Alice under another email is still Alice; Signed-off-by and
    # Co-authored-by are not reviews
    assert _counts(r) == (4, 0, 2, 2)


def test_lookups_add_no_unions_so_authors_and_bus_factor_are_unchanged(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "alice", ALICE)
    _c(repo, "alice again", ALICE)
    # a committer named like Alice with Bob's email must not merge the two authors
    _c(repo, "bob", BOB, committer=("Alice", "bob@example.com"))
    _c(repo, "bob again\n\nReviewed-by: Alice <bob@example.com>\n", BOB)
    stats = _stats(engagement, repo)
    assert [a.name for a in stats.authors] == ["Alice", "Bob"]
    assert [a.commits for a in stats.authors] == [2, 2]
    assert stats.bus_factor == 2


def test_a_merge_by_one_of_the_merged_authors_is_not_a_second_identity(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "initial", ALICE)
    _branch(repo, "pair")
    _c(repo, "alice part", ALICE)
    _c(repo, "bob part", BOB)
    _checkout(repo, "main")
    _merge(repo, "pair", "Merge pull request #1 from acme/pair", BOB, committer=GITHUB)
    r = _review(engagement, repo)
    assert _counts(r) == (2, 1, 0, 1)


def test_merged_side_leaves_out_what_the_branch_already_had(engagement, tmp_path):
    """A feature branch that merged main back in carries main's commits (Bob's here); they are
    not the feature's authors, so Bob merging Alice's feature is still a second person."""
    repo = _repo(tmp_path)
    _c(repo, "initial", BOB)
    _branch(repo, "feat")
    _c(repo, "feature", ALICE)
    _checkout(repo, "main")
    _c(repo, "bob on main", BOB)
    _checkout(repo, "feat")
    _merge(repo, "main", "Merge branch 'main' into feat", ALICE)
    _c(repo, "feature more", ALICE)
    _checkout(repo, "main")
    _merge(repo, "feat", "Merge branch 'feat'", BOB)
    r = _review(engagement, repo)
    assert _counts(r) == (3, 1, 1, 1)


# --- back-merges, bots, AI ----------------------------------------------------------------------

def test_back_merges_are_not_pr_landings(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "initial", ALICE)
    for n, subject in enumerate([
        "Merge branch 'main' of https://example.invalid/acme/tool",
        "Merge remote-tracking branch 'origin/main'",
        "Merge branch 'main' into release",
    ]):
        _branch(repo, f"upstream{n}")
        _c(repo, f"upstream {n}", BOB)
        _checkout(repo, "main")
        _c(repo, f"local {n}", ALICE)
        _merge(repo, f"upstream{n}", subject, ALICE)
    # GitLab's merge request subject merges a feature, so it is a pull request landing
    _branch(repo, "feat")
    _c(repo, "feature", BOB)
    _checkout(repo, "main")
    _merge(repo, "feat", "Merge branch 'feat' into 'main'", ALICE)
    r = _review(engagement, repo)
    # initial, three (local, back-merge) pairs, the merge request
    assert r.landed == 8
    assert r.pr_landed == 1 and r.second_identity == 1


def test_bot_landings_are_counted_apart(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "human", ALICE)
    _c(repo, "Bump requests", DEPENDABOT)
    _c(repo, "Bump urllib3", DEPENDABOT, committer=GITHUB)
    r = _review(engagement, repo)
    assert r.landed == 1 and r.bot_landed == 2


def test_ai_co_authored_landings_and_those_without_review(engagement, tmp_path):
    repo = _repo(tmp_path)
    trailer = "\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n"
    _c(repo, "direct" + trailer, ALICE)
    _branch(repo, "feat")
    _c(repo, "feature" + trailer, ALICE)
    _checkout(repo, "main")
    _merge(repo, "feat", "Merge pull request #7 from acme/feat", BOB)  # AI on the merged side
    _c(repo, "plain", ALICE)
    r = _review(engagement, repo)
    assert r.landed == 3
    assert r.ai_landed == 2 and r.ai_unreviewed == 1
    assert r.ai_without_second == 1  # the direct one; Bob merged the feature


def test_a_solo_developer_squashing_own_ai_prs_has_no_second_person(engagement, tmp_path):
    """The ticket's third figure: squashes through GitHub are pull request landings, so they
    count as reviewed, but nobody but the author and the platform touched them."""
    repo = _repo(tmp_path)
    trailer = "\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n"
    for n in range(1, 4):
        _c(repo, f"Add feature {n} (#{n})" + trailer, ALICE, committer=GITHUB)
    _c(repo, "Fix typo (#4)", ALICE, committer=GITHUB)
    r = _review(engagement, repo)
    assert _counts(r) == (4, 4, 0, 4)
    assert (r.ai_landed, r.ai_unreviewed, r.ai_without_second) == (3, 0, 3)
    text = review_trail_text(GitStats(tool="t", available=True, review=r))
    assert "3 of 3 AI-co-authored landings with no second person" in text


# --- edges --------------------------------------------------------------------------------------

def test_a_shallow_clone_is_marked(engagement, tmp_path):
    repo = _repo(tmp_path)
    for i in range(4):
        _c(repo, f"c{i}", ALICE)
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "2", repo.resolve().as_uri(), str(shallow)],
                   check=True, capture_output=True, env={**os.environ, **GIT_ENV})
    r = _review(engagement, shallow)
    assert r.shallow is True
    assert r.landed == 2


def test_no_git_and_no_commits_have_no_review(engagement, tmp_path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "a.py").write_text("x = 1\n", encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    ctx = build_context(engagement, "pile")
    GitPhase().run(ctx)
    assert read_artifact(ctx.paths.git, GitStats).data.review is None


def test_old_git_json_without_review_loads():
    stats = GitStats.model_validate({"tool": "t", "available": True, "commit_count": 3})
    assert stats.review is None
    assert ReviewStats.model_validate({"landed": 2, "ai_landed": 1}).ai_without_second == 0


def test_shares_are_none_without_landings():
    r = ReviewStats()
    assert r.reviewed_share is None and r.pr_share is None and r.second_share is None


def test_git_stats_version_reruns_the_phase():
    assert GIT_STATS_VERSION == "review.1"


def test_parse_log_reads_parents_and_committer_and_falls_back_without_them():
    sha_a, sha_b, sha_c = "a" * 40, "b" * 40, "c" * 40
    raw = (
        "\x1e" + sha_a + "\x1fAlice\x1falice@example.com\x1f2026-01-05T10:00:00+00:00\x1f"
        + "Merge pull request #3\n\x1d" + f"{sha_b} {sha_c}" + "\x1fGitHub\x1fnoreply@github.com"
        + "\x1c\n\n1\t0\tapp.py\n"
        + "\x1e" + sha_b + "\x1fBob\x1fbob@example.com\x1f2026-01-04T10:00:00+00:00\x1fold\n\x1d\n"
        + "2\t0\tREADME.md\n"
    )
    merge, old = parse_log(raw)
    assert merge.parents == [sha_b, sha_c]
    assert (merge.committer, merge.committer_email) == GITHUB
    assert [f for f, _ in merge.files] == ["app.py"]
    assert old.parents == [] and (old.committer, old.committer_email) == BOB
    assert old.added == 2


@pytest.mark.parametrize("subject", ["Fix it (#12)", "Fix it (#12) "])
def test_squash_subject_detection(engagement, tmp_path, subject):
    repo = _repo(tmp_path)
    _c(repo, subject, ALICE)
    assert _review(engagement, repo).pr_landed == 1


# --- findings.md: the review trail row ----------------------------------------------------------

from unvarnish.phases.inventory import InventoryPhase  # noqa: E402
from unvarnish.phases.render import RenderPhase  # noqa: E402
from unvarnish.phases.scan import ScanPhase  # noqa: E402
from unvarnish.render.findings import review_trail_text  # noqa: E402


def _findings_doc(engagement: Engagement, name: str) -> str:
    from unvarnish.phases.base import PhaseRunner

    ctx = build_context(engagement, name)
    results = PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase(), RenderPhase()]).run(ctx)
    assert all(r.status == PhaseStatus.ok for r in results)
    return ctx.paths.findings_doc.read_text(encoding="utf-8")


def test_review_trail_text():
    r = ReviewStats(landed=12, pr_landed=3, second_identity=2, reviewed=4, ai_landed=2,
                    ai_unreviewed=1, ai_without_second=2, bot_landed=2)
    text = review_trail_text(GitStats(tool="t", available=True, review=r))
    assert text.startswith("4 of 12 landings reviewed (33%): 3 through a pull request, "
                           "2 with a second person")
    assert "2 of 2 AI-co-authored landings with no second person" in text
    assert "without review" not in text  # the finding says that; the row keeps one AI figure
    one = r.model_copy(update={"ai_landed": 1, "ai_without_second": 0})
    assert "0 of 1 AI-co-authored landing with no second person" in review_trail_text(
        GitStats(tool="t", available=True, review=one))
    no_ai = r.model_copy(update={"ai_landed": 0, "ai_unreviewed": 0, "ai_without_second": 0})
    assert "no AI-co-authored landings" in review_trail_text(
        GitStats(tool="t", available=True, review=no_ai))
    assert "2 bot landings left out" in text
    assert "|" not in text
    shallow = r.model_copy(update={"shallow": True})
    assert "shallow clone" in review_trail_text(GitStats(tool="t", available=True,
                                                         review=shallow))
    none = ReviewStats(bot_landed=1)
    assert review_trail_text(GitStats(tool="t", available=True, review=none)).startswith(
        "no human landings")
    assert review_trail_text(GitStats(tool="t", available=True)) is None
    assert review_trail_text(GitStats(tool="t", available=False)) == "no history"


def test_findings_document_has_the_review_trail_row(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "one", ALICE)
    _c(repo, "two (#3)", ALICE, committer=GITHUB)
    ingest_tool(engagement, "trail", str(repo), "repo")
    doc = _findings_doc(engagement, "trail")
    row = next(ln for ln in doc.splitlines() if ln.startswith("| Review trail"))
    assert row.startswith("| Review trail | 1 of 2 landings reviewed (50%)")
    # the acceptance criterion's note, word for word
    assert row.endswith("; from history alone; reviews done on the hosting platform leave no "
                        "trace here |")


def test_findings_document_without_git_says_no_history(engagement, tmp_path):
    pile = tmp_path / "pile"
    pile.mkdir()
    (pile / "a.py").write_text("x = 1\n", encoding="utf-8")
    ingest_tool(engagement, "pile", str(pile), "files")
    doc = _findings_doc(engagement, "pile")
    assert "| Git history | unavailable (no .git directory) |" in doc
    assert "| Review trail | no history |" in doc


# --- the comparison's risk table ----------------------------------------------------------------

from unvarnish.analysis.comparison import risk_row  # noqa: E402
from unvarnish.render.comparison import (  # noqa: E402
    _risk_measures,
    build_comparison_context,
)
from unvarnish.schemas.comparison import Comparison, RiskRow  # noqa: E402

REVIEW_FIELDS = {"reviewed_share", "pr_share", "review_history"}


def _risk(tool: str, **kw) -> RiskRow:
    base = dict(tool=tool, model_analysed=False, files_analysed=1, source_lines=10,
                largest_file_lines=10, tests_present=False, secrets_current=0,
                secrets_history=0, bus_factor=1, top_author_share=1.0)
    return RiskRow(**{**base, **kw})


def test_risk_table_reviewed_measure_has_three_states(engagement):
    cmp = Comparison(tools=["a", "b", "c", "d"], tools_with_model=[], summaries=[], risk_table=[
        _risk("a", reviewed_share=0.4, pr_share=0.3, review_history=True),
        _risk("b", review_history=False, bus_factor=None, top_author_share=None),
        _risk("c"),  # a comparison written before the measure
        _risk("d", review_history=True),  # history, but no human landings
    ])
    row = next(m for m in _risk_measures(cmp) if m["label"] == "Reviewed (from history)")
    assert row["cells"] == ["40% (30% by pull request)", "no history", "—", "no landings"]
    facts = build_comparison_context(engagement, cmp)["prose_facts"]
    assert not REVIEW_FIELDS & set(facts["tools_reviewed"]["risk"][0])


def test_risk_row_fills_the_review_shares(engagement, tmp_path):
    from unvarnish.phases.base import PhaseRunner
    from unvarnish.phases.compare import load_tool_inputs

    repo = _repo(tmp_path)
    _c(repo, "one", ALICE)
    _c(repo, "two (#3)", ALICE, committer=GITHUB)
    _c(repo, "three", ALICE, committer=BOB)
    _c(repo, "four", ALICE)
    ingest_tool(engagement, "riskrow", str(repo), "repo")
    ctx = build_context(engagement, "riskrow")
    PhaseRunner([InventoryPhase(), GitPhase(), ScanPhase()]).run(ctx)
    i = load_tool_inputs(engagement, "riskrow")
    row = risk_row(i.tool, i.census, i.metrics, i.git, i.scan, None, i.deps)
    assert (row.reviewed_share, row.pr_share, row.review_history) == (0.5, 0.25, True)
    no_git = risk_row(i.tool, i.census, i.metrics, GitStats(tool="t", available=False),
                      i.scan, None, i.deps)
    assert (no_git.reviewed_share, no_git.review_history) == (None, False)
    old = risk_row(i.tool, i.census, i.metrics, i.git.model_copy(update={"review": None}),
                   i.scan, None, i.deps)
    assert old.review_history is None


def test_risk_row_version_is_bumped():
    from unvarnish.analysis.comparison import RISK_ROW_VERSION

    assert RISK_ROW_VERSION == "2026-12-26.1"


# --- rollup_tool hashes the git facts it reads, not the whole git.json -------------------------

def test_rollup_tool_hash_follows_the_git_facts_only(ingested):
    import json

    from unvarnish.phases.rollup_tool import RollupToolPhase

    eng, tool = ingested
    ctx = build_context(eng, tool)
    InventoryPhase().run(ctx)
    GitPhase().run(ctx)
    phase = RollupToolPhase()
    before = phase.inputs_hash(ctx)
    doc = json.loads(ctx.paths.git.read_text(encoding="utf-8"))
    doc["data"]["review"] = {"landed": 99}
    doc["data"]["churn_hotspots"] = []
    doc["meta"]["inputs_hash"] = "changed"
    ctx.paths.git.write_text(json.dumps(doc), encoding="utf-8")
    assert phase.inputs_hash(ctx) == before
    doc["data"]["commit_count"] += 1
    ctx.paths.git.write_text(json.dumps(doc), encoding="utf-8")
    assert phase.inputs_hash(ctx) != before


# --- scanners list ------------------------------------------------------------------------------

def test_scanners_list_shows_the_review_options(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from unvarnish.cli import app

    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(app, ["scanners", "list"], env={"COLUMNS": "400"})
    assert r.exit_code == 0, r.output
    line = next(ln for ln in r.output.splitlines() if " bus_factor " in ln)
    assert "single_author_share=0.9" in line
    assert "min_reviewed_share=0.5" in line and "min_landings=10" in line


# --- parsing robustness -------------------------------------------------------------------------

def test_separator_bytes_in_a_message_keep_its_parents_and_files(engagement, tmp_path):
    """git passes control bytes through `%B`: a message holding the log's own separators must
    not cut the commit off its parents, which would end the first-parent walk there."""
    repo = _repo(tmp_path)
    _c(repo, "first", ALICE)
    _c(repo, "evil \x1e\x1d\x1c\x1f subject\n\nbody \x1e x \x1d y \x1c z", ALICE, committer=BOB)
    _c(repo, "third", ALICE)
    stats = _stats(engagement, repo)
    assert stats.commit_count == 3
    assert stats.review is not None
    assert _counts(stats.review) == (3, 0, 1, 1)
    assert sum(e.changes for e in stats.churn_hotspots) == 3


def test_a_forged_record_with_a_valid_date_stays_inside_its_message(engagement, tmp_path):
    """A message may hold a whole forged record, with a real commit's hash and a valid date:
    the commit it is in is still read whole, and the forgery is only message text."""
    repo = _repo(tmp_path)
    _c(repo, "first", ALICE)
    first = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True,
                           capture_output=True, text=True).stdout.strip()
    forged = ("\x1e" + first + "\x1fMallory\x1fm@example.com\x1f2026-01-01T00:00:00+00:00"
              "\x1fforged\n\x1d\x1fMallory\x1fm@example.com\x1c" + first + "\x1c\n\n"
              "9\t0\tforged.txt\n")
    _c(repo, "second" + forged + "\nmore text", ALICE, committer=BOB)
    _c(repo, "third", ALICE)
    stats = _stats(engagement, repo)
    assert stats.commit_count == 3
    assert [a.name for a in stats.authors] == ["Alice"]
    assert "forged.txt" not in {e.path for e in stats.churn_hotspots}
    assert stats.review is not None and _counts(stats.review) == (3, 0, 1, 1)


def test_parse_log_skips_a_forged_header_in_a_message():
    sha_a, sha_b = "a" * 40, "b" * 40
    forged = "\x1e" + "d" * 40 + "\x1fMallory\x1fm@example.com\x1fnot-a-date\x1fx"
    raw = (
        "\x1e" + sha_a + "\x1fAlice\x1falice@example.com\x1f2026-01-05T10:00:00+00:00\x1f"
        + "subject" + forged + "\n\x1d" + sha_b + "\x1fAlice\x1falice@example.com\x1c\n\n"
        + "\x1e" + sha_b + "\x1fAlice\x1falice@example.com\x1f2026-01-04T10:00:00+00:00\x1f"
        + "older\n\x1d\x1fAlice\x1falice@example.com\x1c\n"
    )
    assert [c.sha for c in parse_log(raw)][-1] == sha_b  # no ValueError from the forged date


def test_an_octopus_merge_is_one_landing_with_every_merged_side(engagement, tmp_path):
    repo = _repo(tmp_path)
    _c(repo, "initial", ALICE)
    for name in ("a", "b"):
        _branch(repo, name)
        _c(repo, f"feature {name}" + ("\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n"
                                      if name == "b" else ""), ALICE)
        _checkout(repo, "main")
    _git(repo, "merge", "--no-ff", "-q", "-m", "Merge branches 'a' and 'b'", "a", "b",
         env=_env(BOB))
    r = _review(engagement, repo)
    assert _counts(r) == (2, 1, 1, 1)
    assert r.ai_landed == 1 and r.ai_unreviewed == 0 and r.ai_without_second == 0
