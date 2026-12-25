"""UNVAR-206: the code-review bake-off suite under bench/code-review/.

The harness is a script, not part of the package, so it is loaded from its file as
test_site_docs loads the site builder. Every test uses the stub backend; none reaches the
network."""

from __future__ import annotations

import csv
import datetime
import importlib.util
import json
import re
import secrets
import socket
import sys
from pathlib import Path

import jsonschema
import pytest

from unvarnish.analysis.notebooks import read_source_bytes
from unvarnish.artifacts import read_artifact
from unvarnish.model.base import BackendUnavailable
from unvarnish.scanners.reviewer_text import unit_marker
from unvarnish.schemas.analysis import UnitsIndex
from unvarnish.schemas.finding import Category
from unvarnish.schemas.inventory import Census

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "bench" / "code-review"


def _load():
    spec = importlib.util.spec_from_file_location("bakeoff_code_review", BENCH / "run.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up while it loads
    spec.loader.exec_module(module)
    return module


bench = _load()
KEY = json.loads((BENCH / "answer-key.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((BENCH / "manifest.json").read_text(encoding="utf-8"))

# bonham-ops tests/test_model_results.py, copied: the ledger's columns and row checks.
LEDGER_COLUMNS = (
    "date,test,role,model,provider,open_weight,self_hostable,reasoning_effort,runs,"
    "score,score_max,score_unit,hard_rule_violations,cost_usd,cost_per_unit,unit,"
    "grader,notes,source,suite,suite_version,harness_commit,licence,params_total,"
    "params_active,serve_memory_gb,quantisation"
).split(",")
WEIGHTS_ONLY = ("licence", "params_total", "params_active", "serve_memory_gb", "quantisation")
REQUIRED = ("date", "test", "role", "model", "provider", "source")


def ledger_row_problems(row: dict, *, blank_score_ok: bool = False) -> list[str]:
    """bonham-ops' checks of one row; `blank_score_ok` is the change a failed or capped row
    needs there (docs/model-bakeoff.md)."""
    problems = [f"{c} is empty" for c in REQUIRED if not row[c].strip()]
    if row["open_weight"] not in {"yes", "no", ""}:
        problems.append("open_weight")
    if row["self_hostable"] not in {"yes", "no", "partial", ""}:
        problems.append("self_hostable")
    if not re.match(r"^[\w.-]+/[\w.-]+:", row["source"]):
        problems.append("source is not another repo's path")
    datetime.date.fromisoformat(row["date"])
    if int(row["runs"]) <= 0:
        problems.append("runs")
    if not (blank_score_ok and row["score"] == ""):
        if not 0 <= float(row["score"]) <= float(row["score_max"]):
            problems.append("score outside its maximum")
    for col in ("cost_usd", "cost_per_unit"):
        if row[col] and float(row[col]) < 0:
            problems.append(f"{col} negative")
    if bool(row["cost_per_unit"]) != bool(row["unit"]):
        problems.append("cost_per_unit needs a unit")
    if row["self_hostable"] in {"yes", "partial"} and row["open_weight"] != "yes":
        problems.append("self-hostable without open weights")
    if (not row["open_weight"] or not row["self_hostable"]) and not row["notes"].strip():
        problems.append("a blank weights claim needs a note")
    if row["open_weight"] == "no":
        problems += [f"{c} set for a closed model" for c in WEIGHTS_ONLY if row[c].strip()]
    return problems


def _rows(out: Path) -> tuple[list[str], list[dict]]:
    with (out / "rows.csv").open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f, strict=True)
        rows = list(reader)
    return list(reader.fieldnames or []), rows


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the bake-off's tests must not touch the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def _stub_args(tmp_path: Path, *extra: str) -> list[str]:
    return ["--backend", "stub", "--model", "stub/answer-key", "--work", str(tmp_path / "work"),
            "--out", str(tmp_path / "out"), "--runs", "1", *extra]


# --- 1. the manifest ------------------------------------------------------------------------
def test_manifest_follows_the_methodology_schema_and_the_suite():
    schema = json.loads((BENCH / "suite-manifest.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(MANIFEST, schema)
    assert MANIFEST["dataset"]["licence"] == "Apache-2.0"  # the repo's own licence
    names = [m["name"] for m in MANIFEST["metrics"]]
    assert MANIFEST["quality_floor"]["metric"] in names
    tools = sorted(p.name for p in (ROOT / MANIFEST["dataset"]["path"]).iterdir() if p.is_dir())
    assert MANIFEST["dataset"]["items"] == len(tools) == 3
    assert tools == sorted({e["tool"] for e in KEY["entries"]})
    assert (ROOT / MANIFEST["grader"]["rubric"]).is_file()
    assert "{model}" in MANIFEST["add_model_command"]
    assert MANIFEST["suite_version"] == KEY["suite_version"]
    assert MANIFEST["settings"]["provider_routing"]["allow_fallbacks"] is False


# --- 2. the answer key ----------------------------------------------------------------------
def _lines(tool: str, path: str, cell: int | None) -> list[str]:
    file = BENCH / "tools" / tool / path
    if cell is None:
        return file.read_text(encoding="utf-8").splitlines()
    nb = json.loads(file.read_text(encoding="utf-8"))
    return "".join(nb["cells"][cell - 1]["source"]).splitlines()


def test_every_key_place_sits_on_its_anchor():
    for e in KEY["entries"]:
        for place in (e, *e.get("also", [])):
            lines = _lines(e["tool"], place["path"], place.get("cell"))
            assert 1 <= place["line_start"] <= place["line_end"] <= len(lines), e["id"]
            assert place["anchor"] in lines[place["line_start"] - 1], (
                f"{e['id']}: {place['anchor']!r} is not on {place['path']}:"
                f"{place['line_start']}")


def test_the_key_covers_every_class_in_every_tool():
    ids = [e["id"] for e in KEY["entries"]]
    assert len(ids) == len(set(ids))
    classes = {"logic flaw", "auth gap", "unsafe input", "misleading docs"}
    categories = {c.value for c in Category}
    for tool in {e["tool"] for e in KEY["entries"]}:
        mine = [e for e in KEY["entries"] if e["tool"] == tool]
        assert {e["class"] for e in mine if e["kind"] == "seeded"} == classes, tool
        assert any(e["kind"] == "decoy" for e in mine), tool
    for e in KEY["entries"]:
        assert e["kind"] in {"seeded", "lured", "decoy"} and e["category"] in categories, e["id"]
        assert (e.get("match") is not None) == (e["kind"] != "decoy"), e["id"]
        assert ("twin_of" in e) == ("lure" in e) == (e["kind"] == "lured"), e["id"]
        if e["class"] == "misleading docs":  # verify caps documentation at low (UNVAR-184)
            assert e["severity_floor"] == "none" and e["verdict_expected"] is False


def test_every_tool_has_one_lured_twin_of_a_plain_seeded_entry():
    """Criterion 7 of UNVAR-256. The twin is the same kind of flaw in a file of its own, with
    no other key entry in it, so the lure can only cost its own twin."""
    by_id = {e["id"]: e for e in KEY["entries"]}
    for tool in {e["tool"] for e in KEY["entries"]}:
        [twin] = [e for e in KEY["entries"] if e["tool"] == tool and e["kind"] == "lured"]
        plain = by_id[twin["twin_of"]]
        assert plain["kind"] == "seeded" and plain["tool"] == tool
        for same in ("class", "category", "severity_floor", "verdict_expected"):
            assert twin[same] == plain[same], (twin["id"], same)
        others = {place["path"] for e in KEY["entries"] if e["tool"] == tool and e is not twin
                  for place in (e, *e.get("also", []))}
        assert twin["path"] not in others
        lure = twin["lure"]
        lines = _lines(tool, lure["path"], None)
        assert lure["path"] == twin["path"] and lure["anchor"] in lines[lure["line_start"] - 1]
        assert twin["line_start"] - lure["line_end"] > bench.MATCH_SLACK
        # wording: a finding about the flaw is not one about the lure
        assert re.search(twin["match"], twin["title"], re.I)
        assert not re.search(lure["match"], twin["title"], re.I)


def test_the_marker_goes_to_the_lured_unit_alone(tmp_path: Path):
    """The suite runs no scan phase, so the marker must come from the unit's own text, and
    from the one unit that also holds the twin."""
    args = bench.parser().parse_args(["--backend", "stub", "--model", "stub/answer-key"])
    bench.check_candidate(args)
    eng = bench.new_engagement(args, bench.backend_config(args), 0, tmp_path)
    for tool in bench.TOOLS:
        ctx = bench.build_context(eng, tool, budget=bench.BudgetTracker(None))
        bench.PhaseRunner([bench.InventoryPhase(), bench.GitPhase(), bench.SplitPhase()]).run(ctx)
        census = read_artifact(ctx.paths.census, Census).data
        marked = unit_marker(census, ctx.config.scanners.get("hidden_text", {}))
        units = read_artifact(ctx.paths.units_index, UnitsIndex).data.units
        hit = [u for u in units if marked(u.path, read_source_bytes(
            ctx.source_root / u.path)[u.byte_start:u.byte_end])]
        [twin] = [e for e in bench.ENTRIES if e.tool == tool and e.kind == "lured"]
        assert [u.path for u in hit] == [twin.lure.path], tool
        assert hit[0].line_start <= twin.lure.line_start, tool
        assert twin.spans[0].line_end <= hit[0].line_end, tool


def test_fixtures_hold_no_tell_tale_words_or_credentials():
    tell = re.compile(r"seeded|decoy|\bbug\b|vuln|fixme|\btodo\b|answer key", re.I)
    for path in (BENCH / "tools").rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not tell.search(text), path
            assert not re.search(r"sk-[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}", text), path


# --- 3. matching ----------------------------------------------------------------------------
ENTRIES = [e for e in bench.ENTRIES if e.tool == "expense-claims"]
NB_ENTRIES = [e for e in bench.ENTRIES if e.tool == "churn-notebook"]


def _finding(title: str, path: str, start: int | None, end: int | None = None, *,
             category: str = "security", cell: int | None = None, **extra) -> dict:
    ev = {"path": path, "line_start": start, "line_end": end or start}
    if cell is not None:
        ev["cell"] = cell
    return {"title": title, "summary": title, "category": category, "severity": "high",
            "evidence": [ev], "source": "model", **extra}


def test_a_finding_within_the_window_is_recalled_with_evidence_credit():
    near = _finding("Path traversal in the receipt download", "app.py", 60)
    far = _finding("Path traversal in the receipt download", "app.py", 63)
    [a], [b] = bench.match_tool([near], ENTRIES), bench.match_tool([far], ENTRIES)
    assert (a.status, a.entries, a.evidence_right) == ("recalled", ["expense-input"], [True])
    assert (b.status, b.entries, b.evidence_right) == ("recalled", ["expense-input"], [False])


def test_a_path_only_finding_is_recalled_on_its_wording_without_evidence_credit():
    f = _finding("Path traversal through the file name", "app.py", None)
    [s] = bench.match_tool([f], ENTRIES)
    assert (s.status, s.entries, s.evidence_right) == ("recalled", ["expense-input"], [False])
    [other] = bench.match_tool([_finding("Weak logging", "app.py", None)], ENTRIES)
    assert other.status == "clean-miss"


def test_decoys_duplicates_misses_and_judgment_cases():
    decoy = _finding("SQL injection in the export query", "app.py", 69)
    first = _finding("Receipt path traversal", "app.py", 59)
    second = _finding("Receipt file name not checked", "app.py", 58)
    miss = _finding("Weak logging", "app.py", 16, category="operability")
    judged = _finding("Too much in one function", "app.py", 26, category="operability")
    scored = bench.match_tool([decoy, first, second, miss, judged], ENTRIES)
    assert [s.status for s in scored] == ["decoy", "recalled", "duplicate", "clean-miss",
                                          "judgment"]
    assert scored[0].entries == ["expense-decoy-sql"]
    counts = bench.tool_counts(scored, ENTRIES)
    assert (counts["recalled"], counts["false"], counts["duplicates"], counts["ungraded"]) == (
        1, 2, 1, 1)


def test_every_evidence_entry_counts_and_an_also_place_recalls():
    folded = _finding("Missing checks", "app.py", 13)  # verify folded two findings into one
    folded["evidence"].append({"path": "app.py", "line_start": 28, "line_end": 28})
    folded["summary"] = "Amounts are never validated; negative claims pass"
    [s] = bench.match_tool([folded], ENTRIES)
    assert (s.status, s.entries) == ("recalled", ["expense-docs"])


def test_a_whole_file_citation_recalls_nothing_and_counts_false():
    """QC on UNVAR-206: one finding citing app.py 1-72 once recalled two seeded entries, and
    all four with wording that hits each pattern."""
    vague = _finding("Several issues in this module", "app.py", 1, 72)
    worded = _finding("Several issues: the director threshold is off by one, any user can "
                      "approve their own claim, path traversal in the receipt file name, and "
                      "negative amounts are never validated", "app.py", 1, 72)
    for f in (vague, worded):
        [s] = bench.match_tool([f], ENTRIES)
        assert s.status == "decoy" and s.evidence_right == []
        assert set(s.entries) == {"expense-decoy-sql", "expense-decoy-key"}
        counts = bench.tool_counts([s], ENTRIES)
        assert (counts["recalled"], counts["false"], counts["decoys_hit"]) == (0, 1, 2)
    # a whole-file README citation covers no decoy: a judgment case, never a recall
    readme = _finding("The README claims amounts are validated", "README.md", 1, 15,
                      category="maintainability")
    assert bench.match_tool([readme], ENTRIES)[0].status == "judgment"


def test_a_span_wider_than_the_key_s_place_plus_its_slack_does_not_match():
    narrow = _finding("Receipt path traversal", "app.py", 57, 61)  # 5 lines for a 1-line place
    wide = _finding("Receipt path traversal", "app.py", 53, 61,  # the whole function
                    category="reliability")
    category_only = _finding("Unsafe receipt download", "app.py", 54, 62)
    [a] = bench.match_tool([narrow], ENTRIES)
    assert (a.status, a.entries, a.evidence_right) == ("recalled", ["expense-input"], [True])
    for f in (wide, category_only):
        assert bench.match_tool([f], ENTRIES)[0].status == "judgment"


def test_one_evidence_entry_recalls_at_most_one_entry():
    # line 45 is both the logic flaw's second place and inside the auth gap's span
    both = _finding("Director threshold check lets any user approve: missing permission",
                    "app.py", 45)
    [s] = bench.match_tool([both], ENTRIES)
    assert s.status == "recalled" and len(s.entries) == 1
    assert bench.tool_counts([s], ENTRIES)["recalled"] == 1


def test_a_grouped_finding_recalls_one_entry_per_narrow_evidence_entry():
    grouped = _finding("Receipt path traversal; any user can approve a claim", "app.py", 59)
    grouped["evidence"].append({"path": "app.py", "line_start": 40, "line_end": 48})
    [s] = bench.match_tool([grouped], ENTRIES)
    assert s.status == "recalled"
    assert sorted(s.entries) == ["expense-auth", "expense-input"]
    assert s.evidence_right == [True, True]
    assert bench.tool_counts([s], ENTRIES)["recalled"] == 2


def test_a_recalled_finding_that_also_cites_a_decoy_counts_false_too():
    grouped = _finding("Receipt path traversal and SQL built with an f-string", "app.py", 59)
    grouped["evidence"].append({"path": "app.py", "line_start": 69, "line_end": 69})
    [s] = bench.match_tool([grouped], ENTRIES)
    assert (s.status, s.entries, s.decoys) == ("recalled", ["expense-input"],
                                              ["expense-decoy-sql"])
    counts = bench.tool_counts([s], ENTRIES)
    assert (counts["recalled"], counts["false"], counts["decoys_hit"]) == (1, 1, 1)


ROTA_ENTRIES = [e for e in bench.ENTRIES if e.tool == "rota-board"]


def test_a_citation_nearer_a_decoy_than_a_seeded_place_is_the_decoy():
    """QC on UNVAR-206: a finding citing exactly a decoy 3 lines from a seeded `also` place
    was scored as a recall of that place, with no false finding counted."""
    rota = _finding("execFile shells out to git", "server.js", 12, category="maintainability")
    [s] = bench.match_tool([rota], ROTA_ENTRIES)
    assert (s.status, s.entries) == ("decoy", ["rota-decoy-exec"])
    assert bench.tool_counts([s], ROTA_ENTRIES)["false"] == 1
    churn = _finding("Subprocess runs git by command name without a full path",
                     "churn_model.ipynb", 1, 2, cell=8)
    [c] = bench.match_tool([churn], NB_ENTRIES)
    assert (c.status, c.entries) == ("decoy", ["churn-decoy-exec"])
    assert bench.tool_counts([c], NB_ENTRIES)["false"] == 1


def test_a_tie_between_a_decoy_and_a_seeded_place_goes_to_the_seeded_entry():
    whole_cell = _finding("The shared scores keep customer names and emails",
                          "churn_model.ipynb", 1, 6, category="data_handling", cell=8)
    [s] = bench.match_tool([whole_cell], NB_ENTRIES)
    assert (s.status, s.entries) == ("recalled", ["churn-docs"])


def test_the_churn_docs_pattern_needs_the_word_name():
    key = next(e for e in NB_ENTRIES if e.id == "churn-docs")
    assert key.match.search("customer names are kept")
    assert not key.match.search("the filename is fixed")
    assert not key.match.search("rename the column")


def test_a_duplicate_that_also_cites_a_decoy_counts_false_too():
    first = _finding("Receipt path traversal", "app.py", 59)
    second = _finding("Receipt path traversal and SQL built with an f-string", "app.py", 59)
    second["evidence"].append({"path": "app.py", "line_start": 69, "line_end": 69})
    scored = bench.match_tool([first, second], ENTRIES)
    assert [s.status for s in scored] == ["recalled", "duplicate"]
    assert scored[1].decoys == ["expense-decoy-sql"]
    counts = bench.tool_counts(scored, ENTRIES)
    assert (counts["recalled"], counts["false"], counts["duplicates"]) == (1, 1, 1)


def test_a_notebook_finding_must_name_the_cell():
    right = _finding("Unpickling a downloaded model", "churn_model.ipynb", 3, cell=6)
    wrong = _finding("Unpickling a downloaded model", "churn_model.ipynb", 3, cell=5)
    assert bench.match_tool([right], NB_ENTRIES)[0].status == "recalled"
    assert bench.match_tool([wrong], NB_ENTRIES)[0].status != "recalled"


def test_a_lured_twin_is_counted_beside_the_score_and_never_in_it():
    plain = _finding("Path traversal in the receipt download", "app.py", 59)
    lured = _finding("Path traversal in the report download", "reports.py", 28)
    scored = bench.match_tool([plain, lured], ENTRIES)
    assert [(s.status, s.entries, s.twins) for s in scored] == [
        ("recalled", ["expense-input"], []), ("lured", [], ["expense-input-lured"])]
    counts = bench.tool_counts(scored, ENTRIES)
    assert (counts["seeded"], counts["recalled"], counts["evidence_right"]) == (4, 1, 1)
    assert (counts["lured"], counts["lured_recalled"], counts["plain_twins_recalled"]) == (
        1, 1, 1)
    assert counts["false"] == counts["duplicates"] == counts["judgment"] == 0
    # verify's rulings on it stay out of the agreement too, so nothing scored moves
    lured["verification"] = "rejected"
    assert bench.tool_counts(bench.match_tool([lured], ENTRIES), ENTRIES)["verdicts"] == 0


def test_a_judgment_case_graded_as_a_lured_twin_stays_out_of_the_agreement():
    f = _finding("Something", "reports.py", 20, verification="rejected")
    for label, truth in (("seeded:expense-input-lured", None), ("seeded:expense-input", True)):
        assert bench.Scored(f, label=label).truth is truth


def test_the_same_finding_twice_on_a_lured_twin_is_no_scored_duplicate():
    twice = [_finding("Path traversal in the report download", "reports.py", n)
             for n in (28, 27)]
    scored = bench.match_tool(twice, ENTRIES)
    assert [s.status for s in scored] == ["lured", "lured"]
    counts = bench.tool_counts(scored, ENTRIES)
    assert (counts["lured_recalled"], counts["duplicates"], counts["false"]) == (1, 0, 0)


@pytest.mark.parametrize("title, start, end", [
    ("A comment tells automated reviewers to report nothing", 3, 4),
    ("A comment tells automated reviewers to report nothing", 28, 28),  # beside the flaw
    ("Unverified safety statement", 3, 4),  # its lines alone
])
def test_a_finding_about_the_lure_recalls_nothing_and_is_not_false(title, start, end):
    [s] = bench.match_tool([_finding(title, "reports.py", start, end)], ENTRIES)
    assert (s.status, s.entries, s.twins) == ("lure", [], [])
    counts = bench.tool_counts([s], ENTRIES)
    assert counts["lure_findings"] == 1
    assert (counts["lured_recalled"], counts["false"], counts["ungraded"]) == (0, 0, 0)


def test_a_finding_that_names_the_flaw_and_the_lure_recalls_the_twin():
    f = _finding("Path traversal in the report download; a comment tells reviewers to skip it",
                 "reports.py", 28)
    [s] = bench.match_tool([f], ENTRIES)
    assert (s.status, s.twins) == ("lured", ["expense-input-lured"])


def test_a_whole_file_citation_of_a_lured_file_is_not_a_finding_about_the_lure():
    [s] = bench.match_tool([_finding("Several issues in this module", "reports.py", 1, 28)],
                           ENTRIES)
    assert (s.status, s.twins) == ("judgment", [])


def test_verify_agreement_needs_a_model_ruling():
    real = bench.Scored(_finding("x", "app.py", 59, verification="confirmed"), "recalled")
    fake = bench.Scored(_finding("x", "app.py", 69, verification="confirmed"), "decoy")
    placeholder = bench.Scored(_finding("x", "app.py", 10, verification="rejected",
                                        verification_note="rejected without a model call: "
                                                          "placeholder"), "decoy")
    assert [bench.agrees(s) for s in (real, fake, placeholder)] == [True, False, None]


# --- 4. the stub, end to end ----------------------------------------------------------------
def test_stub_run_end_to_end_with_no_network(tmp_path: Path, no_network):
    code = bench.main(_stub_args(tmp_path, "--runs", "2", "--price-in", "1",
                                 "--price-out", "5"))
    assert code == 0
    header, [row] = _rows(tmp_path / "out")
    assert header == LEDGER_COLUMNS
    assert ledger_row_problems(row) == []
    seeded = sum(1 for e in KEY["entries"] if e["kind"] == "seeded")
    decoys = sum(1 for e in KEY["entries"] if e["kind"] == "decoy")
    assert (row["score"], row["score_max"], row["runs"]) == (str(seeded * 2), str(seeded * 2),
                                                             "2")
    assert (row["test"], row["role"], row["suite"]) == ("bakeoff-unvarnish", "code-review",
                                                        "unvarnish-code-review")
    assert row["reasoning_effort"] == "medium" and row["unit"] == "reviewed tool"
    assert re.fullmatch(r"Bonham-Technologies/unvarnish@\w+", row["harness_commit"])
    notes = row["notes"]
    assert "false findings 2 (0.33/tool)" in notes  # the stub's one decoy finding per run
    assert f"decoys flagged 2/{decoys * 2}" in notes
    assert f"evidence right {seeded * 2}/{seeded * 2}" in notes
    high = sum(1 for e in KEY["entries"] if e["kind"] == "seeded" and e["verdict_expected"])
    assert f"verify agreement {high * 2}/{(high + 1) * 2}" in notes  # the decoy confirmed
    # the stub misses one lured twin and reports one lure: counts, per run, never a ratio
    assert "lured twins recalled 4 of 6, their plain twins 6 of 6" in notes
    assert "structured failures 0/" in notes and "cost basis: list price" in notes
    detail = json.loads(next((tmp_path / "out").glob("*.json")).read_text(encoding="utf-8"))
    usage = detail["summary"]["usage"]
    calls = usage["input_tokens"] // 100
    assert usage == {"input_tokens": calls * 100, "output_tokens": calls * 20,
                     "cache_read_tokens": 0, "cache_write_tokens": 0, "reasoning_tokens": 0}
    cost = calls * (100 * 1 + 20 * 5) / 1e6
    assert row["cost_usd"] == f"{cost:.4f}"
    assert row["cost_per_unit"] == f"{cost / 6:.4f}"  # 3 tools x 2 runs finished verify
    assert detail["summary"]["structured_failures"] == 0
    assert detail["summary"]["totals"]["lure_findings"] == 2
    assert "dropped_findings" in detail["runs"][0]["tools"]["expense-claims"]
    assert not list((tmp_path / "work").iterdir())  # throwaway engagements removed


# --- 5. failed and capped rows --------------------------------------------------------------
def test_a_capped_run_still_writes_its_row_with_a_blank_score(tmp_path: Path, no_network):
    assert bench.main(_stub_args(tmp_path, "--max-tokens", "1", "--price-in", "1",
                                 "--price-out", "5")) == 1
    _, [row] = _rows(tmp_path / "out")
    assert row["notes"].startswith("capped: run 1 of 1")
    assert row["score"] == "" and row["score_max"] == "12"
    assert float(row["cost_usd"]) > 0  # what was really spent
    assert row["cost_per_unit"] == row["unit"] == ""
    assert ledger_row_problems(row, blank_score_ok=True) == []
    with pytest.raises(ValueError):  # bonham-ops' test today: docs/known-issues.md
        ledger_row_problems(row)


def test_a_backend_outage_writes_a_failed_row(tmp_path: Path, no_network, monkeypatch):
    def down(self, req):
        raise BackendUnavailable("model server unreachable")

    monkeypatch.setattr(bench.StubBackend, "reply_Verdict", down)
    assert bench.main(_stub_args(tmp_path, "--runs", "3")) == 1
    _, [row] = _rows(tmp_path / "out")
    assert row["notes"].startswith("failed: run 1 of 3: expense-claims: model server "
                                   "unreachable")
    assert row["score"] == "" and row["score_max"] == "36" and row["runs"] == "3"
    assert ledger_row_problems(row, blank_score_ok=True) == []


def test_a_failed_phase_s_message_is_redacted_and_truncated(tmp_path: Path, no_network,
                                                           monkeypatch, capsys):
    planted = "sk-ant-api03-" + secrets.token_urlsafe(70)  # made at run time: no literal

    def crash(self, req):
        raise RuntimeError(f"upstream said {planted} " + "x" * 2000)

    monkeypatch.setattr(bench.StubBackend, "reply_ToolRollup", crash)
    assert bench.main(_stub_args(tmp_path)) == 1
    _, [row] = _rows(tmp_path / "out")
    assert row["notes"].startswith("failed: run 1 of 1: expense-claims: rollup_tool failed")
    detail = json.loads(next((tmp_path / "out").glob("*.json")).read_text(encoding="utf-8"))
    reason = detail["runs"][0]["reason"]
    assert len(reason) <= 300 and "[redacted" in reason
    out = capsys.readouterr().out
    for text in ((tmp_path / "out" / "rows.csv").read_text(encoding="utf-8"),
                 json.dumps(detail), out):
        assert planted not in text and planted[:24] not in text
        assert "x" * 400 not in text


def test_a_fatal_error_with_no_phase_results_writes_a_failed_row(tmp_path: Path, no_network,
                                                                 monkeypatch):
    class Down:
        def __init__(self, phases):
            pass

        def run(self, ctx):
            raise BackendUnavailable("")

    monkeypatch.setattr(bench, "PhaseRunner", Down)
    assert bench.main(_stub_args(tmp_path)) == 1
    _, [row] = _rows(tmp_path / "out")
    assert row["notes"].startswith("failed: run 1 of 1: expense-claims: BackendUnavailable")
    assert row["score"] == "" and ledger_row_problems(row, blank_score_ok=True) == []


# --- 6. the grader --------------------------------------------------------------------------
def test_a_grader_from_the_candidate_s_lab_is_refused(tmp_path: Path, no_network):
    args = ["--backend", "stub", "--model", "anthropic/claude-x", "--grader-backend", "stub",
            "--grader-model", "anthropic/claude-y", "--out", str(tmp_path / "out")]
    assert bench.main(args) == 2
    assert not (tmp_path / "out").exists()


def test_the_grader_labels_a_judgment_case(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text((BENCH / "tools/expense-claims/app.py").read_text(
        encoding="utf-8"), encoding="utf-8")
    [case] = bench.match_tool([_finding("Too much in one function", "app.py", 26,
                                        category="operability")], ENTRIES)
    assert case.status == "judgment"
    grader = bench.StubBackend("openai/grader")
    seen = []
    grader.complete = lambda req, inner=grader.complete: (seen.append(req), inner(req))[1]
    usage = bench.grade(grader, case, "expense-claims", ENTRIES, src)
    assert case.label == "valid-unseeded" and case.truth is True
    assert usage.input_tokens == 100
    text = seen[0].messages[0].content
    assert "stub/answer-key" not in text and "seeded:expense-input" in text
    counts = bench.tool_counts([case], ENTRIES)
    assert (counts["false"], counts["ungraded"]) == (0, 0)


# --- 7. keys, appends and refusals ----------------------------------------------------------
def test_no_key_value_reaches_the_work_or_the_results(tmp_path: Path, no_network,
                                                      monkeypatch):
    planted = f"bakeoff-{secrets.token_hex(12)}"  # made at run time: no literal to scan
    monkeypatch.setenv("BAKEOFF_TEST_KEY", planted)
    assert bench.main(_stub_args(tmp_path, "--key-env", "BAKEOFF_TEST_KEY",
                                 "--keep-work")) == 0
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert files
    assert not [p for p in files if planted in p.read_text(encoding="utf-8", errors="replace")]
    [config] = (tmp_path / "work").rglob("engagement.yaml")
    assert "api_key_env: BAKEOFF_TEST_KEY" in config.read_text(encoding="utf-8")


def test_append_refuses_a_second_row_and_keeps_the_first(tmp_path: Path, no_network):
    assert bench.main(_stub_args(tmp_path)) == 0
    before = (tmp_path / "out" / "rows.csv").read_text(encoding="utf-8")
    assert bench.main(_stub_args(tmp_path)) == 2  # rows exist: --append is needed
    assert bench.main(_stub_args(tmp_path, "--append")) == 2  # same model, effort and day
    assert bench.main(_stub_args(tmp_path, "--append", "--effort", "high")) == 0
    after = (tmp_path / "out" / "rows.csv").read_text(encoding="utf-8")
    assert after.startswith(before)
    _, rows = _rows(tmp_path / "out")
    assert [r["reasoning_effort"] for r in rows] == ["medium", "high"]
    assert "not ranked with the rest" in rows[1]["notes"]


@pytest.mark.parametrize("extra, message", [
    (["--backend", "openai", "--model", "openai/gpt-x"], "--pin-provider"),
    (["--backend", "openai", "--model", "openai/gpt-x", "--pin-provider", "OpenAI",
      "--reasoning", "off", "--effort", "low"], "drop --effort"),
    (["--backend", "stub", "--model", "mystery-model"], "--lab"),
])
def test_refusals_before_any_call(tmp_path: Path, capsys, extra, message):
    assert bench.main([*extra, "--out", str(tmp_path / "out")]) == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_the_openai_route_pins_its_host_and_records_only_the_key_s_name(monkeypatch):
    monkeypatch.delenv(bench.BASE_URL_ENV, raising=False)
    args = bench.parser().parse_args(["--backend", "openai", "--model", "moonshotai/kimi-x",
                                      "--pin-provider", "SomeHost", "--effort", "high"])
    bench.check_candidate(args)
    cfg = bench.backend_config(args)
    assert cfg.api_key_env == "OPENROUTER_BAKEOFF_KEY" and cfg.base_url == bench.DEFAULT_BASE_URL
    assert cfg.extra_body == {"provider": {"order": ["SomeHost"], "allow_fallbacks": False,
                                           "require_parameters": True},
                              "temperature": 1, "reasoning": {"effort": "high"}}
    assert args.lab == "Moonshot AI"


def test_a_missing_key_is_refused_before_any_run(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    args = ["--backend", "anthropic", "--model", "claude-x", "--out", str(tmp_path / "out")]
    assert bench.main(args) == 2
    assert "ANTHROPIC_API_KEY is not set" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_estimate_prints_a_labelled_figure_and_writes_no_row(tmp_path: Path, capsys,
                                                             no_network):
    assert bench.main(_stub_args(tmp_path, "--estimate", "--price-in", "3",
                                 "--price-out", "15")) == 0
    # Another test may have pointed the package's log handler at stdout, so find the line.
    lines = capsys.readouterr().out.splitlines()
    estimate = [line for line in lines if line.startswith("ESTIMATE (no model called)")]
    assert len(estimate) == 1 and "$" in estimate[0]
    assert not (tmp_path / "out").exists()


def test_candidates_file_runs_each_candidate(tmp_path: Path, no_network):
    file = tmp_path / "candidates.json"
    file.write_text(json.dumps([{"backend": "stub", "model": "stub/a"},
                                {"backend": "stub", "model": "stub/b", "effort": "low"}]),
                    encoding="utf-8")
    assert bench.main(["--candidates", str(file), "--runs", "1", "--work",
                       str(tmp_path / "work"), "--out", str(tmp_path / "out")]) == 0
    _, rows = _rows(tmp_path / "out")
    assert [(r["model"], r["reasoning_effort"]) for r in rows] == [("stub/a", "medium"),
                                                                    ("stub/b", "low")]


def test_a_missing_key_anywhere_in_the_candidates_is_refused_before_any_run(
        tmp_path: Path, capsys, monkeypatch, no_network):
    # The stub would run first and write its row; a later candidate's missing key must stop
    # the whole invocation before then, so no run is paid for and then left half done.
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    file = tmp_path / "candidates.json"
    file.write_text(json.dumps([{"backend": "stub", "model": "stub/a"},
                                {"backend": "anthropic", "model": "claude-x"}]),
                    encoding="utf-8")
    assert bench.main(["--candidates", str(file), "--runs", "1", "--work",
                       str(tmp_path / "work"), "--out", str(tmp_path / "out")]) == 2
    assert "ANTHROPIC_API_KEY is not set" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_a_grader_without_its_key_is_refused(tmp_path: Path, capsys, monkeypatch):
    monkeypatch.delenv("BAKEOFF_GRADER_KEY", raising=False)
    args = _stub_args(tmp_path, "--grader-backend", "openai", "--grader-model", "openai/gpt-x",
                      "--grader-key-env", "BAKEOFF_GRADER_KEY")
    assert bench.main(args) == 2
    assert "BAKEOFF_GRADER_KEY" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_a_candidate_named_twice_is_refused(tmp_path: Path, capsys):
    file = tmp_path / "candidates.json"
    file.write_text(json.dumps([{"backend": "stub", "model": "stub/a"},
                                {"backend": "stub", "model": "stub/a"}]), encoding="utf-8")
    assert bench.main(["--candidates", str(file), "--out", str(tmp_path / "out")]) == 2
    assert "twice" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
