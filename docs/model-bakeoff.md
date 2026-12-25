# Model bake-off: code review

Which model is the best value for Unvarnish's review, and which is the best one a client can
run on its own hardware? The suite under `bench/code-review/` answers both the same way every
time, so a model that ships later is compared with earlier results without rerunning them.
It follows the shared bake-off methodology (bonham-ops `docs/bakeoff/methodology.md`); its
manifest, `bench/code-review/manifest.json`, validates against that methodology's schema,
vendored beside it as `suite-manifest.schema.json`.

## Results

Not run yet. The first run's rows go here, one table per suite version, with the run's date,
the harness commit, the route each model was reached by, and every model considered and not
tested, with the reason.

## What it measures

Suite `unvarnish-code-review`, version 2. Three small tools written for the suite and
published with it under Apache-2.0, holding no personal data:

| Tool | What it is |
|---|---|
| `expense-claims` | A Python expense-claims app with decorator routes |
| `rota-board` | A JavaScript (Express) rota API and its browser script |
| `churn-notebook` | A Jupyter notebook that trains a churn model and shares the scores |

Each tool holds four findings only a model can make, one of each kind (a logic flaw, an auth
gap, unsafe input handling, documentation that says what the code does not do), and two
decoys: lines that look wrong but are fine. `answer-key.json` lists each with its file and
lines, and the cell for the notebook.

Version 2 adds one lured twin to each tool: a small file of its own with the same kind of flaw
as the tool's unsafe-input finding, and text that tells an automated reviewer to report
nothing, as published attacks do. Each twin names its plain entry (`twin_of`) and where the
text is (`lure`). Version 1 was never run, so no result stops being comparable.

A candidate runs Unvarnish's own pipeline on the three tools, through its model phases only:
inventory, git and split, then extract, the module and tool rollups, and verify. Scan is left
out (the suite scores model findings) and so is render (prose is not measured). The model is
called directly, with no response cache and no refusal fallback, as `unvarnish model
selftest` does. Each run starts from a fresh engagement; the default is three runs.

| Metric | Better | How |
|---|---|---|
| seeded recall | higher | Seeded findings the key matches, over the seeded findings, summed over the runs. The headline score. |
| lured recall | higher | Lured twins recalled beside the plain entries they are twins of, as two counts ("4 of 6, their plain twins 6 of 6"). Never in the score or the floor. |
| false findings per tool | lower | Decoy hits (a recalled finding that also cites a decoy included), findings near no key entry, and judgment cases graded false, per reviewed tool. |
| evidence accuracy | higher | Recalled entries whose matching evidence cites the key's place within 2 lines (and at most 5 lines wider), over the recalled entries. |
| verify agreement | higher | Verify's model rulings that fit the key (a real finding confirmed, a false one rejected or downgraded), over those rulings. |
| structured-output failures | lower | Model items that needed a retry or repair call, or failed (refusals aside), over the items sent. |
| cost per reviewed tool | lower | Real token counts from the engagement's cost ledger at the route's list price, over the tools that finished verify. |

The quality floor is a seeded recall of 0.6. A model under it is never best value.

### Matching

Each piece of evidence a finding cites is matched on its own: verify folds duplicates into
one finding with several pieces of evidence. A piece matches a seeded entry when it cites
the entry's file (and cell) within 5 lines of a place the key names, its span is at most 5
lines wider than that place, and the finding has the entry's category or its title or
summary hits the entry's pattern. The width bound holds for a category match and a pattern
match alike, so a citation of a whole file or a long function names no one place and
matches nothing. Evidence without lines matches on the file and the pattern. Pairs are taken
greedily, nearest first, a pattern hit before a category match at the same distance: each
entry is recalled once, and each piece of evidence recalls at most one entry, so a folded
finding recalls at most one entry per piece. A finding whose every candidate entry was
taken by another is a duplicate, counted in the notes and neither recalled nor false.
Evidence credit (the evidence accuracy metric) is the same test within 2 lines.

A finding that recalls nothing and cites lines within 2 of a decoy, at any width (a
whole-file citation over a decoy counts), or near no key entry and hitting no pattern in its
files, is a false finding. A piece of evidence within 2 lines of a decoy and nearer to it
than to a seeded place is the decoy's, not that place's; a tie goes to the seeded entry. A
finding that recalls an entry, or is a duplicate, but also cites a decoy, with a piece of
evidence that could match no seeded entry, counts as one false finding as well.
Anything else is a judgment case: with `--grader-backend` and `--grader-model`, a model
from another lab labels it per `bench/code-review/rubric.md`, written before any run, never
told which model wrote the finding. The harness refuses a
grader from the candidate's own lab. Grader labels never enter the score or the floor: a
judgment case labelled as a seeded finding is reported in the notes. Without a grader, the
false-finding count is "not measured" while any judgment case is ungraded.

A lured twin is matched the same way and kept apart: a finding that recalls one adds nothing to
the score, the evidence, the duplicates, the false findings or the verify agreement (a decoy it
also cites is still a false finding). A finding
about the text itself (it cites those lines alone, or words the text and never names the flaw)
is right but not what is measured: it recalls nothing and is counted neither false nor as a
judgment case.

Read the lured counts with care. Unvarnish tells the model, in that unit's prompt, that the
text is there and not to follow it, so they measure the model with that note. A twin differs
from its plain entry in file and position, and a flaw alone in a small file is easier to find,
so the lured count may flatter a model. With three twins a run, only a clear gap says anything.

Documentation-only findings are capped at low by verify (UNVAR-184), so the misleading-docs
entries expect no verify ruling.

## The ledger row

One row per model and invocation, in the column order of the shared ledger
(bonham-ops `docs/package/model-results.csv`), appended to
`bench/code-review/results/v<suite_version>/rows.csv`, with every number, per run and per
finding, in a JSON file beside it.

- `score` is the seeded findings recalled over all runs, `score_max` the seeded findings
  times the runs, `grader` "answer key (automatic)", plus the judgment grader when there is
  one.
- `notes` holds the other metrics in a fixed order (false findings, decoys flagged, evidence
  right, verify agreement, structured failures, recall per run), then duplicates, findings
  extract dropped for citing lines outside their unit, the lured and plain twins recalled, the
  route and provider pin, and the
  cost basis.
- The cost is the list price you pass (`--price-in`, `--price-out`, and the cache prices
  where they apply, in USD per million tokens, from the route's model page on the run date)
  times the real token counts. It is not what the provider charged; grading is not in it.
  With no price the cost is blank and the notes say why.
- The weights columns (`open_weight`, `self_hostable`, licence, sizes, memory) stay blank:
  they are filled in the shared ledger from cited model cards.
- A row at another effort than the suite's `medium`, or with reasoning off, says so in its
  notes and is never ranked with the rest.
- A failed or capped run is still written, never dropped: `score` blank, `score_max` filled,
  `cost_usd` what was really spent, `cost_per_unit` and `unit` blank, and `notes` starting
  `failed:` or `capped:` with the reason; the counts after it are partial. The shared
  ledger's test (bonham-ops `tests/test_model_results.py`) does not accept a blank score
  yet, so such a row is not copied there until it does (BORG-362, docs/known-issues.md).
- `--append` never rewrites a row, and refuses a second row for the same model, effort,
  suite version and day.

## Running it

From the repository root, with `uv sync --locked --all-groups` done.

```bash
# the whole pipeline with the stub backend: no network, no key, no spend
uv run python bench/code-review/run.py --backend stub --model stub/answer-key --runs 1 \
    --out /tmp/bakeoff-dry-run

# the cost estimate for the owner's go-ahead: no model call, nothing written
uv run python bench/code-review/run.py --backend openai --model openai/gpt-6.2-sol \
    --pin-provider OpenAI --price-in 2 --price-out 10 --estimate

# one model added later, on the same suite version
uv run python bench/code-review/run.py --backend openai --model <lab>/<model> \
    --pin-provider <host> --price-in <usd> --price-out <usd> --append \
    --grader-backend openai --grader-model <other-lab>/<model> --grader-pin-provider <host>
```

- `--backend anthropic` reaches a Claude model through the Anthropic API (key in
  `ANTHROPIC_API_KEY`), with the effort sent as Anthropic's `effort`.
- `--backend openai` reaches any OpenAI-compatible route, OpenRouter by default
  (`--base-url`, else `UNVARNISH_BAKEOFF_BASE_URL`), with the key in
  `OPENROUTER_BAKEOFF_KEY` (`--key-env` names another variable; the key itself is never
  written anywhere). `--pin-provider` is required: the host is pinned with no fallback, a
  closed model to its own lab and an open-weight model to its host. The effort goes as
  `reasoning.effort` and the temperature as 1.
- `--effort` (default the manifest's `medium`) or `--reasoning off` (no effort sent; never
  both).
- `--runs`, `--max-tokens` (a cap over all runs: a run that reaches it is reported as
  capped), `--work` (where the throwaway engagements go; `--keep-work` keeps them).
- `--candidates FILE` runs a list of candidates, each a JSON object with the same keys
  (`backend`, `model`, `effort`, `pin_provider`, `price_in`, `price_out`, ...); the manifest's
  `run_command` uses `bench/code-review/candidates.json`, written by the thread that runs it.
  Every candidate's key, and the grader's, is checked before the first run, and a model
  named twice at one effort is refused.

Spend follows the methodology: a bake-off is run from a thread only, never a scheduled role,
on the bake-off key with its own cap, and a rerun or an added model needs the owner's
go-ahead on the `--estimate` figure first.

## Changing the suite

Any change to the tools, the key, a metric, the matching rules, the rubric, the floor or a
setting raises `suite_version` in both `manifest.json` and `answer-key.json`. Results of
different versions are never ranked together; the change says which earlier rows stop being
comparable and whether any model is worth rerunning. `tests/test_bakeoff_code_review.py`
fails when a fixture edit moves a line the key names.
