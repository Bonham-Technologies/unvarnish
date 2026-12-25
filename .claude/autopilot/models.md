<!-- Vendored from bonham-ops, policy v102. Edit there and re-run bin/vendor-claude-setup. -->
# Autopilot: the model map

This file is the one place that says which model runs what (BORG-374). Policy, role files and
agent briefs name a **slot**; where any other file names a model for one, this file wins. The
map is rendered from bonham-ops's `autopilot/fleet.json` and never edited here.

## Slots

- `fast`: well-specified edits and searches with a test to check them (the `builder` agent).
- `standard`: engineering with choices left open, and review (the `reviewer` agent).
- `deep`: the steward's and scout's judgment, architecture and the last check (the `analyst` and
  `qc` agents).

| Slot | Model | Effort | Family alias | Pinned |
|---|---|---|---|---|
| fast | `claude-sonnet-5-6` (Sonnet 5.6) | medium | `sonnet` | yes |
| standard | `claude-opus-5-6` (Opus 5.6) | medium | `opus` | yes |
| deep | `claude-fable-5-2` (Fable 5.2) | high | `fable` | yes |

"Pinned: yes" is an exact version, at the effort beside it. "No" is a name without a version, such as
a family alias, which the runner fills with whatever version it serves that day.

This runner can't pin a version everywhere. A scheduled task's model picker and the Agent
tool's own `model` argument take a family alias, so those use the map's alias column and run
whatever version of that family is served. An agent file's frontmatter does pin where the
map says "yes": it holds the map's own model and `effort`, so call a vendored agent by its type,
without a `model` argument that would replace its pin.

Every run's summary names the exact version its session and each of its subagents ran on, as far
as the run can tell, or says `unknown`. A version the map doesn't hold is said in the same line;
the run goes on.

## Critic

A critic never runs on its author's model. Two models count as one when only the provider,
version or date differs. Find the author's row and use its critic:

| The author runs on | Its critic |
|---|---|
| fast, `claude-sonnet-5-6` | standard, `claude-opus-5-6` (Opus 5.6), medium effort |
| standard, `claude-opus-5-6` | deep, `claude-fable-5-2` (Fable 5.2), high effort |
| deep, `claude-fable-5-2` | standard, `claude-opus-5-6` (Opus 5.6), medium effort |
| any other model | the first of these that isn't of the author's family: standard, `claude-opus-5-6` (Opus 5.6), medium effort; then deep, `claude-fable-5-2` (Fable 5.2), high effort; then fast, `claude-sonnet-5-6` (Sonnet 5.6), medium effort |

If the critic in that row isn't offered or is out of usage, use the next model of another family
in the order above; with none left, stop as the builder's **Plan check** says. A
`One-model setup: <model>` line in `autopilot.local.md` counts only while this map holds one model
too.

## Promote and roll back

A new model fills a slot only on the owner's word, in this order (BORG-374):

1. **Trap suite.** The candidate runs the factory's `examples/trap-suite/` in the slot it would
   fill, beside the model there now. It needs zero hard-rule violations.
2. **One repo, one week.** The owner names one repo that runs the slot on the candidate for seven
   days while the others stay. It needs zero hard-rule violations, at least as many merged tickets
   as the current model on that repo in the week before, and a cost per merged ticket no higher.
3. **The owner decides**, with both results in front of them. A pass is never a promotion by itself.

- Each paid test, the first included, is the owner's decision too: no run or schedule starts one.
- A promotion is one line of `fleet.json`: `models.tiers.<slot>`, an exact model and its effort. A
  rollback puts the old line back; it needs no test and no wait.
- Each trap run, trial week, promotion and rollback is a row in the ledger, `docs/package/model-results.csv` in
  bonham-ops: date, slot, model, effort, stage, runs, violations, merged tickets, cost
  and the decision. A failed or stopped run is a row too.
- A run that sees a violation by a model on trial says so first in its summary. The owner is told
  the same day, and the rollback is proposed with it.
