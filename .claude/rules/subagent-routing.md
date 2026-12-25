<!-- Vendored from bonham-ops, policy v102. Edit there and re-run bin/vendor-claude-setup. -->
## Subagent model routing
Always pass an explicit `model` when spawning a subagent, except a vendored agent called by its type, whose file already pins one. These rules name a **slot**, never a model. The model map says what fills each slot: read it before the first spawn and pass the slot's family alias. It is the repo's `.claude/autopilot/models.md`, or `~/.claude/autopilot/models.md` where the repo has none; with neither, a slot's family is the one on the `model:` line of the vendored agent it runs (`builder` is `fast`, `reviewer` `standard`, `qc` `deep`), and a critic takes another family than its author's. Choose the slot by how novel the task is, what a failure would cost, and whether success can be checked mechanically.

- **fast**: read-only search and exploration (including Explore); running tests, builds or linters and summarizing; mechanical edits with an exact spec; implementation only when the spec names the files, the interfaces and a verifying test command.
- **standard** (default for real engineering): logic where the spec leaves design choices open; debugging with a known repro; reviewing and fixing `fast` work; anything touching auth, crypto, permissions, data integrity, migrations or concurrency.
- **deep**: architecture and interface decisions; novel algorithms; debugging that `standard` already failed; final QC on substantial or high-risk changes.

When unsure, pick the higher tier for work that writes code and the lower tier for read-only work.

**Critics:** a plan or design critique runs on a different model from its author's (the map's **Critic** table names it; never the author's own, even as a fallback (the one exception: the builder's **Plan check** in a setup declared one-model, BORG-236)), so two runs of one model don't simply agree.

**Escalation:** a `fast` failure goes to `standard` with the failure details, never a second `fast` attempt. If `standard` fails twice, handle it in the main session. Mention every escalation in your summary.

**Pipeline for substantial changes:** `builder` (`fast`, precise testable specs only) → `reviewer` (`standard`) → `qc` (`deep`, high-risk changes only). For novel or loose specs, skip builder and go straight to `standard`. Skip reviewer for trivial changes with passing tests. Tests and verification commands are the first reviewer; don't add model hops where a test would do. If a named agent type isn't offered, dispatch `general-purpose` with that slot's model and the agent file's body as the brief.

**Handoffs:** give every subagent the goal, file paths, acceptance criteria and the verify command. Ask for a short report: files changed, checks run with results, open risks. Pass review and QC agents the diff and the spec, not a request to explore.
