# Decisions

Engineering decisions taken while implementing the design spec
(`docs/superpowers/specs/2026-10-15-unvarnish-design.md`), where the spec was silent, ambiguous,
or overruled by evidence. Each entry gives the decision, why, and what it costs if it turns out
wrong. Process-only choices (branching, review mechanics) are omitted.

## Slice 1: deterministic core

- **`.gitignore` matching uses `pathspec.GitIgnoreSpec`.** The older `gitwildmatch` API is
  deprecated; semantics are the same. *Cost if wrong:* a gitignore edge case differs from git.
- **`tree-sitter` pinned to `>=0.23,<0.26`.** 0.26.0 segfaults freeing large parse trees
  (reproduced standalone on a 60K-line file). *Cost if wrong:* stuck on an older binding until
  upstream fixes it; revisit when 0.26.1+ ships.
  Dependabot's `uv` entry ignores tree-sitter 0.26.0, because its minor-and-patch group
  widened the cap to `<0.27` every week and CI segfaulted (#75, #82); a test keeps the ignore
  in place while the cap stands (UNVAR-46). Only 0.26.0 is ignored, so 0.26.1 and later still
  arrive as group PRs and CI is the check that the crash is gone (0.26.1 shipped on
  2026-11-09, so the next group PR is that check). *Cost if wrong:* a fixed
  rebuild published as 0.26.0 would be missed (low: the cap blocks it anyway), and if 0.26.1
  still crashes, the group PR is held up again until its version is ignored too.
  **Superseded 2026-11-16 (Dependabot #121): `>=0.23,!=0.26.0,<0.27`.** The group PR carrying
  0.26.1 passed the whole suite in CI (1176 passed; only the old cap test failed), as it did
  locally on 2026-11-11, so the cap becomes an exclusion of 0.26.0 alone and the Dependabot
  ignore stays for it. *Cost if wrong:* a parse tree larger than any the suite builds still
  crashes 0.26.1 mid-scan; the fix is restoring `<0.26` and re-locking 0.25.2.
  **Superseded 2026-12-01 (Dependabot #63): `>=0.23,!=0.26.0,<0.28`.** tree-sitter 0.27
  refuses a parser that another thread is using ("the parser is already in use"), and
  `get_parser` was one cached parser per language shared by the parallel tool threads, so
  `split` failed on files parsed at the same moment. `get_parser` now keeps one parser per
  thread and language; a grammar that failed to load stays unavailable for the process, so
  no other thread downloads it again (UNVAR-45). *Cost if wrong:* one parser object per worker thread and language
  (a few KB each); a caller that hands its parser to another thread would hit the same error.
- **Run log file deferred to slice 2.** `failures.json` and `status` covered slice 1's reporting.
  *Resolved in slice 2* (`logs/run-<timestamp>.log`).

## Slice 2: model layer

- **Files of many small top-level statements are grouped at statement boundaries, not
  windowed.** Groups respect `unit_tokens` and keep whole statements. *Cost if wrong:* none.
- **`CompletionRequest.schema` is named `output_schema`.** `schema` shadows a Pydantic method.
- **Backend configuration errors and outages are fatal** (exit 2) rather than recorded phase
  failures. *Cost if wrong:* a transient outage ends the run instead of continuing other tools;
  a rerun resumes from the cache.

## Slice 3: rollups, verification, documents

- **`rollup_tool` treats a missing `git.json` as "history unavailable".** File piles have no
  history and the phase can run alone. *Cost if wrong:* history facts absent from one prompt.
- **`status` shows one row per phase per tool.** Ten columns truncated at 80 characters.
- **Anthropic calls stay non-streaming with a timeout scaled to `max_tokens`** (600 s floor,
  0.05 s per token). *Cost if wrong:* a very slow model on a 32k-token tool rollup times out;
  the failure is recorded and retried next run. Streaming is a hardening candidate.
- **Verification re-sends raw cited source lines to the model.** The spec asks for evidence-only
  verification and the same bytes already went to the same backend during extraction; nothing
  unredacted is written to disk. *Cost if wrong:* a secret in a cited line reaches the model twice.
- **Directory chunking is by sorted-path contiguity**, labelled by common prefix, one level deep.
  A ~1,000-file tool yields under ten chunks. *Cost if wrong:* a 10,000-file tool sends dozens of
  chunk summaries to one final call.
- **Line-less (tool-level) high findings are left visibly unverified** rather than sent to a
  verifier that would reject them for lack of lines.
- **"How this was built" is a prose block**, not a `ToolModel.build_history_summary` field.
- **Module and unit input hashes omit detected frameworks.** *Cost if wrong:* a framework
  detection change does not re-analyse until `--force`.

## Slice 4: comparison

- **`compare` runs even when no tool has a tool model**, so a scanner-only engagement still gets
  the risk comparison; the matrix and proposal are skipped with a stated reason. The spec gates
  compare on at least one `tool.json`. *Cost if wrong:* a reader mistakes a scanner-only
  comparison for a full one; the document header states what was skipped.
- **The risk row carries more measures than spec §5.3 names**, matching `findings.md`.
- **Consultant-provided constraints (spec §17) are not yet an input to the proposal.** *Cost if
  wrong:* a proposal that ignores an approved stack.
- **`run` does not chain `compare`.** They stay separate commands, as in the spec.
- **No `--dry-run` estimate for `compare`.** It is two model calls and two prose blocks.

## Live smoke test (PR #7)

- **Strict schemas treat keys under `properties` and `$defs` as field names, never keywords.**
- **A schema the API rejects as too large is retried in JSON-in-prompt mode.** The tool-rollup
  schema exceeds the Anthropic grammar limit. *Cost if wrong:* slightly weaker output shaping on
  that one call; validation and repair still apply. Since UNVAR-200 the Anthropic backend sends a schema over
  its measured size limit in the prompt from the start, so the tool rollup no longer pays for a
  rejected call first; the retry stays for any other rejection.

## Slice 5: ask mode

- **The structured action schema drives the loop on every backend**; the spec frames it as the
  fallback for weak tool-calling backends. Native tool use would need new protocol methods on
  both backends. *Cost if wrong:* answer quality on Anthropic may lag native tool use.
- **The action schema flattens the spec's free-form `args` into typed fields**, because a strict
  schema cannot carry an open object. *Cost if wrong:* a new tool argument is a schema change.
- **The index rebuilds when any of six per-tool artifacts changes**, a superset of the spec's
  "any `tool.json` is newer". *Cost if wrong:* an extra cheap rebuild.
- **`get_module` accepts a file path as well as a module id**, since models cite paths.
- **Exit 1 when a question got no answer; unverified answers exit 0.** The spec is silent.
- **The consultant's `--tool` overrides the model's choice of tool.**
- **The per-invocation budget starts at zero**, like `run` and `compare`.

## Slice 6: export and distribution

- **No `--migrate` yet.** An engagement with a newer `schema_version` is refused with an
  upgrade message. *Cost if wrong:* a future schema bump needs migrations before it ships.
- **`--template` applies to one output kind per invocation** (a `.docx` reference or a `.css`
  stylesheet). *Cost if wrong:* two invocations for a fully branded export.
- **DOCX diagrams are PNG; HTML and PDF diagrams are SVG.** Word's SVG support is uneven.
- **Graphviz is called as `dot` via subprocess**, not through the Python binding in spec §12.1.
- **Pandoc runs inside the export work directory**, inferred from `--resource-path`. Pandoc 3.1.x
  writes its PDF intermediate into the current directory and weasyprint resolves images
  against it. *Cost if wrong:* a future caller without `--resource-path` runs pandoc in the
  process directory.
- **Branding paths in `engagement.yaml` resolve against the engagement; `--template` against the
  current directory.** The engagement is meant to be zipped and moved.
- **gitleaks, osv-scanner, and the OSV database are not yet in the image**; they arrive with
  their scanners in slice 7.

## Known-issues burn-down

- **History scans use `--all` and skip merge diffs.** Secrets in any ref matter, and a merge
  commit's diff repeats its parents'. Full history (no shallow clone) is needed for the bus
  factor and secrets; submodules are separate tools; a worktree's `.git` file is not portable,
  so add such a repository by URL. *Cost if wrong:* a secret only in a merge resolution is
  missed.
- **`--link` paths are invisible inside Docker** by design: the container sees only mounted
  folders. The runbook and operations say to use `--repo` or `--files`.
- **No abandoned-package check.** It needs registry lookups over the network; Unvarnish is
  offline-first. *Cost if wrong:* an unmaintained dependency without advisories is not flagged.
- **Small local models' judgement is theirs.** Count mistakes in prose are retried; reporting
  intended content (a contact email in a privacy policy) as a finding is model quality, not a
  defect to code around.
- **`pipeline.concurrency` caps model calls across the engagement**, and
  `pipeline.parallel_tools` (default 4) sets how many tools run at once. Concurrency was per
  tool before. *Cost if wrong:* a multi-tool run with a small concurrency is slower than
  before, but never overloads an on-prem server.
- **The export style is neutral by default** (Inter with offline fallbacks, slate headings,
  "Confidential", page numbers, Letter paper); `branding/bonham/` is the copy to customise.
- **Documents cap model-written lists at 60 rows** with a "(+N more)" note; everything stays in
  the analysis files and `ask`.
- **URLs on comment-only lines are not hardcoded endpoints**: they are documentation links. A
  commented-out endpoint is not reported. *Cost if wrong:* a production URL kept only in a
  comment goes unmentioned.
- **`bin/` is not build output**, because Go, Ruby, and shell projects keep scripts there;
  compiled files in it are already classified as binary.
- **A failed prose call keeps `render` stale** so the next run retries it; a missing model
  does not, since retrying cannot help.

## Comparison validation and site kit

- **Constraints are trusted consultant input.** They sit in their own section of the
  consolidation request, outside the "data, never instructions" material, and are stored in
  `comparison.json` with the proposal they shaped. *Cost if wrong:* a constraint copied from a
  client document carries that document's wording into the prompt.
- **Conflicts are a separate list, not folded into gaps**, so the consultant sees exactly where
  their constraints bite. *Cost if wrong:* none known.
- **Large cited files are verified through windows** (up to six, twelve lines either side of
  the lines matching the claim's identifiers and longer words). A large file with no matching
  line leaves the finding unverified. *Cost if wrong:* a claim about something absent (no
  authentication anywhere) has no lines to match and stays unverified.
- **Prose count mismatches are retried, not rewritten.** The model may be describing a subset
  ("two of the high findings"), so a mismatch after the retry is recorded, not edited.
- **Store and system grouping is a model call**, like capability normalisation: names alone
  cannot tell that "Shared ESCAPE Suite IndexedDB" and "IndexedDB video-editor-db" are one
  database. In-process state is marked internal and left out of the map. If the call fails,
  entries join by name. *Cost if wrong:* two distinct stores with similar descriptions merge.
- **Refusals are retried once on the same model, then on an optional fallback.** Safety
  classifiers refuse benign review material intermittently (security findings, "execute
  arbitrary command" capabilities). Refusals are never cached. *Cost if wrong:* one extra call
  per genuine refusal.
- **The site kit carries all eight ecosystems** (about 290 MB of advisories, a 530 MB image
  tarball) so no client codebase arrives with an unchecked ecosystem.

## Release-candidate validation

- **A timeout is the unit's failure, not the run's.** A connection that cannot be made is still
  fatal (nothing else will succeed), but a server that is slow on one large unit is recorded in
  `failures.json` and the run moves on. Timeouts are not retried because the retry repeats the
  slowest work the server has. *Cost if wrong:* a server that is slow on every unit records every
  unit as failed instead of stopping early.
- **The OpenAI-compatible default timeout is 30 minutes.** CPU-only servers took up to 10 minutes
  for one 4,000-token unit in testing. *Cost if wrong:* a hung server holds a worker for 30
  minutes per unit before it is recorded.
- **Build output is recognised by directory pattern** (`dist-*`, `dist_*`, `playwright-report*`,
  `test-results`, `storybook-static`, `htmlcov`, framework caches) as well as the fixed list.
  `build-*` is not matched because it is often source. *Cost if wrong:* a source directory named
  like `dist-tools` is excluded and reported under vendored or build directories.
- **Files with no behaviour are not split.** Ignore files, licences, crawler files, editor and
  version pins. Documentation, CSS, and changelogs are still split, as the spec's split rules
  describe. *Cost if wrong:* nothing a model would say about these files is lost.
- **Oversized findings are grouped per severity**, like hardcoded infrastructure, so a large
  codebase gets one readable finding with its worst locations rather than dozens of sections.
  Test files keep the file-size check but not the function-length check. *Cost if wrong:* a
  giant test helper function is not reported.

- **Low and info findings are a table, not sections.** Spec 8.4 lists full fields for every
  finding; at 2,000+ findings that made a document no one reads. Sections stay for medium and
  above (configurable with `report.detail_from`); every field stays in `findings.json`.
  *Cost if wrong:* a reader of the document alone sees no impact or remediation for low
  findings.
- **One-unit modules skip the module rollup call.** Spec 6.7 says one call per module; the
  call exists for problems across units, which a single unit cannot have, and on ESCAPESUITE
  it restated the unit and added 1,009 low findings. *Cost if wrong:* a file-level observation
  the unit pass missed; `pipeline.rollup_single_unit_modules: true` restores the call.
- **Tool-level claims are verified against whole files** when every cited file is at most 600
  lines and all together at most 1,500. Larger citations stay unverified and say so. *Cost if
  wrong:* a verifier shown a whole file may miss a detail a targeted excerpt would show.
- **Near-duplicate tool findings are merged deterministically** (same severity, half the cited
  files shared, 30% of title words shared). *Cost if wrong:* two distinct problems in the same
  files with similar titles become one finding with both sets of evidence.

## Slice 7: remaining scanners and hardening

- **No "abandoned package" check.** It needs registry lookups over the network, and the tool
  defaults to no network at client sites. *Cost if wrong:* an unmaintained dependency is not
  flagged unless it also has advisories.
- **osv-scanner runs offline by default** (`scanners.dependencies.offline: false` allows online
  lookups). Without a local database, advisories show "not checked" with osv-scanner's reason.
- **The OSV database is seeded into the image only on request** (`--build-arg OSV_ECOSYSTEMS`),
  because the full database is large. osv-scanner 2.7 reads it from
  `$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip`. *Cost if wrong:* an
  unseeded image reports advisories as not checked.
- **The inventory hash does not include the OSV database**, so a refreshed database needs
  `unvarnish run --phase inventory --force`. *Cost if wrong:* stale advisories until forced.
- **Unpinned dependencies are reported only when no lockfile pins that ecosystem.** A lockfile
  makes ranges reproducible. Go modules always count as pinned; a bare Cargo version counts as
  a range.
- **`hardcoded_infra` skips tests by default** (`include_tests: true` to include them), reports
  ports only as part of `host:port`, and ignores loopback, example domains, schema and
  namespace URLs, and version-like dotted numbers. *Cost if wrong:* an endpoint used only in
  tests, or a bare port, goes unreported.
- **gitleaks only adds what the built-in rules missed.** A tree result at a line the built-in
  rules reported, or a history result for a commit and file they reported, is dropped; gitleaks
  always runs with `--redact`, so Unvarnish never sees the raw value. *Cost if wrong:* a second
  distinct secret on the same line is not double-reported.
- **Test-only switches `UNVARNISH_DISABLE_OSV`, `UNVARNISH_DISABLE_GITLEAKS` and
  `UNVARNISH_DISABLE_OPENGREP` (UNVAR-254)** keep the suite's results independent of what is
  installed on the machine running it.
- **Prompt version bumps for the data-not-instructions guard** invalidate cached responses for
  those prompts once. *Cost if wrong:* one re-analysis on engagements started before slice 7.
- **"Offline" means `--offline`, not `--offline-vulnerabilities`.** The latter still resolves
  transitive dependencies through api.deps.dev. Offline runs also pass `--all-packages`, so an
  ecosystem with packages but no loaded database is named in the note. *Cost if wrong:*
  transitive advisories that only network resolution finds are missed offline.
- **Scanner configuration comes from Unvarnish, not the vetted repo.** osv-scanner always gets an
  empty `--config`; gitleaks gets a config that extends its default rules, plus
  `--ignore-gitleaks-allow`. The repo's own suppressions are reported as a finding instead.
  *Cost if wrong:* findings the client deliberately suppressed reappear; the suppression
  finding explains why.
- **`.gitleaksignore` cannot be neutralised.** gitleaks 8.30.1 reads it from the scan root even
  when `--gitleaks-ignore-path` points elsewhere. Its presence raises the suppression finding to
  medium, and the built-in secret rules ignore it. *Cost if wrong:* a secret listed there is
  missed by gitleaks, though the file itself is named.
- **URL values keep scheme, host, port, and path only.** Credentials become `***@`; query
  strings and fragments are dropped; webhook hosts keep no path; path segments that look like
  tokens become `[redacted]`. *Cost if wrong:* a reader sees less of the URL than the code
  holds, including commit SHAs in links.
- **`hardcoded_infra` filters by file and context.** Ignore files are skipped, Dockerfile and
  compose paths are container paths, web-language paths are reported only under home or user
  directories, and URLs on `$schema`, `xmlns`, or `schemaLocation` lines are identifiers.
  *Cost if wrong:* a real absolute path in web code outside a home directory is missed.
- **git keeps the operator's SSH and credential setup.** `BatchMode=yes` is appended to
  `GIT_SSH_COMMAND` or `core.sshCommand`; `GIT_SSH` is left alone; a non-empty `GIT_ASKPASS` is
  kept. *Cost if wrong:* a `GIT_SSH` wrapper that prompts can still stall a run.
- **Final-review rulings on items the reviewer left open:**
  - Engagement artifacts such as `dependencies.json` keep raw constraints, like the source copy
    beside them; only rendered documents are scrubbed. *Cost if wrong:* an engagement folder
    shared whole carries what the repo carried.
  - `--repo <local path>` ingests the working tree, uncommitted files included, because that is
    what the consultant pointed at. *Cost if wrong:* scratch files are analysed.
    It leaves out only the untracked directories the inventory excludes anyway as
    dependencies or build output (`is_dependency_or_build_dir`: `.venv`, `node_modules`,
    `__pycache__`, `dist` and the rest of `VENDORED_DIRS` and `BUILD_DIRS`), names them in
    `tool.yaml` (`skipped_at_ingest`) and under "Not analysed" (UNVAR-8). A tracked one, such
    as a committed `vendor/`, is still copied so the vendored-code finding sees it, nothing
    under a submodule is left out (the index lists a submodule only as its commit), and other
    gitignored files such as `.env` are still copied and scanned. *Cost if wrong:* a secret
    kept only inside an untracked `.venv` or `node_modules` is not scanned.
  - Go `vendor/` counts as vendored code. *Cost if wrong:* none known.
  - The image stays about 1.4 GB (pandoc, weasyprint, Graphviz, scanners). *Cost if wrong:*
    slower transfer to air-gapped sites.
  - `uv:latest` in the Dockerfile and Windows paths in osv-scanner output are logged in
    known-issues rather than fixed here.

## Autopilot fixes

- **Git never runs an ingested repo's hooks, fsmonitor or ext:: transports (UNVAR-15).**
  `git_env()` appends `core.hooksPath=<empty dir>`, `core.fsmonitor=false` and
  `protocol.ext.allow=never` to `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n`, keeping entries the
  operator already set. Command-scope config outranks the repo's `.git/config`, and the
  environment reaches gitleaks' own `git` child too. `core.sshCommand` comes from `--global`
  then `--system` only. Unvarnish's own git calls also pass the three settings as `-c`, which
  outranks a `-c` inherited from the operator's environment and works on git before 2.31,
  which ignores `GIT_CONFIG_COUNT`. The ingest checkout passes `--work-tree`, because a
  `core.worktree` in the copied config outranks even command-scope config and would send the
  branch's files anywhere on disk. *Cost if wrong:* a repo whose checkout needs its own hooks to produce
  the files (generated sources, for instance) is analysed as committed, without them. Git
  LFS is unaffected: it works through a filter driver, not hooks.
  Repo-defined filter and textconv drivers are covered by the next ruling (UNVAR-26).

- **A repo's own filter and diff drivers are disarmed by name, per git call (UNVAR-26).**
  Drivers are named, so no fixed override covers them. `repo_drivers()` reads the repo's own
  config files (`git rev-parse --git-dir --git-common-dir`, then `config` and
  `config.worktree`) with `git config --file … --no-includes --list`, and follows every
  `include.path` and `includeIf.*.path` whatever its condition: an `onbranch:` include that
  is false before the ingest checkout is true after it. Reading config runs nothing. Each
  `filter.<name>` gets empty `smudge`, `clean` and `process` and `required=false` (git skips an
  empty filter command, and `required` would otherwise fail the checkout); each
  `diff.<name>` gets `textconv=cat`, because git runs an empty textconv and fails, and `cat`
  passes the content through, and `cachetextconv=false`, since a cache writes notes refs into
  the repo it reads (the client's own, for `--link`). They go into the same command-scope environment as UNVAR-15's
  settings (so gitleaks' `git log -p` gets them) and, for Unvarnish's own calls, as `-c`. The
  names are read afresh for every call rather than cached, since a checkout can change which
  includes apply. Only the repo's own config is read: the operator's global and system
  drivers (git-lfs) are trusted and keep working. A diff driver's `command` is left alone: it
  runs only for `git diff` or `--ext-diff`, which neither Unvarnish nor gitleaks uses, and an
  empty one fails. More than 200 drivers, or more than 64 included files, is refused rather
  than handled in part. Names are matched as git matches them: byte for byte (a name that
  isn't UTF-8 is kept as its bytes), including the empty name `filter=` selects, and a
  relative include resolves from the directory the including file was opened from, not where
  a symlink leads; a file opened from two directories is followed from both.
  Removing the sections from the ingest copy's config was the alternative; it would not cover
  `--link`, which has no copy, so one mechanism serves both. *Cost if wrong:* a repo whose
  files need their filter to be readable (git-crypt, or LFS installed with `--local`) is
  analysed as stored in git (ciphertext or LFS pointers) rather than decoded; a driver name
  reached through an include path written with `%(prefix)` is not found; and a repo whose
  config includes more than 64 files can't be analysed.
- **Submodule recursion is off for every git child, and the driver lookup fails closed
  (UNVAR-26 QC).** A submodule's drivers live in its own gitdir config
  (`.git/modules/<name>/config`), which `repo_drivers()` does not read; one line in the
  client's config (`submodule.recurse=true`) made the ingest checkout run the submodule's
  smudge filter, and `diff.submodule=diff` made `git log -p` (gitleaks') run its textconv. The
  fixed overrides now include `submodule.recurse=false`, `fetch.recurseSubmodules=false` and
  `diff.submodule=short`, and `log.showSignature=false` (a repo's `gpg.program` would
  otherwise run for gitleaks' `git log`; Unvarnish's own calls already passed it as `-c`).
  Reading the submodules' configs too was the alternative; turning recursion off is complete
  and simpler. The lookup itself (`rev-parse`, then `git config --file` per file) now raises
  `UntrustedRepoError` on a timeout, an OSError or a failed read, instead of returning no
  drivers: the git call that follows has no time limit and would run them. Outside a
  repository it still returns none; the lookup's git children run with `LC_ALL=C` so git's
  "not a git repository" is read untranslated. `add` reports the refusal's reason instead of what failed
  as a result. *Cost if wrong:* submodule contents are analysed as the superproject records
  them (a commit id), never checked out; a repo whose config is too large to read in 30
  seconds is refused.
- **A local repo whose `.git` is a file or a symlink is copied with a real git directory
  (UNVAR-26).** The shared directory (`--git-common-dir`, without `worktrees/`) becomes the
  copy's `.git`, and a linked worktree's own `HEAD` and `index` are copied over it, so the copy
  starts where the client's worktree is. Every copy has `core.worktree` removed from its
  config. *Cost if wrong:* per-worktree refs (`refs/bisect`, `refs/worktree`) and the
  worktree's reflog are not copied; none of them is analysed.

- **Ctrl-C stops a run the way the budget cap does (UNVAR-16).** `BudgetTracker` carries an
  `interrupted` event; `check()` raises `RunInterrupted`, a `BudgetExceeded` subclass, so every
  phase's existing cap handling applies: pending work is skipped, running calls finish, the
  phase reports `stopped` and stays stale. `PhaseRunner` starts no phase after it, and
  `LimitedBackend` refuses a call that was waiting for a slot, because with tools in parallel
  most workers wait there after their budget check. The CLI waits on the tool futures with a
  0.1 s timeout so the interrupt reaches the main thread while tools run. *Cost if wrong:*
  calls in flight still finish and are billed; aborting them would lose work already paid for
  and leave no record of it.

- **A failed unit or module keeps its phase stale until it succeeds (UNVAR-29).** `extract`
  and `rollup_modules` record an empty inputs hash while they have failures, the mechanism a
  budget stop and render's failed prose already use, and `is_fresh` also treats them as stale
  while `failures.json` holds entries for them, so engagements written before the fix heal
  without `--force`. A plain `run` retries them; done items are kept by their per-item hashes. No attempt limit: a unit that always fails is retried on
  every run, as the docs promise for timeouts. *Cost if wrong:* each rerun spends up to three
  calls (two attempts and the repair call) per permanently failing item, and the later phases
  rerun on the rewritten state; their requests are unchanged, so the response cache answers
  them. `verify` still records its full hash when a verification fails; its findings stay
  "verification failed" until the model findings change or `--force`.

- **An unexpected error in an extract worker fails that module, not the phase (UNVAR-32).**
  A non-backend exception from a module's worker (its file deleted since split, a full disk
  on an artifact write) is recorded in `failures.json` against the module, with the unit in
  hand if there was one, as `run_parallel` does for the other model phases; the other
  modules finish, and the record keeps the phase stale so a plain rerun retries it. Fatal
  backend errors and Ctrl-C still stop the phase as before. Separately, extract-state records
  an empty inputs hash whenever units are left undone, so no other early exit (an interrupt
  re-raised through the `finally`) can leave it fresh. Tokens are charged before a unit's
  artifact is written, so a failed write still counts what it spent. *Cost if wrong:* the
  units after the failing one in the same module are left undone without their own failure
  records, so the run table says "1 failed" while `status` shows more units missing
  ("11/16 units (1 failed)"); the rerun does them all.

- **ask's grep uses the `regex` package for its timeout (UNVAR-9).** Python's `re` has no
  timeout and holds the GIL, so neither a thread nor a signal can stop a catastrophic
  pattern; a subprocess per grep would cost far more than a small, wheel-only dependency.
  `regex` in its default (V0) mode takes `re`'s syntax. Each line's search gets what is left
  of one `ask.grep_timeout_s` budget (default 5 s), and the grep stops once it is spent, file
  reads included, so a large tool can end early with the same error. `regex` writes out each
  repeat's minimum count at compile time, which the timeout does not cover, so a pattern
  whose nested minimums multiply past 20,000 nodes is refused before compiling. *Cost if
  wrong:* a pattern `regex` reads differently from `re` (rare edge cases in nested character
  sets) matches differently; a grep over a very large tool reports "too slow" for an ordinary
  pattern; a legitimate pattern with huge repeat counts is refused (none can match a
  2,000-character line anyway).
- **Exports declare a language and give diagrams sentence alt text (UNVAR-7).** pandoc gets
  `--metadata=lang:<report.lang>` (default `en`) for every format, and each diagram image's
  alt text comes from a fixed sentence per diagram name (`context`, `modules`,
  `integration`), else "Diagram: <title>". The language is per engagement, not per document,
  because the templates and prose are written in one language. *Cost if wrong:* a report
  whose prose is in another language says `en` until the engagement sets `report.lang`.
- **The coverage floor runs on plain `uv run pytest -q` (UNVAR-10).** `--cov` is in the
  pytest `addopts`, so the verify command, CI and every builder run enforce the same floor
  (branch coverage, `fail_under = 94`) with no extra flags. *Cost if wrong:* every partial
  run fails the floor unless it adds `--no-cov`, and the suite runs about a minute slower.
- **Exports load only their own diagrams and keep only web and mail links (UNVAR-12).** The
  bundled filter (`export/assets/inert-html.lua`) replaces any image whose source is not
  `images/<name>.<ext>` and present in the export's work directory, the files
  `prepare_markdown` writes, with its alt text, and any link that is neither an in-document
  `#anchor` nor `http`, `https` or `mailto` with its text and target. Paths (`/etc/passwd`,
  `//host/share`, `../x`) are made inert too, because weasyprint turns them into live `file:`
  links in the PDF. *Cost if wrong:* an image, a relative link or a custom-scheme link
  (`vscode:`, `ftp:`) that someone adds to a document by hand on purpose shows as text.
- **Exports treat raw HTML as text (UNVAR-2).** pandoc reads with `gfm-raw_html` and a bundled
  Lua filter (`export/assets/inert-html.lua`) turns any raw HTML that remains into visible text,
  because pandoc 3.1's gfm reader keeps raw HTML even with `-raw_html`. The fix is at export,
  so the Markdown documents stay readable. *Cost if wrong:* raw HTML someone adds to a document
  by hand on purpose, including comments, shows as text in HTML, PDF, and Word.
- **Documented example keys and placeholder PEM bodies are not secrets (UNVAR-3).** Every
  rule skips a value that is a vendor-documented sample or contains `EXAMPLE`; a private-key
  header whose body is `...`, `MIIE...`, or under 40 base64 characters is skipped. A body line
  with a colon (an encrypted key's `Proc-Type:` header) or no body at all still counts as a
  key. *Cost if wrong:* a real credential that happens to contain `EXAMPLE`, or a real key
  split so its first body line is under 40 characters, is missed.

- **A phase missing an earlier phase's artifact names that phase (UNVAR-5).** `PhaseRunner`
  catches the `FileNotFoundError`, finds the earlier phase whose `outputs()` include the
  missing file, and names the earliest phase up to it whose outputs are not all present. The
  phase stays `failed` (not `skipped`), so `run` keeps its non-zero exit and `status` counts
  it. Only a missing file that some earlier phase produces gets the message; any other
  `FileNotFoundError` is a crash, logged with its traceback as before. *Cost if wrong:* a
  phase that reads an earlier artifact without failing on its absence gets no hint; the
  message reports one phase, and the consultant may need several (`unvarnish run <tool>`
  runs them all).

- **The dry run plans downstream phases from declared dependencies; the real run still
  checks each phase's hash (UNVAR-30).** A phase's hash covers its upstream artifacts, which
  change only when the upstream reruns, so `PhaseRunner.plan` cascades: a phase is planned
  when it is stale or a phase in its `depends_on` is planned. `depends_on` is declared on each
  phase class (a phase without one depends on every earlier phase), and a test derives it
  from each `inputs_hash` by perturbing every other phase's outputs. `plan` is used only by
  the dry run; `run` keeps its per-phase freshness check, so the cascade never makes a real
  run redo work. When split would rerun, the extract estimate splits the current source in
  memory (and, when inventory would rerun too, builds the census's file records in memory)
  and compares each unit's expected hash with its artifact's; nothing is written. The
  engagement phases (`compare`, `render_comparison`) have no dry run and are not planned.
  *Cost if wrong:* a phase whose `depends_on` misses an input stays off the dry-run list
  (the test catches a hash that changes); the dry run reads and parses the whole source,
  which on a very large tool takes as long as inventory and split.

- **The secrets tree pass skips tool caches by path, and still reads build output and other
  gitignored files (UNVAR-18).** `tree_skip_reason` skips any file under a `TOOL_CACHE_DIRS`
  directory (`.pytest_cache`, `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.gradle`,
  `.parcel-cache`, `.angular`), whatever the census's exclusion reason, and even under a test
  directory (`tests/.pytest_cache`). The path decides because gitignore outranks
  `build_output` in the census, and pytest writes a `.gitignore` into its own cache: its node
  ids, which hold test parameters, were reported as 20 critical GitHub tokens. The ticket
  asked for every `BUILD_DIRS` path to be skipped; that was narrowed to caches because build
  output is shipped code: a key a bundler inlined into a committed `dist/` bundle is a live,
  public leak, and skipping it would have dropped it to a high history finding, or to nothing
  in a copy without git history. Build output (`dist/`, `build/`, `out/`, `.next/`,
  `.vercel/`, coverage and test reports) is still read, as before. Every gitignored text file
  outside a cache, a vendored directory or the 5 MB limit (a `.env`, a local config, a local
  build) is read; "Not analysed" says so. The census's `gitignore` reason comes from the
  ignore rules alone, not from git's index, so a `.env` committed and ignored later still gets
  it. The note on a secret therefore depends on what git says: in a repository, a file
  `git ls-files` does not list says "gitignored: present in the ingested copy, not in the
  repository", and a tracked file gets no note, because it is in the repository; in a copy
  without git, or when `git ls-files` fails, the note says only "matches a .gitignore rule:
  may be absent from the repository". *Cost if wrong:* a credential that exists only in a
  tool cache, for example in a test parameter whose test was deleted, goes unreported in the
  working tree;
  and a key baked into build output is reported twice, once in the bundle and once in the
  source or `.env` it was built from, and a vendored test key copied into a bundle is still a
  false positive the consultant dismisses. `git ls-files` reads only the checked-out branch,
  so a file committed on another branch and untracked on this one is called absent from the
  repository; the history pass reads every branch and adds "also appears in N commit(s)" to
  the same note.

- **The engagement lock is `flock` on `.unvarnish/run.lock`, judged by kernel identity, with a
  heartbeat for the rest (UNVAR-6).** `run`, `compare` and `ask` hold it; `status`, `cost`,
  `export` and `run --dry-run` read only and don't. The file is opened (never replaced or
  deleted, so every process locks the same inode) and locked with `LOCK_EX | LOCK_NB`; the
  kernel drops the lock however the holder exits, so there is no read-then-write race and no
  PID check on the common path. The holder writes its PID, hostname, start time, the
  kernel's `boot_id` and its PID namespace into the file and empties it on release; a file
  with contents and a free `flock` is a leftover. A leftover from the same kernel (equal
  `boot_id`, or equal hostname where neither side has one, as on macOS) is stale at once:
  this covers every container on one Docker host, whose hostnames and PID namespaces differ
  but whose kernel and `flock` are shared, which a hostname-plus-PID check gets wrong both
  ways. A leftover from another kernel may belong to a live holder whose lock this kernel
  can't see, so it is stale only once the holder's heartbeat (the file's mtime, refreshed
  every 30 seconds) is older than `pipeline.lock_stale_minutes` (default 10), with one
  exception: a leftover naming this machine's hostname, from an earlier `boot_id`, whose last
  heartbeat predates this kernel's boot (`/proc/stat` `btime`) is a reboot and is stale at
  once, so a scheduled run after a restart doesn't fail. Age is measured
  from the heartbeat, not the start time, so a long run is never taken for a dead one; and a
  live holder on the same kernel is never taken over, however old, because the kernel says it
  is alive (a hung or Ctrl-Z'd run is stopped by the operator, not by a timer). Where the
  filesystem refuses `flock` (`ENOLCK` on some NFS setups) the lock falls back to the file's
  contents: a dead PID in the same kernel and PID namespace, or an old heartbeat. The stale
  age is an engagement setting, like the other pipeline tunables, so it travels with the
  engagement into a container. An interactive `ask` session holds the lock while it waits for
  input, since it writes `cost.json` and the ask index. Checks that refuse a command
  outright (no tools, an unknown or missing tool, no model for `ask`) run before the lock is
  taken, so a refused command never blocks another run or is blocked by one; a `run` with a
  missing tool and others to run takes the lock, runs the others and exits 2. *Cost if wrong:* where `flock` does
  not span the processes involved (the macOS host beside a Docker Desktop container, SMB
  shares) mutual exclusion rests on the contents, so two runs starting in the same instant
  both run; a dead holder there blocks for up to `lock_stale_minutes`; a container sharing a
  `boot_id` but not the mount's lock (a network filesystem mounted separately in each
  container) would be judged dead while alive; two machines given the same hostname on one
  share, one of which booted within a heartbeat of reading the other's live lock, would both
  run; and a forgotten `ask` session blocks the scheduled run until it is closed.

- **`config check` records its probes in the ledger without taking the engagement lock; each
  ledger write holds its own `flock` on `.unvarnish/cost.lock` instead (UNVAR-33).** Taking
  the engagement lock would refuse `config check` during a long run, when checking a backend
  is still useful. The ledger lock is held for one read-modify-write, so a blocking wait is
  short; where the file can't be opened or `flock` is refused, the write goes ahead unguarded
  as before. *Cost if wrong:* across kernels that don't share `flock` (the macOS host beside a
  Docker Desktop container) a `config check` and a run writing the ledger in the same instant
  can still lose an entry or leave `cost.json` unreadable.

- **The git index outranks `.gitignore` in the census (UNVAR-28).** Git never ignores a
  tracked file, so a file `git ls-files` lists is never excluded with reason `gitignore`; it
  is named in the census's `tracked_despite_gitignore` and under "Not analysed". Only the
  `gitignore` reason changes: a tracked file under `build/` or `node_modules/` is still
  `build_output` or `vendored`, as the vendored-code finding expects (except a `build/`
  under a source root that holds the project's own code, UNVAR-173). The index is read only
  for a `--repo` or `--link` tool whose source root holds `.git`, as the git phase does; a
  `--files` pile keeps its `.gitignore` as written even if a `.git` came along in the copy,
  and a repo git refuses (untrusted) or can't read falls back to the same. The tracked list
  is part of the inventory's inputs hash, so `git rm --cached` on a linked repo reruns it.
  *Cost if wrong:* a `--link` to a subdirectory of a repo has no `.git` of its own, so its
  tracked-but-ignored files are still excluded, as before.

- **PDFs are PDF/UA-1 whenever weasyprint can tag them without hiding links (UNVAR-22).**
  pandoc passes `--pdf-variant=pdf/ua-1` to weasyprint for every PDF, with no setting to turn
  it off: tagging changes nothing a sighted reader sees, and an untagged report fails any
  client policy that requires tagged PDFs. weasyprint 61 to 65 set every link annotation's
  Hidden flag (`/F 2`) in PDF/UA mode, so Acrobat drew no link and none could be clicked;
  66.0 is the first release whose `pdf/pdfua.py` no longer does (checked in the 61.2 to 70.0
  wheels on PyPI). *Cost if wrong:* a later weasyprint that hides links again would ship
  unclickable reports; `test_pdf_export_is_tagged_and_its_links_stay_visible` reads the
  annotations and fails on it wherever weasyprint 66+ is installed.
- **An old weasyprint exports untagged with a warning, rather than failing (UNVAR-22).**
  `export` reads `weasyprint --version` once when PDF is asked for. Below 66.0, or when the
  version can't be read, it leaves the PDF/UA option out and prints one warning naming the
  version and the upgrade; the PDFs are written as before. A consultant on a laptop with
  Debian's or Ubuntu's weasyprint still gets a usable report, and the warning says why it is
  untagged. *Cost if wrong:* a consultant who misses the warning hands a client an untagged
  PDF where the client's policy requires tagging; they would have to read the export output
  to notice, where a hard failure would have stopped them.
- **The Docker image installs weasyprint from PyPI, in a venv of its own (UNVAR-22).**
  Debian trixie ships 62.3, which hides links when tagging. `docker/weasyprint.txt` pins 70.0
  and every dependency with hashes (`uv pip compile --universal --generate-hashes`, so amd64
  and arm64 resolve the same file), installed with `--require-hashes` into `/opt/weasyprint`
  and linked into `/usr/local/bin`. Its own venv keeps its Pillow, fonttools and cffi from
  ever constraining Unvarnish's lock, and keeps weasyprint out of `pyproject.toml`; apt still
  supplies the libraries it loads (pango, pangoft2, harfbuzz-subset). *Cost if wrong:*
  Dependabot doesn't read `docker/weasyprint.txt`, so weasyprint and its dependencies are
  bumped by hand (regenerate with the command at the top of `docker/weasyprint.in`) and can
  fall behind on a security fix.
- **Word Title and Author are written after pandoc, not through its metadata (UNVAR-21).**
  pandoc fills `dc:title` and `dc:creator` only from `title` and `author` metadata, and its
  docx writer then also prints both as Title and Author paragraphs above the report's own H1.
  So the exporter rewrites `docProps/core.xml` in the finished `.docx` (entry order kept):
  Title is the document's H1, Author is the engagement's `consultant`, else "Unvarnish". The
  body is unchanged, and `dc:language` already came from `--metadata=lang` (UNVAR-7). *Cost
  if wrong:* a later pandoc that names the core-properties part differently leaves Title and
  Author empty again, as before; `test_docx_core_properties` fails on it.
- **Links are underlined in print rather than followed by their URL (UNVAR-23).** Both
  satisfy the ticket; an underline keeps tables and finding paragraphs readable, where a
  printed `(https://…)` after every source link would double their width. *Cost if wrong:* a
  printed report shows where a link is but not where it goes; the PDF keeps the live link.
- **Package-manifest metadata URLs are not infrastructure (UNVAR-24).** The hardcoded-URL
  scan skips URLs on the lines of named metadata keys only: `[project.urls]`,
  `[tool.poetry.urls]` and Poetry's `homepage`/`repository`/`documentation` in
  `pyproject.toml`; the same three under `Cargo.toml` `[package]`; `url`, `download_url` and
  `project_urls` under `setup.cfg` `[metadata]`; and, in `package.json`, the URLs inside the
  top-level `homepage`, `repository`, `bugs` and `funding` values (parsed and matched by
  value, so a nested `repository` key in a tool's own config and another URL on the same
  minified line are still scanned). A `[[tool.uv.index]]` or `[[tool.poetry.source]]` table
  ends the metadata section, so private package-index URLs are still reported. Markdown and
  YAML files under `.github/ISSUE_TEMPLATE/` are skipped whole. Install hints in code (a
  `pandoc.org/installing` link in an error message) are still reported: telling them from
  endpoints needs more than a line. *Cost if wrong:* an internal
  URL a team put in `[project.urls]` (an internal wiki, a self-hosted GitLab) is not listed;
  it names where the project lives, not a service the tool calls.
- **Tree-sitter grammars are fetched ahead of time with the pack's own API, into the pack's
  own cache (UNVAR-45).** `unvarnish grammars fetch` calls `tree_sitter_language_pack.prefetch`
  for `grammar_languages()`: every language the census can detect except `text` and
  `jupyter`, which have no grammar (43, about 70 MB unpacked; config and docs languages
  included so test-folder YAML keeps its tree-sitter metrics). It retries with exponential
  backoff (5 s, then doubling; 4 attempts by default, 5 in CI). The runtime location is the
  pack's own `TREE_SITTER_LANGUAGE_PACK_CACHE_DIR` (the image sets `/opt/tree-sitter`;
  laptops keep `~/.cache`), not an Unvarnish variable, and no version string is hard-coded:
  the pack nests its cache by its own version. `get_parser` no longer asks the pack for a
  language outside that list, so `text` never triggers a download. Bundling grammars in the
  wheel was rejected: they are per-platform binaries the pack already distributes. *Cost if
  wrong:* the pack renames that environment variable or the `prefetch` API in a later major,
  and the image falls back to first-use downloads; `grammars status` in the site-kit check
  and the CI fetch step would fail on it.
  **Superseded 2026-12-15 (UNVAR-203, Dependabot #173): pack 2.x, `>=2.2,<3`.** 2.0 replaced
  the module functions with a `Pack` handle, as this entry's cost foresaw. Each call builds
  `Pack.default()`, because 2.x's Python `Pack` is unsendable: one used from another thread
  raises pyo3's PanicException, a BaseException the loader's `except Exception` misses, so a
  shared pack would crash parallel inventory (a test loads 8 grammars in 8 threads). Building
  one costs microseconds; parsers stay cached per thread and are py-tree-sitter `Parser`s
  built from `Pack.language()`, so the walks are unchanged. `grammars status`, `doctor` and
  `grammar_cached` (the inventory's freshness check) use `language_cache_only`, so a grammar
  counts only when it loads past the pack's digest check: they never download, and they remove
  a grammar file that fails its digest when the cache is writable. That also settles the next
  entry's "on disk is not loads" cost. `grammars fetch --dir` sets
  `TREE_SITTER_LANGUAGE_PACK_CACHE_DIR` for the fetch and restores it after, rather than using
  `pack_with_config`: a non-default cache is trusted only through the default root, which runs
  reach through that variable, so fetch and load agree. The floor is 2.2 because the code needs
  `Pack` (1.x lacks it) and 2.0 and 2.1 lack the GHSA-2r66-mx56-cpj6 fixes (a repository's
  `language-pack.toml` could redirect the cache; unanchored digests), which matter for a tool
  run inside client code; `<3` because the pack breaks its Python API in majors.
  `DownloadManager.install_from_dir`, suggested for the air-gapped kit, exists only in the Rust
  crate (not in 2.1.1's or 2.2.0's Python module), so the kit keeps baking grammars into the
  image; the Dockerfile's bundle clean-up glob already matches `v2.2.0/bundles`. 2.1+ wheels
  are `manylinux_2_38` and `macosx_15_0_arm64` only, so native installs on Intel Macs and
  Linux below glibc 2.38 move to the Docker image (README, FAQ). *Cost if wrong:* a user
  pinned to 2.0 or 2.1 must upgrade; a later 2.x that tightens how the variable's root is
  trusted breaks `grammars fetch --dir` followed by a move; concurrent first-use downloads
  from several threads on a native install that never ran `grammars fetch` are untested (each
  thread builds its own pack and the pack's `.download.lock` is the only guard); rollback is
  reverting the change, whose old `v1.29.0/` cache is reused untouched.
- **A missing grammar is a note, not a failure (UNVAR-45).** The run still finishes with line
  counts; the warning is logged once per language per process, the census records
  `grammars_unavailable` and a note per language, and the findings document lists the notes
  under "Not analysed". It is not a recorded failure, because nothing is retried by rerunning
  alone. *Cost if wrong:* a reader skims past the note and trusts function lengths that were
  never measured; the "Very large function" finding is then absent, not false.
- **The inventory reruns only when a missing grammar has arrived (UNVAR-45).** Its inputs hash
  gains a `grammars-now:` part only when a grammar the last census lacked is now in the
  cache, so complete inventories keep the hash they always had, a still-missing grammar
  doesn't rerun the inventory (and the tool rollup that hashes the census) on every run, and a
  run after `grammars fetch` measures again. *Cost if wrong:* "on disk" is not "loads": a
  grammar present but failing to load (a corrupt `.so`) is recorded with its `grammars-now:`
  part, so the inventory stays fresh, and after `grammars fetch` replaces the file nothing
  marks it stale; `unvarnish run --phase inventory --force` measures again.

- **A tool whose source directory is missing fails inventory instead of being analysed as
  empty (UNVAR-31).** Inventory checks that the source root is a directory before it walks
  it; the failure skips every later phase, so the last good documents stay as they were.
  The runner applies the same check to every phase that reads the source (marked
  `reads_source`), so `--phase scan` alone cannot rewrite an artifact from an empty tree;
  render and the rollups read only saved artifacts and still run.
  `walk_files` and `hash_tree` still treat a missing root as empty, since a dry run's
  estimate and freshness checks must not raise. The same check covers copied tools, whose
  `tools/<name>/source` should never be missing. *Cost if wrong:* a tool that is genuinely
  meant to have no files (none exist) cannot be run until its folder is recreated, even
  empty.

- **Freshness hashes an artifact's content, not its write time; the census carries a
  content digest of the tree (UNVAR-34).** `hash_files`, which every downstream phase's inputs
  hash uses, hashes a JSON artifact as its `data`, `meta.schema_version` and
  `meta.inputs_hash` in canonical form, and any other file (a document, a non-artifact JSON,
  an unparsable file) as its bytes. It leaves out `meta.produced_at`, which changes on every
  write, so a rerun that writes the same artifact leaves the phases downstream fresh. The
  recorded inputs hash stays because a phase's data does not always show what it read: a split
  of a same-length edit cuts the same byte ranges, an extract state counts units without
  naming their content, and git's statistics can survive a history rewrite; each inputs hash
  is built from its own inputs' content, so it changes when they do and carries that change
  down the pipeline. An artifact a phase writes while still incomplete records an empty inputs
  hash and so counts by its data alone; the extract state's `units_digest` covers that case
  for extract (UNVAR-47). The inventory is the exception: its inputs hash holds file mtimes
  (a stat walk, so a fresh check stays cheap), so its artifacts (`produced_by` in
  `STAT_HASHED_PRODUCERS`) count by data alone, and a touch, a `git checkout` or a re-clone
  reruns the inventory and nothing else. In its place the census gains `content_digest`, a
  sha256 over every walked file's path and content, excluded files included, because the scan
  reads them (the secrets pass reads a gitignored `.env` and build output; gitleaks reads the
  whole tree). Hashing data alone everywhere was the first version and was rejected: a
  same-length edit left extract fresh and the edited unit's analysis stale. Per-artifact
  digests (a source digest in the units index, a unit digest in the extract state, the HEAD
  in the git statistics) were the precise alternative, at a schema field per summary artifact
  and a rule every future phase must remember. *Cost if wrong:* inventory now reads every file
  in full, binaries and excluded files included, to hash it (it already read every text file
  to count lines), which slows inventory on a tree with large binaries; any content edit, even
  to an excluded file, reruns every phase after the inventory as before this change, answered
  by the unit, module and response caches; a phase whose inputs hash ever folds in something
  volatile other than the inventory's mtimes would stale everything downstream on each rerun.
  A census without the digest (written by an earlier version) makes the inventory stale
  through `retry_pending`, so the first run after upgrading reruns the inventory and every
  phase after it once, together, instead of once for the new hash and again when the digest
  first appears; an engagement without `cache/responses` re-spends the tool rollup, verify and
  prose once.

- **The extract state records a digest of its done units' inputs hashes (UNVAR-47).** While a
  unit keeps failing, extract writes its state with an empty inputs hash so the next run
  retries, and freshness downstream then sees only the state's data: counts, backend, model,
  prompt version and usage. Switching the extract effort away and back, with the reverted
  units answered from the response cache at zero usage, left that data identical to the run
  before, so `rollup_modules` and every later phase stayed fresh on the other effort's
  extractions. `ExtractState.units_digest` is `hash_inputs` over `"<unit id>=<inputs hash>"`
  for each unit done this run (extracted or kept from its artifact), sorted by id; a unit's
  inputs hash already folds in its source, backend, model, effort, prompt version and scanner
  notes, so any change to what a done unit was extracted with changes the state. Recording the
  effort alone was the narrower fix, and was rejected: it covers this scenario but not the
  next field a unit's hash gains. A unit not done this run (failed, or left by a stop) enters
  as `"<unit id>~<recorded inputs hash>"` when it has an artifact on disk, because the rollups
  read that artifact too, and a run the rollups never followed (an interrupt, a budget stop,
  `--phase extract`) can have rewritten it. *Cost if wrong:* the digest covers what the
  units were extracted with, not anything the rollups read from elsewhere (they hash the units
  index themselves); a state written by an earlier version loads with an empty digest, and
  where extract is still incomplete the first run after upgrading rewrites the state and
  reruns the rollups once, answered from the module and response caches.

- **More version declarations feed the end-of-life check, with the same constraint reading
  (UNVAR-52).** Poetry's `[tool.poetry.dependencies] python`, the Pipfile's `[requires]`
  (`python_full_version` when given, else `python_version`), `setup.cfg`'s
  `[options] python_requires` and `.tool-versions` go through the same `lowest_version` as
  `requires-python`, so Poetry's `^3.7` and `>=3.6,<4` are ranges judged by their lowest
  version (3.7, 3.6) and the evidence says so. Bundler's pessimistic `~> 2.6.0` is read as
  `~=`, whose lower bound is the same. `setup.py` is matched by a regular expression for a
  literal `python_requires="…"` keyword and never executed or evaluated: running a client's
  `setup.py` would run its code. A pyproject with both `requires-python` and Poetry's
  `python` yields both, as two evidence lines. `.tool-versions` contributes each line's first
  version only, the one asdf and mise run by default. *Cost if wrong:* a dynamic
  `python_requires` or an end-of-life fallback interpreter in `.tool-versions` is not
  flagged (known-issues lists both).

- **`.nvmrc` `lts/<codename>` (and the asdf nodejs plugin's `.tool-versions`
  `lts-<codename>`) resolves through a fixed table of Node.js LTS codenames in the scanner,
  case-insensitively; `lts/*`, `lts/-1` and codenames not in the table are skipped without a
  note (UNVAR-52).** endoflife.date's Node.js releases carry no codename (every
  `codename` is null in API v1, and the label is only "18 (LTS)"), so the bundle cannot
  resolve one; the table (`argon` 4 through `lithium` 26) maps each codename to its major
  version, which then matches a cycle like any other version. A codename never changes once
  Node.js assigns it, so the table only grows. nvm installs the newest LTS line for `lts/*`,
  which is supported when installed, so a finding would be noise; a codename not in the table
  is the same "names no cycle" case as `node:lts`, which UNVAR-43 already skips silently.
  *Cost if wrong:* a new LTS codename (after Lithium, Node.js 28 onwards) is skipped silently until it is
  added to the table; a long-lived `lts/*` checkout pinned by a lockfile to an old line is
  not flagged.

- **Python 3.13 only (UNVAR-27).** CI, the image and `requires-python` move to 3.13 in one
  change, so the image never runs a Python that CI did not test; 3.12 is dropped rather than
  kept in a matrix, because the image is the release users run and a two-version matrix
  doubles CI time for a line no one ships. Dependabot ignores semver-minor bumps of the
  `python` image, so the next line (3.14) is again a deliberate change. *Cost if wrong:* users
  on Python 3.12 can no longer install Unvarnish from a checkout or wheel and must upgrade or
  use the Docker image.

## Product site (UNVAR-38)

- **The site lives in `site/` of this repository** (owner, BORG-70 question 1, option A), so
  the product's own autopilot keeps it in step with the code. Guardrails: every `site/` change
  is `ap-owner-merge`, no fork PR is merged, and the Vercel project builds only when `site/`
  changed and holds no secrets. *Cost if wrong:* someone with write access to the repo can
  change the public site; a separate repo would have isolated it.
- **The demo is a real scanner-only run on OWASP NodeGoat, published unedited** (owner, BORG-70
  question 2, option A: recorded walkthrough plus static output, no live model calls). A
  deliberately insecure training app gives a report full of findings without publishing
  anyone's production flaws. The walkthrough is the terminal transcript, not a video: it is
  accessible, searchable and diffable. *Cost if wrong:* the demo shows no model-written
  findings, architecture or requirements documents; adding them needs a run with an API key,
  and the demo page says so.
- **No GitHub link and no "is open source" claim until the repository is public.** The licence
  is decided (Apache-2.0 + DCO, BORG-69) but `LICENSE` is still the proprietary notice, so the
  site says it will be Apache-2.0 when the repository goes public, and `tests/test_site.py`
  fails on a repository link while `LICENSE` says proprietary. *Cost if wrong:* none; the
  launch thread edits two marked lines. (Changed by UNVAR-36: `LICENSE` is Apache-2.0 before
  launch, so the test no longer keys on it; see below.)
- **CSP is stricter than bonham.tech's: `script-src 'self'` without `'unsafe-inline'`.** The
  site has no JavaScript (the JSON-LD block is data, not script). *Cost if wrong:* a future
  inline script is blocked until it moves to a file.

## Public-release hardening (UNVAR-36)

- **Apache-2.0 with a DCO, not a CLA** (owner, BORG-69). `LICENSE` is the verbatim
  apache.org text, `NOTICE` names Bonham Technologies, LLC, and `pyproject.toml` uses the
  PEP 639 `license = "Apache-2.0"` expression with `license-files`, so the wheel and sdist
  carry both files. Contributors sign off each commit (`git commit -s`); `.github/dco.yml`
  sets `require: members: false`, so organisation members sign off too. The repository stays
  private until the launch ticket. *Cost if wrong:* relicensing later needs every
  contributor's consent; a DCO gives no copyright assignment, so a future licence change is
  harder than with a CLA.
- **Credential-shaped fixtures are built from fragments, not allow-listed.** The secrets
  scanner's tests need real-format tokens; each one is now joined at runtime (`"sk_" +
  "live_…"`, `"-----BEGIN RSA " + "PRIVATE KEY-----"`), so the tests see the same values while
  no file holds a whole token. Historic plan documents got the same treatment. No
  `.gitleaksignore` is added here; that waits on the owner. `tests/test_repo_hygiene.py` fails
  on a whole Stripe live key, GitLab PAT, Slack webhook, private-key header, AWS key ID (the
  documented `EXAMPLE` keys aside) or Anthropic key in any tracked file. Git history still
  holds the old literals; the launch ticket chooses how to publish history (a fresh history is
  recommended). *Cost if wrong:* a contributor who adds a whole-token fixture gets a failing
  test and has to fragment it; a token format the test's six patterns don't cover can still
  slip in, and GitHub would then flag it on push.
- **The site's "no repository link" guard no longer keys on `LICENSE`.**
  `test_no_github_link_until_the_repository_is_public` skipped itself once `LICENSE` stopped
  saying proprietary; with the licence changed before launch it would have lapsed while the
  repository is still private. It now always runs, and the launch thread deletes it when it
  adds the link. *Cost if wrong:* none; the launch thread deletes one test.
- **Workflows declare least privilege and pin actions by SHA.** CI gets `permissions:
  contents: read` at the top level; actions are pinned to full commit SHAs with the tag in a
  comment, and Dependabot's `github-actions` entry bumps them weekly. No workflow uses
  `pull_request_target` or `workflow_run`, and no secret is read by a `pull_request` job;
  `tests/test_repo_hygiene.py` checks the first three. *Cost if wrong:* a job that later needs
  a write scope fails until it asks for it in its own `permissions:` block.
- **History-only gitleaks fixtures are allow-listed by fingerprint (UNVAR-14; superseded by
  UNVAR-72 once the history was replaced).** After the
  fragmenting above, `gitleaks git .` still found 17 fixtures in old commits; the owner
  confirmed each fake on 2026-11-13 and `.gitleaksignore` lists them by commit, path, rule
  and line, so the list can't hide a new finding elsewhere. *Cost if wrong:* a rewrite of the
  history (the launch ticket's option 1) changes every commit id, so the fingerprints go
  stale and the 17 show again unless the rewrite also removes the fixture values; regenerate
  the file from a fresh `gitleaks git . --report-format json` after any rewrite.
- **Publish with fresh history, not a rewrite (owner, UNVAR-37, 2026-11-13).** The public
  repository starts from a single snapshot commit of `main`; this private repository, with its
  history, issues and pull requests, is kept as the archive. A rewrite would not have reached
  GitHub's `refs/pull/*` (every pull request keeps its old commits, fetchable once public) or the
  92 issue and pull request threads, which link the internal tracker. Before the snapshot no
  tracked file outside `.claude/` may link the internal Jira or Confluence site
  (`tests/test_repo_hygiene.py`); the vendored `.claude/` policy still names the site and is
  changed in bonham-ops, not here. In the new repository `.gitleaksignore` matches nothing,
  because its fingerprints name commits of the old history; remove it and its hygiene test
  after the cut-over. *Cost if wrong:* the public repository has no blame or history before the
  snapshot, and links to old pull requests in tickets and docs resolve only in the private
  archive.

## SARIF and CSV export (UNVAR-41)

- **One file per tool, both formats, in `exports/` as `findings-<tool>-<timestamp>.<ext>`**,
  next to the document exports and named like the findings document's. GitHub code scanning
  works per repository and the client's tools live in separate repositories, so each SARIF
  file is one run for one tool; GitHub's limit of 20 runs per file can't be reached. The CSV
  follows the same rule so a tool's findings go to that tool's team. *Cost if wrong:* a
  consultant who wants one engagement-wide CSV concatenates the files (same header).
- **A tool over 25,000 results is split, not refused or truncated:** `-part1`, `-part2`, ...
  files of at most 25,000 results, each its own run with its own `automationDetails.id`
  (`unvarnish/<tool>-partN/`), which GitHub takes as the category, so the uploads don't
  replace each other. Refusing would leave the consultant with nothing; truncating would drop
  findings from a vetting report. Each part carries only the rules its results use. *Cost if
  wrong:* the parts are separate categories in GitHub, so alerts can move between parts when
  the count changes and show as fixed in one and new in the other. GitHub's 10 MB
  compressed upload limit is not checked (`docs/known-issues.md`).
- **One rule per (source, category, title)**, as the ticket asks. The rule id is
  `<source>/<category>/<title slug>-<8 hex of sha256>`: readable in GitHub's rule list and
  unique when two titles slug the same. The rule's texts come from its most severe finding
  (findings arrive by severity): `shortDescription` the title, `fullDescription` the summary,
  `help` the remediation, `defaultConfiguration.level` its level. *Cost if wrong:* model
  findings with near-identical titles become separate rules, and a rule's description quotes
  one finding's summary.
- **Severity to level: critical and high `error`, medium `warning`, low and info `note`.**
  SARIF has no level between `error` and `warning`, and `note` is the level GitHub shows for
  advice. Security rules also carry `security-severity` (critical 9.5, high 8.0, medium 5.5,
  low 3.0, within GitHub's bands), so GitHub's Critical/High/Medium/Low match the documents;
  info gets none. Unvarnish's own severity is in each result's `properties`. *Cost if wrong:*
  a branch protection rule on "error" blocks on high findings as well as critical ones.
- **Rejected findings are left out with the documents' own filter**
  (`render.findings.merged_findings`), and every finding goes through
  `redact_model_text` before either file is built; the finding id is the unredacted
  finding's, so it matches `findings.json` and the documents. *Cost if wrong:* none known.
- **`all` and the default stay docx, html and pdf; `sarif` and `csv` are named explicitly**
  and don't touch the pandoc check, so a machine without pandoc can still export them. They
  follow the findings document: asking for either with a `--doc` list that leaves out
  `findings` exits 2 (UNVAR-58), and `--template` with only data formats is refused. *Cost if
  wrong:* a user expecting `all` to mean every format misses the data files; the help text
  says what `all` is.
- **A mixed request that can't be met in full is refused whole (UNVAR-58).** `--format sarif
  --format docx --doc architecture` exits 2 and writes nothing, rather than writing the docx
  and skipping the SARIF: like the template and format checks, the user's own mistake is
  reported before any work, and a script never gets exit 0 with a file missing. *Cost if
  wrong:* the user reruns once with `--doc findings` added or the data format dropped.
- **The SARIF test vendors the OASIS schema (`tests/sarif-schema-2.1.0.json`, errata 01) and
  validates with a small draft-04 checker in the test** over the keywords that schema uses,
  rather than adding `jsonschema` to the dev group. The copy is byte-identical to OASIS's and
  carries the OASIS notice its permission requires (`tests/sarif-schema-2.1.0.NOTICE.txt`). *Cost if wrong:* `format` (uri,
  date-time) is not checked; the export writes no dates and percent-encodes paths.
- **CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a leading `'`**
  (OWASP's CSV-injection advice): the text comes from the vetted code and the model, and the
  file is likely to be opened in a spreadsheet before import. *Cost if wrong:* a Jira summary
  that starts with one of those characters shows the apostrophe.
- **CSV is UTF-8 without a byte-order mark, `\r\n` line ends, minimal quoting** (Python's
  default dialect, which quotes every multi-line cell). *Cost if wrong:* Excel on Windows may
  show non-ASCII characters wrongly when it opens the file directly; Jira's importer reads it
  as UTF-8.

## Client exposure scanner (UNVAR-39)

- **A client root is a directory name at any depth, minus server directories.** `src/`,
  `public/` and `dist/` match `apps/web/src/` too; a file under `api/`, `server/`,
  `backend/`, `functions/` or `lambda/`, or named `*.server.*`, is not browser-facing even
  inside one, and only `.js .ts .jsx .tsx .html .vue .svelte` files count. `dist/` is read
  although the inventory excludes it as build output: it is what ships. *Cost if wrong:* a
  service-role key in server code under `src/` (an Express app's `src/db.ts`) is reported as
  client exposure; it is still a hardcoded secret. A client tree under another name is missed
  until `client_roots` names it.
- **The anon key is not a finding on its own.** It is public by design. It becomes one
  critical finding when the migrations also leave a table without row level security or
  disable it. The Firebase web config is a low finding for the same reason: its `apiKey` is
  an identifier, and the finding asks for a rules review. *Cost if wrong:* an app whose RLS
  lives outside the repository's SQL (set in the dashboard) shows its tables as open; a
  Firebase app with open rules gets only a low finding.
- **Public-prefixed names are judged by name, with an allowlist.** A `NEXT_PUBLIC_` (and
  `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`) name with a `SECRET`, `KEY` or `TOKEN` word is a
  high finding unless it contains a public-by-design marker from `public_names`:
  `ANON_KEY`, `PUBLISHABLE`, `PUBLIC_KEY`, `SITE_KEY`, `FIREBASE_API_KEY`, `MAPS_API_KEY`,
  `MAPBOX_TOKEN`, `POSTHOG_KEY`. Words are split on `_`, so `KEYBOARD` is not `KEY`. *Cost if
  wrong:* another public-by-design key (an analytics write key) is reported until it is
  added to `public_names`; a secret whose name happens to carry a marker is missed.
- **Only public-schema tables need row level security.** A table in another schema is not
  served by the Supabase API by default; `disable row level security` is reported in any
  schema. Comments are ignored, a dropped table is not open, and RLS enabled in any migration
  counts regardless of order. *Cost if wrong:* a schema the project exposes through the API
  is not checked; a table dropped and recreated without RLS is missed.
- **A table without RLS is open only in a Supabase-shaped tool.** The SQL must sit under a
  `supabase/` directory, or the tool must use RLS somewhere in its SQL (an `alter table …
  row level security` or a `create policy`), depend on a `supabase` package, or ship a
  Supabase key in client code. Otherwise a `schema.sql` of a Flask, Go or SQLite app would
  report every table as served to the anon key. *Cost if wrong:* a Supabase project with
  plain SQL outside `supabase/`, no RLS statement anywhere and no Supabase dependency in a
  manifest the inventory reads has its open tables missed.
- **An update policy without `with check` is reported only when it has no `using` either.**
  Postgres applies the `using` expression to the new row when `with check` is absent, so the
  common `for update using (auth.uid() = id)` is safe; an insert policy has only `with
  check` and is reported without one. *Cost if wrong:* none known; this is the documented
  Postgres behaviour.
- **Committed `.env` files and agent configs report one finding per file**, with a line of
  evidence per credential-like value (a key naming a key, secret, token, password,
  credential or authorization, holding a non-placeholder value that is not a bare URL).
  `.env.example`, `.env.sample`, `.env.template` and any name containing those words are
  skipped; gitignored files are not "committed" and are skipped too. *Cost if wrong:* an MCP
  config that the secrets scanner also matches shows the value twice, under two titles.
- **Unprotected routes are one grouped medium finding, and extraction confirms.** The
  heuristic looks for an authentication identifier (auth, session, jwt, bearer, current
  user, guard, permission, passport, clerk, API key) from the line before each handler up to
  `auth_window` lines after it, stopping at the next handler, and skips a file that
  installs auth middleware with `.use(...)` and routes named like health, login or webhook.
  A JavaScript file counts only when it looks like server code (`req, res`, `request,
  reply`, or an `express`, `fastify`, `koa` or `hono` import), because `api.get("/users")`
  is an axios call in browser code; generated files are not searched for routes or CORS,
  since a committed server bundle repeats its source.
  The listed lines reach extraction as a scanner note in the unit message; a unit's cache
  key includes its notes only when it has some, so `PROMPT_VERSION` did not change and units
  without notes keep their cache. *Cost if wrong:* the review finding lists handlers that a
  router-level guard protects, and misses one whose neighbour mentions a session.
- **Counts come from tags.** "Client-exposed credentials" sums each credential finding's
  `exposed:<n>` (one per service-role key or public variable name, one per value in an
  `.env` or agent config); "open tables" counts distinct tables without RLS, with RLS
  disabled, or with a non-select `using (true)` policy. Both read "not checked" for a tool
  scanned before the scanner existed. *Cost if wrong:* none beyond the row's wording.

## Re-audit delta (UNVAR-40)

- **The entry point is `unvarnish run --baseline <path>`, not a separate compare-runs command**
  (owner's ruling on UNVAR-40), so the delta renders in the same pass as the documents and
  exports carry it with no extra step. *Cost if wrong:* comparing two finished runs without
  running needs a run on the newer engagement (every phase is fresh, so only `render` runs).
- **The baseline is snapshotted into `tools/<name>/analysis/baseline.json` when the run
  starts**, not re-read from the path each run: a plain rerun or a resume after a budget stop
  keeps the section, the prior engagement can move or be archived, and a baseline taken from
  this engagement's own folder holds the results as they were before the run. A new
  `--baseline` replaces it (the same baseline passed again leaves the file untouched, so
  nothing re-renders); deleting the file stops the comparison. *Cost if wrong:* a
  baseline folder edited after the snapshot is not picked up until `--baseline` is passed
  again.
- **A `--baseline` that resolves to the tool's own folder, or to an artifact inside it, never
  replaces an existing, readable `analysis/baseline.json`** (UNVAR-48, refining the ruling
  above); a broken or old-schema one is still replaced, as render's failure advises. By
  the second run that folder holds the first run's results, so a replacement would compare
  the review with itself; rerunning the same command is the natural way to resume after a
  budget stop or Ctrl-C. The run keeps the snapshot and prints a line naming the file to
  delete to take a new one. Deleting the file is the explicit action rather than a new flag:
  it is already how the comparison is dropped, and it adds no option to `run`. A baseline in
  another folder still replaces the snapshot. *Cost if wrong:* a consultant who deliberately
  re-points the own-folder baseline at newer results must delete the file first; one whose
  stored snapshot came from another engagement keeps it when passing `--baseline .`.
- **The delta is computed in the `render` phase, not a phase of its own.** The baseline and
  `baseline.accepted` enter only `render`'s inputs hash (and the deltas only
  `render_comparison`'s), and only when a baseline exists, so a baseline change re-renders
  without rerunning any model phase and a run without one hashes as before. Render's prose
  calls are answered from the response cache because their facts do not change. *Cost if
  wrong:* `unvarnish status` shows no separate row for the delta.
- **Matching order: finding id, then title and path within a line drift, then secret
  fingerprint.** The id already hashes tool, category, title, path, line and fingerprint, so
  it catches the untouched; title and path catch a finding that moved or was re-rated (the
  nearest pair across all candidates wins, so the result does not depend on finding order);
  the fingerprint catches a secret that moved files. Two secrets with
  different fingerprints never match on title and path. "Changed" means moved or re-rated.
  *Cost if wrong:* a model finding reworded between runs shows as one resolved and one new.
- **Grouped scanner findings match by scanner and rule (UNVAR-49)**, after the id and before
  title and path. One finding stands for every oversized file or function, every hardcoded
  value of a kind, every TODO or swallowed error; its title follows the count ("Oversized
  file" or "files") and its id and path the first member, so partly fixing a group read as one
  resolved plus a new finding of the same severity. Scanners now tag such a finding
  `group:<rule>` and `count:<n>` (hardcoded_infra keeps `distinct:<n>`); findings written
  before the tags are recognised by a frozen table of scanner and title, and by
  `hardcoded:<kind>`, so existing baselines match with no schema bump. A matched group is
  "changed" when its count or severity changed, never because its first member moved, and
  `delta.json` entries gain optional `group`, `previous_count` and `count` fields (matched by
  `group`); the document shows "count 2 → 1". The matching carries a version
  (`MATCH_VERSION` in `analysis/delta.py`) in the render phase's inputs hash when there is a
  baseline, so a change to it re-renders a resumed run's delta. *Cost if wrong:* a group whose members were
  swapped one for one reads as persistent, and a scanner that adds a grouped finding without
  the tag falls back to title and path matching.
- **Line drift defaults to 50 lines** (`baseline.line_drift`): it covers an import block or a
  new function above the finding while keeping two same-titled findings in one file apart.
  *Cost if wrong:* a finding pushed further down shows as resolved plus new; raise the setting.
- **Only sources both reviews hold completely are compared.** A scanner-only baseline against
  a model-analysed run (or a budget-stopped model run on either side) compares scanner
  findings only and says so in the section, rather than listing every model finding as new or
  resolved. *Cost if wrong:* model findings go uncompared until both reviews have them.
- **A baseline whose findings artifact has another schema version is refused (exit 2) before
  anything runs.** `FINDINGS_SCHEMA_VERSION` (now 1) names the findings schema whose ids this
  version can match; bump it when the id formula or the Finding model changes. Older baselines
  get "re-run the previous review with this version"; newer ones "upgrade Unvarnish". *Cost if
  wrong:* a consultant with an old engagement must re-run it before comparing.
- **`baseline.accepted` findings render as "Risk accepted", never as resolved**, whether still
  present or gone: an accepted risk was not fixed, and a finding the run no longer sees cannot
  be claimed as fixed. *Cost if wrong:* a genuinely fixed accepted finding is undercounted as
  resolved until it is removed from the list.
- **The executive summary prose does not mention the delta.** Adding it to the prose facts
  would cost a model call on every baseline change. *Cost if wrong:* the summary reads as a
  first review; the section above it carries the comparison.

## End-of-life scanner (UNVAR-43)

- **The data is one dated JSON file, `endoflife.json`, in our own format (`format: 1`)**, not
  endoflife.date's responses as fetched: `fetched`, `source`, `attribution` and `products`
  keyed by endoflife.date slug, each with a `label` and `cycles` (`cycle`, `codename`,
  `eol_from`, `is_eol`, `is_maintained`, `latest`). It keeps only what the scanner reads, so a
  site kit carries 76 KB, and an API change is absorbed by `eol refresh`, not by every reader.
  A bundle of another format is reported as unreadable, never guessed at. *Cost if wrong:* a
  field we did not keep (LTS, extended support) needs a format 2 and a refresh.
- **The data directory follows the OSV database's pattern:** an environment variable
  (`UNVARNISH_EOL_DIR`) that an image or site kit sets, else `$XDG_DATA_HOME/unvarnish/eol`,
  else `~/.local/share/unvarnish/eol`, where `eol refresh` writes by default. It is not under
  `UNVARNISH_CONFIG_DIR`, which the image points at the mounted engagement. *Cost if wrong:*
  a consultant with two bundles must set the variable to choose one.
- **"Java" is Eclipse Temurin and "alpine" is `alpine-linux`.** endoflife.date has no `java`
  product; Temurin is the OpenJDK build the deprecated `openjdk` Docker image points to, and
  both images map to it. `spring-boot` rather than `spring-framework`, because the
  inventory recognises Spring Boot starters. *Cost if wrong:* a tool on Oracle JDK or
  Corretto is judged by Temurin's dates, which can differ by months.
- **The scan's date decides, not the fetch date.** A cycle is past end of life when its
  `eolFrom` is on or before the date the scan ran (the scanner takes an injectable `today`),
  so an old bundle still flags a cycle that has since ended; `isEol` is used only when no
  date is published. The date is not in the scan's inputs hash, so a cached scan keeps the
  verdicts of the day it ran until something else makes it rerun. The report shows the data
  date so a reader can judge how current the list of cycles is. *Cost if wrong:* a date
  endoflife.date later moves (an extended support window) is wrong until the next refresh.
- **High when past, medium within six months (`warn_months`).** Six months is one planning
  cycle for an internal tool's upgrade. *Cost if wrong:* a team that plans quarterly sees the
  warning too early; set `warn_months: 3`.
- **A range is judged by its lowest allowed version, and the evidence says so.** `>=3.9`
  admits 3.9, so the tool can be installed and run on an unsupported release, and the
  manifest is what the consultant can change. The go directive is a minimum too; a
  `toolchain` line, when present, wins over it. *Cost if wrong:* a project that pins 3.9 as a
  floor but deploys on 3.12 gets a high finding to explain; the evidence note names the range.
- **One finding per release and status, with every place it is declared as evidence**, so
  three Dockerfiles on `python:3.9` are one finding with three lines, and its id is stable
  while the first location stays. Dependency versions come from the inventory's records, so
  they carry the manifest path and no line. Files classified as tests are not read. *Cost if
  wrong:* fixing one of three places leaves the finding open, as it should.
- **Registry hosts are dropped from the evidence**: a `FROM registry.acme.internal/python:3.9`
  is shown as `FROM python:3.9`, as the hardcoded-infrastructure scanner would redact it.
  *Cost if wrong:* the reader must open the Dockerfile to see which registry.
- **The bundle date enters the inventory's inputs hash, and only when there is a bundle**, so
  a refresh reruns inventory and scan while an engagement without one keeps its hash; the
  date is also stored in `dependencies.json` (`eol_data_date`) for the report's row. *Cost if
  wrong:* a refresh reruns every later phase too (artifacts carry their write time); model
  calls come from the response cache.
- **A missing or unreadable bundle is one scanner note, never a failure**, and the note names
  no local path, since the findings document goes to the client. *Cost if wrong:* the
  consultant has to look up where the bundle was expected (`docs/operations.md`).

## Remediation effort (UNVAR-42)

- **Four bands, S, M, L and XL, each with a ceiling: S up to half a day, M up to two days, L
  up to a week, XL weeks.** Every prompt and both documents use the same scale
  (`model/prompts/effort.py`). The bands are an input to the consultant's judgment, not a
  quote, and the documents say so. *Cost if wrong:* a client reads a band as a commitment;
  the consultant restates it.
- **Scanner bands are fixed per rule, whatever the finding's size** (`scanners/effort.py`,
  `EFFORT_RULES`). A grouped finding ("Oversized files", 12 files) has the band of one fix of
  that kind; the count is in the finding. The table:

  | Scanner | Rule | Band |
  |---|---|---|
  | secrets (and gitleaks) | `credential` (working tree) | S |
  | secrets (and gitleaks) | `credential_history` | M |
  | secrets | `suppression` | S |
  | oversized_files | `inline_script` | M |
  | oversized_files | `file` | L |
  | oversized_files | `function` | M |
  | oversized_files | `very_large_function` (over 5× the threshold) | L |
  | oversized_files | `hotspot` (UNVAR-177: which files to split first) | S |
  | hygiene | `no_tests` | XL |
  | hygiene | `no_ci`, `todo_density`, `swallowed_errors` | M |
  | hygiene | `no_readme`, `no_license`, `no_linter` | S |
  | hygiene | `assertion_free`, `tests_not_run` (UNVAR-180) | S |
  | bus_factor | `single_author` | L |
  | bus_factor | `low_bus_factor` | M |
  | dependencies | `advisories`, `unpinned` | S |
  | dependencies | `licences` (UNVAR-93) | M |
  | dependencies | `sources` (UNVAR-134) | M |
  | dependencies | `install_scripts`, `integrity`, `registry` (UNVAR-134) | S |
  | dependencies | `malicious` (UNVAR-176) | M |
  | hardcoded_infra | `url`, `host`, `ip`, `path` | M |
  | hardcoded_infra | `email` | S |
  | vendored_bulk | `vendored_directories` | M |
  | vendored_bulk | `binaries` | S |
  | vendored_bulk | `interpreter_caches` (UNVAR-195) | S |
  | generated_bulk | `bulk_commits` | L |
  | client_exposure | `firebase_config`, `credentials_file`, `policy_without_check`, `cors_any_origin` | S |
  | client_exposure | `policy_readable`, `policy_open`, `service_role_key`, `public_secret_var`, `table_without_rls`, `rls_disabled` | M |
  | client_exposure | `anon_key_open_tables`, `unauthenticated_routes` | L |
  | end_of_life | `past`, `near` (UNVAR-43) | L |
  | runtime | `undocumented_env`, `no_error_tracking` (UNVAR-253) | S |

  A secret only in history is M, not S: rotating it is quick, but the remediation also
  rewrites history, which every clone must take. A dependency advisory is S: one upgrade,
  more across a major version (the note says so). *Cost if wrong:* a band misstates one
  rule's cost in every engagement; `scanners.<name>.effort.<rule>` in engagement.yaml
  replaces it, and the scan reruns (scanner options are in its inputs hash). An unknown rule
  or a value that is not a band fails the configuration at load, not the scanner. The table
  itself is in the scan's inputs hash too, so a scan written before the bands existed, or with
  other bands, reruns once (deterministic, no model calls) instead of leaving its findings
  "not estimated".
- **The band lives on the finding, as two optional fields** (`effort`, `effort_note`), not in a
  side table, so `findings.json` and `scanner-findings.json` carry it to any later tool (`ask`'s
  finding view and the SARIF and CSV exports do not show it yet; see known-issues). The
  baseline snapshot redacts `effort_note` like every other free-text field. The finding id does not include them, so ids, the baseline match
  and `FINDINGS_SCHEMA_VERSION` (still 1) are unchanged. *Cost if wrong:* none known; an
  artifact without the fields loads with "not estimated".
- **A model band is nullable.** The structured-output schemas require the field (strict mode)
  but allow null, so a model that cannot tell says so instead of guessing; "m" and "None" are
  read as M and no band, anything else fails validation like any other schema error. *Cost if
  wrong:* a weak model leaves most findings "not estimated".
- **The verifier may change a band only on the findings it checks** (high and critical with
  cited lines); a rejected finding keeps the claimed band, and an adjusted one says so in its
  note. *Cost if wrong:* a medium finding's band is never checked.
- **Totals are counted from the findings, never written by a model.** The outlook table, the
  comparison's cost row and the consolidation prompt's "Cost to fix" section all come from
  `analysis/effort.py`; no structured-output schema has a total or a day field (a test
  checks). *Cost if wrong:* none.
- **Bands always show; engineer-days are opt-in** (`report.effort_days`). A day figure reads
  as a quote, and the right figures depend on the client's team, so Unvarnish prints none
  until the consultant sets them. Each figure is a band's ceiling, and the range runs from the
  band below's figure to the band's own (S from 0): with `{S: 0.5, M: 2, L: 5, XL: 15}`, two S
  and one XL give 5–16 engineer-days. Findings not estimated are left out and counted. The
  mapping joins the `render`, `compare` and `render_comparison` inputs hashes only when set,
  so an engagement without it hashes as before. *Cost if wrong:* a consultant who wants a
  point estimate takes the midpoint by hand.
- **Prompt bumps: extract, module rollup, tool rollup, verify and compare** (each to
  `2026-11-10.1`), because their output schemas or prompt text changed. Ask and prose are not
  bumped: their prompts are unchanged, and the response cache is keyed by the request, so
  compare's normalisation and integration calls (unchanged requests) are still answered from
  the cache. `tests/test_remediation_effort.py` fingerprints every prompt and fails when one
  changes without a bump or is bumped without a change. *Cost if wrong:* the first run after
  upgrading repeats every extraction and rollup call (a full model rerun's cost).
- **The executive summary prose is not given the outlook.** Adding it would change every
  findings prose request. *Cost if wrong:* the summary does not mention cost; the table
  follows it.

## End-of-life data in the image and site kit (UNVAR-44)

- **The image fetches the bundle by default (`ARG EOL_DATA=fetch`) and the build fails when
  the fetch fails; `EOL_DATA=skip` is the documented way to build without it.** A plain
  `docker build` then gives a `--network none` run its end-of-life checks, as the image
  already does for tree-sitter grammars, rather than leaving them opt-in like the OSV
  databases (which are hundreds of MB; the bundle is under 100 KB). A failed fetch never
  falls back to "skip" on its own: an image that silently lacks the data would report "not
  checked" at a site with no way to fix it. Any value other than `fetch` or `skip` fails the
  build, so a typo is not a silent skip. No partial bundle can ship: `eol refresh` builds
  every product in memory and writes the file atomically only when all succeed, and a
  failed RUN step leaves no image. *Cost if wrong:* a build on a network that blocks
  endoflife.date fails until the builder passes `EOL_DATA=skip`.
- **The bundle lives in `/opt/eol` with `ENV UNVARNISH_EOL_DIR=/opt/eol`**, beside `/opt/osv`
  and `/opt/tree-sitter`, readable by any `--user`. The step runs after the project is
  installed, because it is `unvarnish eol refresh` itself, so the image's data is exactly
  the format and product list that version of Unvarnish reads. *Cost if wrong:* the step
  reruns on every source change (the layer after `COPY src`), which costs 19 small
  downloads per build.
- **No separate `DATE` file**, unlike `/opt/osv/DATE`: the bundle records its own
  `fetched` date, which is what the report shows. The site-kit image check reads the bundle
  through `unvarnish.analysis.eol.bundle_date()` under `--network none`, so it proves the
  scanner can read it, and prints that date. *Cost if wrong:* a reader looking for the date
  must open `endoflife.json` rather than `cat` a file.
- **The site kit carries the bundle inside the image only, not as a second file**, so the
  data the run uses and the data the kit lists cannot differ. At a site, newer data is
  mounted over `/opt/eol`, written by the image's own `eol refresh` on a connected machine.
  *Cost if wrong:* the date is visible only in the build log and the reports, not from the
  kit's file list.

## Old end-of-life data is flagged (UNVAR-59)

- **A bundle more than 90 days old (`scanners.end_of_life.max_data_age_days`) adds a note
  under "Not analysed" and a warning on the end-of-life row; the findings are unchanged.**
  The age is the scan's date (the scanner's injectable `today`) minus the bundle's
  `fetched` date; exactly 90 days is not "older". Ninety days is about one quarter:
  endoflife.date's 19 products publish a new cycle or move a date every few weeks, so by
  then a newer Node.js, Python or .NET release is likely missing and skipped, while a
  shorter limit would flag nearly every site-kit run (the runbook asks for "a few weeks"
  but a kit is often carried for an engagement of a month or more). The data is still used
  because past-end-of-life verdicts come from published dates and remain right on old
  data; withholding them would hide real findings. The setting is a scanner option in
  `DEFAULT_SCANNER_OPTIONS`, like `warn_months`, so no schema changes, old engagement files
  load as before, a bad value falls back to 90, and changing it reruns the scan through
  the options in its inputs hash. Adding the default changes every engagement's scan hash
  once, so the first run after upgrading reruns the scan, render and the engagement's
  comparison (the per-tool model phases stay fresh: extract reads only the findings, and
  the comparison's prompts do not include the scan's notes, so its model calls are
  answered from the response cache). Leaving the default out of the hash would avoid that
  rerun, but then an engagement already scanned with old data would not show the note
  after upgrading, which is the case this change is for. The
  summary row reads the warning back from the scan's note rather than recomputing it, so
  the row and the note always agree. *Cost if wrong:* too short, and consultants learn to
  ignore a warning on every report; too long, and a report presents months-old data as
  current with only its date as a hint. Either is one setting in the engagement file.

## Export author in HTML and PDF (UNVAR-60)

- **HTML and PDF get the author as pandoc `author` metadata; Word keeps its post-pandoc
  rewrite.** The value is the one Word gets (`consultant`, else "Unvarnish"). pandoc's html5
  template prints `author` as a visible byline only inside the title block, which it emits
  only when `title` is set; the exporter sets `pagetitle` and never `title`, so `author`
  becomes `<meta name="author">` alone, and weasyprint turns that into the PDF's `/Author`.
  `author` metadata rather than an `author-meta` variable because pandoc escapes metadata
  for the attribute (`"`, `&`, `<`), while a variable is inserted raw. Tests check the meta
  tag, the PDF's `/Author`, and that neither the HTML nor the PDF's source HTML has the
  author in its body. *Cost if wrong:* a later pandoc template that prints authors outside
  the title block would add a visible byline; `test_html_export_carries_author_meta_without_a_byline`
  fails on it. A consultant named `true` or `false` (also `True`, `TRUE`, `False`, `FALSE`)
  is read by pandoc as a YAML boolean and the author is left out; every other string,
  including `null`, `~`, `1.0`, `[a]` and values with colons, reaches the meta tag verbatim
  (known-issues.md).

## Native Windows (UNVAR-35)

- **Docker only on Windows; the CLI refuses native Windows with a clear message.** The owner
  chose this over native support (`msvcrt` locking plus a Windows CI job). The check sits in
  `unvarnish/__init__.py`, before any other import, so it fires for every entry point and
  before rich or typer load their Windows console code. *Cost if wrong:* a consultant whose
  client laptop can't run Docker can't run Unvarnish at all; native support (option 2 on the
  ticket) is the follow-up if that happens.

## Configuration errors (UNVAR-50)

- **An invalid `tool.yaml` stops the command; a missing one does not.** A missing
  `tool.yaml` (UNVAR-17) means the tool was dropped, so `run` carries on with the others. One
  that is present but unreadable is a mistake to fix, and `status`, `run`, `export` and `ask`
  refuse with the file, key and exit 2 before any work. *Cost if wrong:* one tool's broken
  `tool.yaml` holds up a run of the others until the one line the error names is fixed.
- **A bad value is blamed on `engagement.yaml` unless only the user config sets that key.**
  The two files are merged before validation, so the error names the user config only when
  `engagement.yaml` does not set the key itself. *Cost if wrong:* none in practice;
  `engagement.yaml` always wins over the user config for keys it sets.
- **Every configuration error and unknown-setting line is redacted; a shown value is also
  shortened.** The value is what makes `got 'zero'` obvious, but a key pasted into the wrong
  place can turn up in the value, the dotted key (a key used as a backend name) or a
  validator's message (an effort band or rule name), so each whole line, and each
  unknown-setting warning, goes through the secrets scanner's redaction. A shown value is
  redacted before it is cut to 60 characters, since a key cut short is no longer recognised.
  *Cost if wrong:* a secret no scanner rule recognises is still printed (a value at most its
  first 57 characters) on the consultant's own terminal.
- **Built-in scanner option types are checked by `config check`, not on load.** Scanner
  options stay free-form (a plugin scanner reads its own), and refusing them on load would
  stop every command, `status` included, for a value only one scanner reads. Types come from
  `DEFAULT_SCANNER_OPTIONS`: a whole number where the default is one, any number where it is
  a float, true or false, a string, or a list of strings. *Cost if wrong:* someone who skips
  `config check` still sees the bad option only as a recorded scanner failure in `run`.

## One walk per syntax tree (UNVAR-54)

- **Node kinds are matched by `kind_id`, with every id whose name is a wanted type.** Reading
  `node.type` builds a string per node; the integer id does not, and the walk visits millions
  of nodes on a large tool. The id sets are built from the grammar's own kind names
  (`node_kind_for_id`), so aliased kinds that share a name match exactly as `type` did, and
  `ERROR` nodes (an id outside the kind table) match nothing, as before. *Cost if wrong:* a
  binding where `kind_id` and `type` disagree would miscount; the equivalence test across 18
  languages would catch it on the next tree-sitter bump.
- **The three helpers (`function_spans`, `max_nesting`, `comment_lines`) are gone, replaced
  by `tree_metrics`.** Only the metrics module called them. The old code is kept in
  `tests/test_metrics.py` as the reference the single walk is checked against. *Cost if
  wrong:* none outside the package.
- **The split still parses every file again.** Handing trees from the inventory to the split
  would mean keeping them in memory across phases or a resumed run, for parsing that is now
  about half of the inventory's remaining time; it is not worth the coupling yet. *Cost if
  wrong:* the split phase pays one more parse per file (about 3.7 s per 144,000 dense lines).

## Grammars: fetch and status agree on a corrupt grammar file (UNVAR-219)

- **Fetch counts with `grammar_status`.** It used the pack's `downloaded_languages()`, which
  lists any file with a grammar's name, so a file that does not load was present to fetch and
  missing to status. Both now ask whether each grammar loads from the cache. *Cost if wrong:*
  a fetch reads and hashes the 43 grammars again at the end, under a tenth of a second.
- **Fetch replaces a file that does not load from a scratch cache.** Pack 2.2 removes a file
  that fails its digest and downloads it again, but takes any other file with a digest beside
  it as downloaded. A file that passes its digest and does not load (a cache from another CPU),
  or whose `.sha256` file is unreadable, therefore failed every fetch. Fetch now downloads such
  grammars into a temporary `fetch-...` folder inside the pack's own, then moves the files over
  the old ones. The cache is not touched until the download is complete, so a failed one needs
  nothing put back, and a fetch stopped between a library and its digest leaves a mismatch the
  next fetch repairs. The scratch cache also shows which file is whose (`python` is stored as
  `..._python_orchard`, and the Python API has no lookup). A file that cannot be replaced stops
  the fetch with that reason instead of four attempts. When the pack refuses the whole cache (a
  folder other users can write to), no file is at fault and none is replaced. *Cost if wrong:*
  the release bundle (about 22 MB) is downloaded even if the cache still holds it, so an
  offline fetch cannot repair such a file; two machines with different CPUs that share one
  cache folder replace each other's grammars at each fetch; a fetch killed outright leaves its
  `fetch-...` folder, which the pack ignores.
- **Grammars are probed in this process, behind the pack's digest check.** Loading a file that
  is not a library raises an exception, but loading a truncated one kills the process (SIGBUS
  or SIGSEGV, seen on Linux). The digest check stops that: a file damaged after the download no
  longer matches and is removed without being loaded. A subprocess for each probe was not
  worth its cost. The pack also keeps a loaded library for the life of the process, by path, so
  a file replaced after it was loaded is used only by the next process. *Cost if wrong:* a
  truncated file whose `.sha256` was rewritten to match it crashes `grammars status`, `doctor`
  and `grammars fetch`; delete the version folder and fetch again. A file that is a valid
  library for another grammar, with a matching digest, fails the fetch that replaces it, and
  the next command loads the new file.

## Login guards (UNVAR-67)

- **`AUTH_RE` gains `logged_?in` and `require_?login`, not `login`.** `auth` already matches
  `isAuthenticated`, `login_required` was listed, and `ensureLoggedIn` is caught by `logged_?in`.
  A bare `login` would also match route paths and handler names like `loginHistory`, hiding
  real findings. `SCANNER_TEXT_VERSION` is bumped (2026-11-16.1) though no wording changed:
  without it an earlier scan keeps its false positives. *Cost if wrong:* a handler that only
  mentions `loggedIn` in a comment within the window is treated as guarded (a false negative).

## Plural words (UNVAR-57)

- **Scanner text has a version in the scan's inputs hash** (`SCANNER_TEXT_VERSION` in
  `phases/scan.py`), bumped whenever scanner summaries or notes are reworded, as the effort
  band table is (UNVAR-42). The scan does not hash scanner code, so without it an engagement
  scanned before an upgrade keeps the old wording in every document until something else
  changes. *Cost if wrong:* every existing engagement rescans once after the upgrade (gitleaks
  and osv-scanner included; no model calls) and `compare` reruns, answered by the response
  cache; a reworded scanner whose author forgets the bump keeps old text until the next rescan.
- **Pluralisation is a small English helper, not a library** (`util/plural.py`): regular `-s`,
  `-es` after a sibilant, `-ies` after a consonant `-y`, and an explicit plural for anything
  else. *Cost if wrong:* an irregular noun passed without its plural reads wrongly; the
  documents are English-only.

## gitleaks working directory (UNVAR-66)

- **gitleaks runs in an empty temp folder of its own**, not in the folder Unvarnish was started
  from. gitleaks 8.30.1 reads `.gitleaksignore` from the scanned directory and from
  `--gitleaks-ignore-path`, which defaults to `.`; an ignore file in the consultant's working
  directory suppressed client findings (tree and history) with no trace. Verified with real
  8.30.1: setting the working directory, or pointing `--gitleaks-ignore-path` at an empty
  folder, both stop the working-directory file and both keep the scanned tree's own file in
  force (the flag adds a lookup, it does not replace the scan-root one). The working directory
  was chosen because it also covers any other `.`-relative default gitleaks has or adds, and
  needs no flag. The scan root is resolved first so a relative root still works. *Cost if
  wrong:* a gitleaks release that reads ignore files from somewhere else (the home directory, an
  environment variable) would bring the gap back; the real-gitleaks test catches only the
  working-directory case.
- **No scanner text version bump.** The fix changes no wording, and a scan is affected only if
  it ran from a folder whose `.gitleaksignore` listed that client's fingerprints (commit, path,
  rule, line). Upgrades from 0.1.0 already rescan once for UNVAR-57. *Cost if wrong:* a scan
  made on unreleased `main` from such a folder keeps the hidden finding until its next rescan.

## CI time limit (UNVAR-65)

- **The `test` job's limit is 45 minutes**, about seven times a normal run and above the
  32 minutes a slow apt mirror once took. *Cost if wrong:* a legitimately slow run is
  cancelled and fails `ci-status`, and needs a rerun.

## CI builds and runs the image (UNVAR-80)

- **The `docker` job lives in `ci.yml` and decides for itself whether to build.** `ci-status`
  can only wait for jobs in its own workflow, so a separate workflow with a `paths:` filter
  could not gate the merge. On a pull request the job diffs its merge commit against the
  first parent (renames listed as a delete and an add) and builds only when `Dockerfile`,
  `.dockerignore`, `docker/`, `pyproject.toml`, `uv.lock`, `README.md`, `LICENSE`, `NOTICE`,
  `ci.yml` or its fixture changed; otherwise its steps skip and
  the job passes. Every push to `main` builds. The built image then runs `--version`, `init`,
  `add --files`, a no-model `run` and `export --format html` on `tests/data/docker-smoke/`
  with `--network none` and the caller's uid, as the site kit runs it, and checks that the
  bundled gitleaks and osv-scanner start and that the scan noted no missing tool or
  end-of-life bundle (a broken scanner is a note, not a failed run). *Cost if wrong:* a
  change outside those paths that breaks only the image (a source file the image needs at
  build time, say) is caught on `main` after the merge, not on its pull request.

## The image under Podman (UNVAR-255)

- **CI proves rootless Podman in the `docker` job, on the archive a site would load.** The image
  is already there, so a job of its own would cost an artifact upload or a second build. The step
  asserts `podman info` says rootless and fails when Podman is missing. *Cost if wrong:* a runner
  image that drops Podman fails `ci-status` until the step installs it.
- **`:Z` is documented, not tested**, because the runner has no SELinux, and the docs say so.
  *Cost if wrong:* a labelling problem shows first on a RHEL host, where the command's hint names
  the label.
- **Under Podman, `site-kit.sh` tags the image `docker.io/library/unvarnish:<v>` and saves it as a
  `docker-archive`.** Podman saves an image tagged `unvarnish:<v>` as `localhost/unvarnish:<v>`,
  which `docker run unvarnish:<v>` does not find after a load; with the full name either runtime
  loads either kit and answers to the runbook's name. The name is local, never pushed. *Cost if
  wrong:* the kit's image must be tagged by hand after a load.
- **The Dockerfile names Docker Hub in full, as `docker.io/python`.** Podman resolves no short
  name on a stock install. `docker.io/library/python` would change the name Dependabot reports,
  and the ignore rule for a new Python line would stop matching. *Cost if wrong:* a Dependabot PR
  for a Python line the project has not chosen.
- **A command that writes the engagement first creates and removes a file in it, and exits 2 when
  that fails.** Commands that only read never do, so a read-only mount still serves them; `config
  check` warns that its probe is missing from the cost ledger instead of failing a check that
  passed. The three container causes (`:ro`, the SELinux label, `--userns=keep-id`) are named
  together, since the kernel gives the same "Permission denied" for the last two. *Cost if
  wrong:* a hint that lists two causes too many. Only the engagement's top folder is checked, so
  a subfolder another user owns still fails where it is written. `export` writes only `exports/`,
  so it checks that folder: a writable `exports/` in a read-only engagement still exports.

## No gitleaks ignore file (UNVAR-72)

- **`.gitleaksignore` is gone.** Its 17 fingerprints named commits of the private archive, so
  in the public repository they suppressed nothing, and `gitleaks git` and `gitleaks dir` find
  nothing on `main` without it (gitleaks 8.30.1, 2026-11-20). This closes the step the
  fresh-history ruling (UNVAR-37) left for after the cut-over. The file may come back for a
  fingerprint in this history, as the security sweep's allow-list and revoked-leak steps add
  one; `tests/test_repo_hygiene.py` fails only if it names an archive-only commit again.
  *Cost if wrong:* none beyond re-adding an entry; whole-token fixtures are still built from
  fragments (UNVAR-36).

## Model text is inline Markdown only (UNVAR-76)

- **Model-written fields in paragraph slots go through `inert_block`; prose blocks go through
  `cap_headings`.** The vetted code is untrusted and can steer the model, and the templates
  render with `autoescape=False`, so model text could otherwise change a document's
  structure. `inert_block` keeps each line of a finding's text, and each model-written list
  item, inside its paragraph: a line Markdown would read as the start of a block gets a
  backslash before its marker, and indentation is dropped; inline emphasis, code spans and
  links still render. Prose blocks keep lists and `###` and deeper headings, but a `#` or `##`
  heading or an HTML block opener is made literal wherever it sits, because every prose block
  sits under a `##` section. Scanner findings pass through the same filter, which leaves their
  single-line text unchanged. *Cost if wrong:* a list in a finding's remediation shows as one
  paragraph with its markers visible.
- **The leadership brief's summary goes through `inert_block`, not `cap_headings`
  (UNVAR-110).** The brief tells leadership that only the summary paragraph is model-written,
  and a model-made table of counts would sit directly above the real totals. The template tag
  `{% prose "portfolio_summary" paragraphs %}` renders that one block as paragraphs only: every
  table row, delimiter row (with or without outer pipes), list item, heading, setext underline,
  thematic break, quote, fence, HTML opener and link or footnote definition is made literal
  and indentation is dropped. A definition whose label runs onto the next line starts with an
  unclosed `[`, so `inert_block` now escapes that too: pandoc would otherwise move its body, a
  heading or list included, into endnotes after the real totals. Every other document's prose
  blocks keep `cap_headings` and their lists. The brief's template text changed, so existing
  briefs re-render once, from the cached model text where the cache holds it; findings
  documents pick up the `inert_block` change when they next re-render. *Cost if wrong:* a
  summary that the model writes as a list shows its bullets as plain text, with no list
  layout, and a line that opens a multi-line link shows its brackets.
- **Exported documents show TeX math as the text it was typed as (UNVAR-110).** pandoc's gfm
  reader reads `$...$` and `$$...$$` as math, and Word renders an `array` as an equation grid
  that reads like a table of counts; no template writes math, so `inert-html.lua` turns every
  math element back into its `$` text in every format. *Cost if wrong:* none known; a pair of
  `$` in model text no longer turns the words between them into italic math in Word.

## A backend outage is recorded as one (UNVAR-78)

- **`ExtractState.backend_unreachable` is a new field, separate from `stopped_for_budget`.**
  A `BackendUnavailable` (connection refused, bad key, server errors after retries) sets it,
  and the phase stays stale, so a rerun resumes as after a budget stop. Older states read it
  as false. When a fatal backend error stops a tool, `PhaseRunner` attaches the results so far
  to the exception and `run` records them, so `status` shows the failed phase. The error names
  the base URL with any user info and query removed (`display_url`). *Cost if wrong:* a state
  written by this version and read by an older one ignores the new field and shows neither
  reason; an outage in a later phase still shows only through "last run".

## Attribute access is not a hostname (UNVAR-75)

- **In code, a dotted name ending in an internal TLD is a hostname only inside a string or a
  comment, or where it is not used as an expression.** A small per-file lexer
  (`code_masks` in `scanners/hardcoded_infra.py`) marks strings (escapes; triple quotes in
  Python, Java, Kotlin, Scala, Swift, C#, Dart and Groovy, and JavaScript/Go backticks, across
  lines) and comments (Python `#`, `//`, `/* */`) for the languages in `CODE_LANGS`. A match
  wholly in code and followed by a colon, a closing bracket, a separator, an operator (`<`,
  `>`, `/` and `-` only after whitespace, so JSX text is not code) or the end of the line is
  attribute access and is dropped. Shell, Make, Dockerfiles, HTML, Vue and Svelte templates,
  and the config languages are not lexed, because a bare hostname in them can be real. Nor
  are Ruby, Perl, PHP, Lua, R and Elixir, whose heredocs, word lists, multi-line strings and
  PHP's HTML mode this lexer would read as code. A file with no internal-TLD candidate is not
  lexed at all. *Cost if wrong:* a real hostname written bare in code is missed; in most
  lexed languages that is a syntax error, but JSX text with a host followed by `,`, `:` or the
  end of the line is not. A string the lexer misreads (Rust `r#"…"#`, C# `@"…\"`, nested block
  comments) can hide a host on that line.

## Temperature on the Anthropic backend (UNVAR-69)

- **`CompletionRequest.temperature` is honoured by the OpenAI-compatible backend only.** The
  anthropic SDK (2.7.0 and 2.8.0) has no `temperature` argument on `messages.create`, so the
  Anthropic backend drops the field with a debug log line instead of raising `TypeError`
  before the call. The field stays on the request because on-prem model servers use it.
  *Cost if wrong:* a later change that relies on a temperature for Anthropic models gets the
  model's default, visible only at debug level.

## Fork pull requests and the self-hosted runner (UNVAR-70)

- **`vars.RUNS_ON` applies only to a pull request whose head is a branch of this repo.** A
  fork's pull request, a push to `main` and any other event run `ci-status` on the hosted
  `ubuntu-24.04`. Once the repo is public anyone can open a pull request, and a self-hosted
  runner would run their code on the owner's machine. The guard is in the expression, not in
  the variable, so it holds whatever `RUNS_ON` is set to. It covers only this workflow as
  written: a fork's pull request runs the workflow from its own branch and can name a
  self-hosted label directly, so the runner must also be closed to the public repo
  (`docs/operations.md`, CI runners). *Cost if wrong:* a push to `main`
  no longer uses the self-hosted runner for the one-second `ci-status` gate; the `test` job
  was already hosted.
- **Checkout keeps no credentials** (`persist-credentials: false`). No step after checkout
  fetches or pushes, so the token in `.git/config` only widened what a compromised dependency
  or test could reach. *Cost if wrong:* a future step that needs to push must pass a token
  explicitly.
- `tests/test_repo_hygiene.py` checks both for every workflow, so a new job or workflow
  inherits the rule.

## HTML landmarks and row headers (UNVAR-64)

- **Only HTML gets the structure filter (`export/assets/html-a11y.lua`).** It wraps the report
  in `<main>`, gives column headers `scope="col"` and turns summary tables' first column into
  `<th scope="row">`. pandoc.py adds it for `--format html` alone, after `inert-html.lua`;
  the PDF (HTML through weasyprint, untagged) and Word commands are exactly as before, so
  their output cannot change. *Cost if wrong:* a future tagged-PDF export (weasyprint's PDF/UA
  variant) would need the filter added to the PDF command too.
- **A summary table is one whose first column header is `Severity`, `Measure` or `Layer`.**
  Those are the severity count tables in findings.md, the Measure | Value and Layer | Value
  tables, and the comparison's per-tool Measure table, where the first cell labels the row.
  Lists (Finding, File, System, Store, Entry point, Kind) keep data cells: their first column is an item, the placeholder rows ("—")
  would become headers, and a general rule such as "every first column" would mark those
  too. *Cost if wrong:* a renamed header silently loses its row headers (a test pins the
  severity table in a rendered findings document), and other label tables, such as the
  comparison's Capability table, stay without them until added to the set.
- **`Tool` and `Bucket` join the set (UNVAR-116).** The brief's "By tool" table (with its
  **Total** row) and "Action plan", and the comparison's per-tool summary and candidate
  verdicts, each label a row by its first cell. Every template table headed `Tool` or `Bucket`
  is such a table today; the brief's findings list leads with `#` and stays data cells.
  *Cost if wrong:* a future list of items headed `Tool` (one row per finding, say) would get
  row headers it should not have; lead such a list with another column.
- **`report.css` styles `tbody th` like `td`** (same rule, no wash, normal weight, body colour),
  so the HTML looks as it did: headless Chrome and weasyprint screenshots of a findings page
  before and after were pixel-identical. *Cost if wrong:* a custom `report.branding.html_css`
  written before 0.1.1 shows row headers with its header styling until it copies the rule.

## On-prem simulation through OpenRouter

- **OpenRouter stands in for an on-prem GPU server** (there is no GPU on hand): an
  OpenAI-compatible backend, an open-weights coder model, `context_window: 32768`, and
  `provider.require_parameters` so only providers that enforce the schema are used. It tests
  correctness and model quality, not speed. *Cost if wrong:* a behaviour specific to vLLM or
  Ollama (batching, a server's own truncation) is not exercised; the Ollama run covers the
  latter.
- **JSON repair is limited to unquoted keys and trailing commas.** Those were every local
  parse failure seen; anything else still goes to the retry and repair calls. *Cost if wrong:*
  another slip costs a retry call, as before.
- **A non-verbatim excerpt becomes the evidence note, not an error.** Sonnet's elided or
  descriptive excerpts carry useful pointers; matching ignores whitespace and accepts `...`
  elisions. *Cost if wrong:* an excerpt that differs from the file only trivially (a quote
  style) is shown as a note in parentheses instead of as code.
- **Placeholder credentials are rejected deterministically, and only when certain:** the claim
  names a credential and says it is in the source (hardcoded, embedded, committed, in config),
  and every value in the excerpt (or, without one, at most five cited lines) is a template
  marker: `REPLACE_ME`, `your_…`, `<…>`, `${…}`, `{{…}}`, `xxxxxxxx`. This is narrower than the
  secrets scanner's placeholder rule: `password`, `secret`, `changeme`, `admin`, and an empty
  string are weak real credentials when a model reports them, so they still go to the
  verifier. Values are string literals that are not object keys
  (escapes honoured, backticks included, an apostrophe inside a word never opens one) plus
  unquoted values of credential-like keys (`.env`, YAML). A line with any other value, a stray
  quote (a truncated excerpt), or a redaction marker goes to the model as before. A claim
  about handling ("password kept in localStorage") is never judged by its literals. *Cost if
  wrong:* a production credential literally set to a template marker (`REPLACE_ME`) is
  rejected; such a value is not a working secret.
- **Severity inflation by a small model is its judgement.** qwen3 rated 38 of 112 findings high
  or critical on headless-artist where Sonnet rated one; its own verification rejected 23 and
  downgraded 5. Verification on a stronger model (`models.phases.verify`) is the remedy where
  one is available.
- **unvarnish.com follows the parent design system and carries one product identity
  (UNVAR-74, owner's choice).** The site uses Bonham Technologies' tokens, type and shapes;
  Unvarnish's own part is no accent colour (`--product-accent` is the ink) and the
  stripped-layers motif. The site stays free of JavaScript, so Night follows the system
  setting with no toggle, and fonts are self-hosted with `font-src 'self'`. *Cost if wrong:*
  a reader who wants the other theme changes a system setting; and the site is plainer than
  its siblings by design, which a later identity pass can revisit by changing one token and
  one drawing.

## The site moves to unvarnish.tech (UNVAR-96)

- **unvarnish.tech is the primary address; unvarnish.com redirects to it (owner's choice,
  2026-11-22).** The .tech No Excuses Fund asks that an applicant's site live on its .tech
  domain and that the project's own links point there, and that the domain stay on .tech for
  24 months if awarded. Vercel serves `unvarnish.tech`; `www.unvarnish.tech`, `unvarnish.com`
  and `www.unvarnish.com` answer with a 308 to it, so old links and search results keep
  working. *Cost if wrong:* search engines re-index the site under the new host, and the
  .com keeps renewing as a redirect.

## `config check` without a model (UNVAR-83)

- **No model anywhere prints one sentence and no table; a partly configured engagement keeps
  the per-phase "no model configured" lines and the table.** A header-only table read as a
  failure, while a run with no model is a supported scanners-only run. *Cost if wrong:* a
  script that parsed the empty table finds a sentence instead.
- **The table's headers are "json schema" and "tool calling", and each column is at least as
  wide as its longest word.** At 80 columns Rich cut `json_schema` and `tool_calling` to
  "json_sche…" and "tool_call…"; two-word headers wrap onto two lines instead. The config
  keys keep their underscores. *Cost if wrong:* a reader matches the header to the config key
  by eye rather than by exact text.

## Known-exploited and likely-exploited advisories (UNVAR-90)

- **A KEV-listed advisory is raised to critical; EPSS is shown and orders, never re-rates
  (owner's choice, option A).** CISA's catalog is evidence of exploitation in the wild, which
  outweighs a CVSS base score; an EPSS probability is a forecast, so it ranks advisories
  (within a finding, and findings within a severity, known exploited first) but leaves the
  CVSS-derived severity alone. *Cost if wrong:* a KEV entry for a code path the tool never
  reaches still reads critical (the consultant can accept the risk in `baseline.accepted`),
  and a high-EPSS medium stays medium.
- **One gzip bundle beside the end-of-life bundle, read by the inventory.** The first line is a
  JSON header with the KEV catalog; each other line is one EPSS score. One file is replaced
  atomically, so a failed refresh never leaves a header without scores; the default folder is
  the end-of-life one, so the image's existing mount and environment variable cover both
  (`UNVARNISH_VULNDATA_DIR` overrides it). A run streams the 300,000-odd scores once and keeps
  only the CVEs its advisories name, and the whole file is read so a truncated bundle is
  "unreadable", not partly used: on the real feeds the bundle is 2.9 MB and a lookup takes
  about 0.1 s. *Cost if wrong:* that read per inventory with advisories; a SQLite index
  would answer faster at several times the size.
- **The inventory marks advisories, not the scanner**, because `dependencies.json` is the
  inventory's artifact and must carry `kev`, `kev_date_added`, `epss` and `epss_percentile`
  per advisory; the bundle date joins the inventory's inputs hash as the end-of-life date
  does, and nothing joins it without a bundle, so existing engagements do not rerun. The
  dependencies scanner turns the marks into text, ordering, `Finding.exploits` (left out of
  the artifact when there is no data, so findings without a bundle are byte-identical) and
  the "not checked" or old-data note. *Cost if wrong:* none known.
- **Exploit data is old after 30 days by default** (`scanners.dependencies.max_data_age_days`),
  not the end-of-life data's 90: EPSS is republished daily and CISA adds to its catalog most
  weeks. The default lives in the scanner, not in the configuration defaults, because a new
  `dependencies` option would change every engagement's inventory hash. *Cost if wrong:* the
  note appears on a kit image a month after it was built; raise the limit per engagement.
- **An advisory's EPSS is the highest of its CVE aliases'**, and its KEV date the earliest.
  Its aliases are osv-scanner's group aliases plus each grouped vulnerability's own, so a
  report without `groups` still joins a GHSA advisory to the CVE it aliases.
  Both feed URLs were checked by downloading them on 2026-11-23 (KEV: `catalogVersion`
  2026.11.20, 1,790 entries; EPSS: a 302 to the dated file, 411,000 lines, the
  `#model_version`/`score_date` comment then `cve,epss,percentile`), and both can be
  overridden (`--kev-url`, `--epss-url`) if a feed moves again. *Cost if wrong:* a feed that
  changes shape fails the refresh by name and leaves the old bundle in place.

## Hidden text (UNVAR-92)

- **Scanner and escaping both (owner's choice, option A).** A scanner alone would report a
  rule file's hidden instructions while the model phases read and followed them; escaping
  alone would hide the problem from the report. One detector (`util/hidden_text.py`) decides
  what is hidden for the scanner, the excerpts and the prompts, so all three agree. *Cost if
  wrong:* none known beyond the escapes' length in prompts.
- **What counts as hidden:** bidirectional embeddings, overrides and isolates (U+202A-202E,
  U+2066-2069) and marks (U+200E, U+200F, U+061C); zero-width characters (U+200B-200D,
  U+2060-2064, U+FEFF past the start of a file); tag characters (U+E0000-E007F); and two or
  more variation selectors (U+FE00-FE0F, U+E0100-E01EF) or private-use characters in a row.
  Not hidden: a BOM at the start of a file, a ZWJ between emoji (skin tones and VS16 skipped),
  a ZWJ or ZWNJ beside an Arabic-script, Indic, Tibetan, Myanmar or Khmer letter, a single
  selector or private-use character (an emoji's VS16, an icon-font glyph) and an emoji
  subdivision flag's tag sequence. *Cost if wrong:* a joiner planted next to such a letter is
  missed; a legitimate pair of selectors is escaped (never reported below `long_run`).
- **Severity by what the characters can do.** Bidi controls (Trojan Source), tag characters
  and runs of 32 or more selectors or private-use characters (`long_run`; GlassWorm's
  payloads run to thousands) are high; zero-width characters in source are medium, because
  copy-pasted text often carries a stray ZWSP. Any hidden character in an AI rule file is
  high, one finding per file, because the file steers every later generation; source findings
  are grouped per rule across files, capped at `max_evidence`. Bidi marks beside
  right-to-left letters or in a right-to-left locale file, and isolates, embeddings and
  overrides on a locale file's lines of right-to-left text, are normal text. A `.js` or `.ts`
  file is a locale file only inside a locale folder (`locales/`, `i18n/`, ...), so
  `fa-icons.js` or `he/auth.ts` is code and its Trojan Source lines, which carry no
  right-to-left letter, are still reported (review fix). *Cost if wrong:* a stray ZWSP in
  `CLAUDE.md` reads high; a payload of 31 selectors in source is escaped but not reported; an
  isolate around a placeholder on a locale line with no right-to-left letter is reported.
- **Rule files are found by name and directory, whatever the census calls them:**
  `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`, `.goosehints`, `CLAUDE.md`,
  `CLAUDE.local.md`, `AGENTS.md`, `AGENT.md`, `GEMINI.md`, `.github/copilot-instructions.md`,
  and any file under `.cursor/rules/`, `.windsurf/rules/`, `.clinerules/`, `.roo/`,
  `.continue/rules/`, `.kiro/steering/`, `.claude/`, `.github/instructions/`,
  `.github/prompts/`, `.github/chatmodes/`, `.junie/`, `.amazonq/rules/` and
  `.augment/rules/`, at any depth. Other Markdown is not read. *Cost if wrong:* a new
  assistant's rule file is read as ordinary source (or not at all, if Markdown) until it is
  added to the list.
- **Escapes are `[U+XXXX]`, eight per run, then `[+N more]`.** Visible in every renderer,
  inside a code span in findings.md, plain text in SARIF and CSV, and never a newline, so a
  line number cited from an escaped prompt is the source's. *Cost if wrong:* a reader who
  needs the exact bytes of a long run opens the file.
- **Escaping happens at three shared points.** Prompts: `complete_structured`, the one
  function every model phase calls (extract, rollups, verify, compare, ask, `config check`),
  escapes the system prompt and every message, and returns the request unchanged when there
  is nothing to escape, so cache keys of ordinary requests do not move. Evidence:
  `Evidence.excerpt` and `note` are escaped by the schema, so no scanner or model finding,
  old artifact included, can carry raw characters into a document or export. Model text:
  `redact_model_text` escapes every string it redacts, which covers extractions, rollups and
  every finding the SARIF and CSV exports load. Verification compares a model's quote with the
  escaped source, as the model saw it. `PROMPT_VERSION` did not change; a unit's cache key
  gains a marker only when its text has hidden characters. Render's prose
  calls (`backend.complete` directly) escape their request with the same `escape_request`, and
  their text; the ask answer and its tool previews are escaped; and `render_document` escapes
  the whole rendered Markdown, so a path or name with a hidden character in any table reaches
  no document or export raw (review fix). *Cost if wrong:* an engagement extracted earlier
  keeps those extractions until extract reruns.
- **MCP configs that fetch code at launch are a medium review finding**, one per file with a
  line per server: `npx`/`bunx`/`pnpm dlx`/`yarn dlx`/`npm exec` with a package that has no
  exact version (`@latest` counts as none), `uvx`/`uv tool run`/`pipx run` without `==` or
  `@version`, and a shell command that pipes `curl` or `wget` into a shell. A command run
  through a shell wrapper (`cmd /c npx -y pkg`, `sh -c "uvx srv"`, `powershell -Command`) is
  judged as the command it runs (review fix). Local paths and
  servers given by `url` are not reported; only the command up to the package is shown, so
  arguments that carry tokens stay out of the report. *Cost if wrong:* a team that vets
  `@latest` on purpose gets a review line per server; a Docker image tag is not checked.

## AI services a tool uses (UNVAR-91)

- **One deterministic scanner with an inventory and four checks (owner's choice, option A).**
  The consultant needs to tell leadership which internal tools send data to which model
  provider, and the inheriting engineer where prompt injection and excessive agency start;
  both come from the code without a model. The provider, endpoint, model-id and framework
  tables in `scanners/ai_usage.py` are data, so a new provider is a table row. *Cost if
  wrong:* a provider missing from the tables is missed until it is added; extraction, told
  about each model call, can still name it.
- **The scan phase writes `inventory/ai-usage.json`, not the scanner.** No scanner wrote an
  artifact of its own before: scanners return findings, and the scan phase writes
  `scanner-findings.json`. The inventory is not a list of findings (a tool can use a model
  safely), so `ScanContext.inventory` carries it back and the scan phase writes it with its
  own inputs hash; it is one of the phase's outputs, so deleting it reruns the scan. A
  scanner failure leaves no file, which the documents show as "not checked" and which makes
  the scan rerun next time. *Cost if wrong:* a second scanner with an inventory needs the
  same two lines in the scan phase.
- **Low false positives over breadth.** Model ids count only in a file with a provider signal
  (an import, an endpoint or a client class), or on a `model` line when the id's pattern
  names its provider; call patterns shared with other APIs (`.messages.create(` is also
  Twilio's) count only beside that provider's import; a JavaScript-only package name
  (`ai`, `llamaindex`) imported in Python is the tool's own package, and so is
  django-haystack's `haystack.indexes`; a Django `model = "auth.User"`, a class name, or a
  bare `o1`/`o3` outside a `model` line of an AI file is not a model id. A loopback base URL
  (`http://localhost:8000`) is every web app's, so it names a local model server only beside
  another AI signal in the file (an SDK import or an OpenAI-compatible client), or when an
  OpenAI-style path (`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`) is built
  from it; Anthropic's `/v1/messages` and Ollama's own paths at another port count only
  beside another AI signal (both are common app routes). Data flow is per file, by
  assignment statement: lines inside open brackets, after a backslash or inside a
  multi-line string continue a statement, so a multi-line `def` signature, a keyword
  argument or column-0 text in a docstring is not a statement, and an assignment reads its
  continuation lines. A value lives from the line it is bound until an unconditional
  reassignment from untainted values (a statement at the same or a lower indentation with
  no line between them indented less, so an `else:` or another branch does not end it) or
  the end of its Python function. Each live name is followed to the next assignment that
  reads or binds it, over an index of the file's assignments built once, so the cost
  follows the names reached rather than the file's length per prompt line (a whole-file
  pass per line took minutes on a 15,000-line handler file), and a call's argument text
  stops at 4,000 characters (a minified line after 30 calls took 30 seconds). An SDK pointed at a gateway's endpoint (the OpenAI client at
  `localhost:11434`) is recorded as the gateway, via the SDK. *Cost if wrong:* flows across
  files and through function parameters are missed, and a value reassigned in a branch
  still counts (known issues).
- **Severities: output to eval/exec, a shell or SQL text is high; request input in a prompt
  is one medium review finding; tools beside powerful actions are medium; unbounded calls
  are low.** The first is code execution with the tool's privileges for whoever controls the
  model's input; the second is a list to confirm, like the route review finding; the owner
  asked to keep excessive agency modest. A call counts as bounded when it sets a token limit
  or spreads options it may hold, or when its file mentions a timeout anywhere or a token
  limit outside any call (a client default). *Cost if wrong:* a call bounded only in another
  file is reported, and a file-wide timeout hides an unbounded call beside it.
- **API keys stay with the secrets scanner; excerpts redact every credential shape we can
  recognise.** The inventory holds no excerpts and checks each model id against the secrets
  rules (and drops any with `://`). A finding excerpt is cut to 1,000 characters (which
  bounds the cost of the patterns), then redacted by the secrets rules and these shapes: a
  trailing comment; URL userinfo and query values (Gemini's `?key=`); the value of any name
  that mentions a key, token, secret, password, pass (also a name ending in it, `DBPASS`,
  `smtppass`), passphrase, pin, signature, auth, session or cookie, in code (`"x-api-key": KEY || "..."`, `"Authorization": "Bearer " + "..."`) or
  inside a string (`PGPASSWORD=...`, `"dbname=x password=..."`); env-lookup defaults and a
  fallback after an env-style constant; `auth=(...)` tuples and Basic auth arguments; the
  first argument to an AI client constructor (`OpenAI("...")`); `-p`, `-u user:pass`,
  `--password` and `--passphrase` on a command line, in shell text or as list-form
  arguments (`["-p", "..."]`); and any token of 12 or more characters with letters and
  digits inside a string literal unless it is a model id or a host name. *Cost if wrong:*
  this is not a guarantee. A credential with none of these shapes still shows: a short or
  letters-only value with no secret-like name beside it (`{"X-Upstream": "..."}`, a
  password passed positionally to a function that is not an AI client, a bare word in
  shell text, `redis-cli -a ...`, SQL `IDENTIFIED BY '...'`). An excerpt can also lose a
  harmless long identifier, or the value beside a name like `bypass`.

## CycloneDX SBOM and dependency licences (UNVAR-93)

- **SBOM export now, licences only online (owner's choice, option A).** `export --format
  cyclonedx` builds the document from `dependencies.json` and its stored advisories, so it runs
  offline and adds no osv-scanner call at export time. Licences come only from deps.dev, which
  osv-scanner reaches online (`--licenses` with no allowlist, plus `--all-packages` so packages
  without advisories are listed); offline nothing is filled in and the findings document and
  the SBOM's metadata say "licences: not checked". *Cost if wrong:* an air-gapped engagement
  never gets licences; the consultant runs the inventory online where the site allows it.
- **CycloneDX 1.6 JSON, written by hand, not by a library.** The document needs a few dozen
  fields, and a dependency would ship in the image for one export. The suite validates it
  against the vendored 1.6 schema (with its SPDX and JSF schemas) using `jsonschema`, a new
  dev-only dependency. Licences are one SPDX expression when every licence is a recognised
  identifier, else each by name, so an unrecognised string never fails the schema's SPDX
  enumeration. *Cost if wrong:* a field a consumer expects is missing until added here.
- **Components are the declared dependencies, then what online resolution and advisories add.**
  A declared dependency carries its exact version when its constraint pins one (or online
  resolution found exactly one), else its constraint as a property, and its manifest. Packages
  osv-scanner resolved online that no manifest declares, and packages an advisory names that
  none does, are listed at their resolved version so every vulnerability's `affects` points at
  a component. Packages join records by ecosystem, normalised name and folder, since a
  lockfile resolves the manifest beside it. *Cost if wrong:* a manifest in one folder resolved
  by a lockfile in another shows the package twice.
- **Package URLs for osv-scanner's other ecosystems too.** Packages only osv-scanner reports
  (RubyGems, Packagist, NuGet, Pub, Hex, from lockfiles or advisories) get their purl type
  (`gem`, `composer`, `nuget`, `pub`, `hex`); a go.mod requirement, pseudo-versions and
  `+incompatible` included, is always an exact version. Any other ecosystem's component has
  no purl rather than a guessed one. *Cost if wrong:* a component a consumer cannot match by
  purl.
- **The allowlist is Unvarnish's own, applied by the scanner.** It never reaches osv-scanner,
  whose verdict (`license_violations`) is ignored, and osv-scanner keeps getting Unvarnish's
  empty `--config`, so a `PackageOverrides` licence override or ignore in the vetted
  repository's `osv-scanner.toml` has no effect (as for advisories, UNVAR-66's principle).
  Changing the allowlist reruns the scan, not the lookup. *Cost if wrong:* none known.
- **Medium for a licence that cannot be met without a copyleft one, low for any other licence
  outside the allowlist or none deps.dev can name**, one finding per manifest and licence, in
  the compliance category, band M. A copyleft licence can reach the tool's own source when it
  is distributed, which is the client's question; an unlisted permissive licence needs a
  review, not a rewrite. *Cost if wrong:* a weak-copyleft package used unmodified (LGPL, MPL)
  reads medium; the consultant accepts it in `baseline.accepted`.
- **No `licences` default in the configuration, and the online lookup joins the inventory's
  hash.** A new default would change every engagement's inventory hash; the online marker
  reruns only online inventories, once, so they pick licences up. The new note is scanner
  text, so the scan reruns once everywhere (SCANNER_TEXT_VERSION 2026-11-24.3). *Cost if
  wrong:* one osv-scanner call per online tool on upgrade.

## Batch mode for verify and prose (UNVAR-94)

- **Only verify and the render prose calls go in batches (owner's choice, option B).**
  Extract needs each unit's neighbours summarised in order (spec §6.6), and the module and
  tool rollups wait on each other, so batching them would serialise a run on hour-long
  batches. Verify's calls are independent of each other, and so are a tool's prose blocks.
  `rollup_modules` stays synchronous: it is structured output feeding `rollup_tool`, not the
  prose path. *Cost if wrong:* extract, the bulk of a run's tokens, still costs the
  synchronous price; option A (every phase) is the follow-up in known-issues.
- **A batch fills the response cache; the phase then runs as it always does.** Each phase
  works out the exact first request its ordinary path would send (`first_request` for
  structured calls, `first_prose_requests` for prose), sends them in one batch with the
  request's cache key as the custom id, and writes each usable reply into the response cache.
  The workers then find their first call answered there. Anything the batch could not answer
  (errored, expired, canceled, refused, empty, cut off, or a reply that fails validation)
  goes through the ordinary path: retried as a call, and recorded in `failures.json` if that
  fails too, never dropped. One code path produces the artifacts, so a batched run's are the
  same as a synchronous run's on the same replies. *Cost if wrong:* a request the batch
  missed costs the synchronous price; on a mostly failing batch the run pays twice for those.
- **The batch id is kept until its results are in the cache.** `analysis/batches/<phase>.json`
  holds the submitted batch ids and their requests' cache keys (no request content, no key).
  A run stopped while a batch is in progress collects the same batch on the next run and
  never sends its requests in a second batch. Each batch leaves the file as soon as its
  results are in the cache, so a stop between two batches of one phase never has the next
  run collect, and bill, the first one again; the file is deleted once all are in.
  A stored batch the API no longer returns (results are kept 29 days) is dropped and its
  requests go in a new batch. *Cost if wrong:* a stop in the instant between the API
  accepting a batch and the file being written pays for that batch twice.
- **The budget cap is checked once, before a batch is submitted, and the batch's usage counts
  after its replies are used.** A batch is one spend that cannot stop half way; counting it
  before the workers ran would throw away replies already paid for. Each batch's usage
  reaches the ledger as soon as it is collected, even when a later batch of the same phase
  fails, and the in-run budget counts it whether the phase ends normally or raises. *Cost if wrong:* a run
  can pass `budget.max_tokens` by one phase's batch; the next phase stops as usual.
- **Batch usage is a separate ledger entry, marked `batch`, priced at half.** `cost` shows
  such an entry as `<phase> (batch)` and prices it at `BATCH_RATE` (0.5); `run --dry-run`
  prices a batched phase's estimate at the same rate. Cache reads and writes inside a batch
  get the same discount, as Anthropic bills them. *Cost if wrong:* if the provider's
  discount changes, estimates and the ledger are off until `BATCH_RATE` follows it.
- **`batch: true` on an `openai_compatible` backend is a configuration error**, not ignored:
  a consultant who asked for half-price runs must not get full-price ones silently.
  `config check` prints one notice line per batch backend: the provider keeps batch results
  for 29 days and batches are not eligible for zero data retention. *Cost if wrong:* none
  known; a client with a zero-retention agreement leaves batch mode off.
- **Polling waits in one-second steps of an injected sleeper, every 30 seconds.** Ctrl-C stops
  the wait at once and leaves the batch to resume; tests never sleep. There is no local
  timeout: the API ends every batch within 24 hours, expiring what it did not process. A
  rate-limited status check (HTTP 429) counts as "still in progress", never as the batch's
  failure: dropping the batch would send its requests again and pay for them twice. A
  rate-limited results download is tried again a poll later (up to 10 times, then the run
  stops and the next run collects the batch). Any other non-fatal error reading a batch, new
  or stored, drops that batch and sends its uncollected requests as ordinary calls; the phase
  still ends normally.

## Empty header fields (UNVAR-85)

- **A missing client or firm is left out of the header, not shown as a dash.** The
  comparison keeps "Engagement" in its title when there is no client, because a title needs
  a noun. The template change reruns the render phase once on every engagement. *Cost if
  wrong:* a reader of a document without a client cannot tell whether the field was
  forgotten; `init` now says so at the start instead.

## Opengrep SAST scanner (UNVAR-89)

- **Bring your own rules; nothing bundled (owner's choice: bundle a rule set only if its
  licence allows redistribution, otherwise this first).** Superseded by UNVAR-254, below: the
  image now carries Opengrep and the package our own rules. The licence finding stands and is
  why those rules are our own. The opengrep/opengrep-rules
  repository's LICENSE (read 2026-11-23) is the semgrep-rules licence: LGPL 2.1 with the
  "Commons Clause" License Condition v1.0, licensor Semgrep, Inc. The clause withholds the
  right to "Sell", defined as providing to third parties, for a fee, "a product or service
  whose value derives, entirely or substantially, from the functionality of the Software",
  expressly including consulting and support fees. Unvarnish is a consultant's paid
  review tool, so shipping those rules in the image is at best unclear; the Dockerfile, site
  kit and CI are unchanged and the consultant supplies a rules directory. Latest Opengrep
  release seen: 2.0.0 (13 November 2026, GitHub releases page). *Cost if wrong:* if the
  clause does not reach this use, a scan without the consultant's own rules finds no
  code-level flaws that bundled rules would have; bundling is a later, separate change.
- **Local rules only.** `scanners.sast.rules` must be a local directory holding `.yml` or
  `.yaml` files; `auto`, registry names and URLs are refused before Opengrep starts, and its
  absolute path is what Opengrep sees. *Cost if wrong:* a consultant who wants a registry
  pack downloads it into a folder first.
- **Offline flags from Opengrep's source, not its docs.** Opengrep's `scan` command has no
  `--metrics` flag (passing one fails the run) and accepts `--disable-version-check` as an
  inert flag kept for Semgrep compatibility; both read from `Scan_CLI.ml` and
  `CLI_common.ml` on main. Unvarnish passes `--disable-version-check` and no `--metrics`.
  *Cost if wrong:* a release that rejects the flag turns the scan into a "not checked" note.
- **The vetted repository's ignore rules never apply.** Opengrep runs with `--no-git-ignore`,
  `--x-ignore-semgrepignore-files` and `--disable-nosem`, in an empty temp folder (the
  gitleaks lesson of UNVAR-66), and Unvarnish's census filters the results. Ignore files and
  `nosem` comments are reported as one low "Opengrep suppressions in the source" finding,
  low because they are disregarded (gitleaks' `.gitleaksignore` is medium because it still
  applies). *Cost if wrong:* results in gitignored files the census would also exclude are
  dropped anyway; a nosem comment that marks a confirmed false positive still costs a review.
- **One finding per rule.** Rule id goes in a `group:` tag with a `count:`, so the re-audit
  delta matches it by scanner and rule (UNVAR-49) and reports a changed count. Severity maps
  `ERROR` to high, `WARNING` to medium, `INFO` to low (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW` too);
  category follows the rule's `metadata.category`, security by default. Effort band M per
  rule, S for the suppression finding. *Cost if wrong:* a rule with hundreds of matches is
  one finding with a long count, which is the intent.
- **The scan's inputs include the rule files and whether `opengrep` is on PATH**, so editing
  rules or installing Opengrep rescans; the Opengrep version is not included (it is since
  UNVAR-254). No scanner
  text version bump: the new scanner name already changes every scan's inputs hash.
  *Cost if wrong:* an Opengrep upgrade keeps an older scan until `--force`.

## The bundled Opengrep rules (UNVAR-254)

- **Unvarnish ships its own rules, on by default; this supersedes "nothing bundled"
  (UNVAR-89).** 46 rules for Python, JavaScript and TypeScript, Go, Java, C# and PHP, in
  `src/unvarnish/scanners/sast_rules/`, under this repository's Apache-2.0 licence. They were
  written from the documentation of the languages and frameworks they name. No rule text or
  structure comes from the semgrep-rules or opengrep-rules repositories, whose licence
  (UNVAR-89) does not clearly allow it. `rules` adds the consultant's own; `bundled: false`
  turns ours off. *Cost if wrong:* a rule set of ours is
  smaller than the public ones, so a flaw only those find needs the consultant's own `rules`.
- **Opengrep is in the image: release 2.2.0, unmodified, under the GNU LGPL, version 2.1.**
  Unvarnish runs it as a separate program and changes nothing in it. Source at the tag:
  https://github.com/opengrep/opengrep/tree/v2.2.0. The image holds its LICENSE beside the other
  licences, `docker/opengrep-LICENSE` is the copy, and `NOTICE` says the same. *Cost if wrong:*
  about 160 MB per image.
- **One pin file and one installer.** Opengrep publishes binaries, not an image, so
  `docker/opengrep.txt` holds the version and a SHA-256 for each architecture, and
  `docker/install-opengrep.sh` downloads, checks and installs it for both the Dockerfile and
  CI's `test` job. A mismatch fails the build. Dependabot does not read the file. *Cost if
  wrong:* a new release waits until someone bumps the pin by hand (`docs/operations.md`).
- **Eight flaws per language: SQL, OS commands and code built from request input, unsafe
  deserialisation, a file path and a URL from the request, TLS verification off, and MD5 or
  SHA-1 for passwords.** Two languages lack an API, and no rule pretends otherwise. *Go* has no
  `eval` in its standard library, and `encoding/gob`, `encoding/json` and `encoding/xml` only
  fill the type the program gives them, so Go has neither `code-injection` nor
  `unsafe-deserialization`: six rules. *JavaScript's* `JSON.parse` runs nothing either, so its
  `unsafe-deserialization` rule covers npm packages that do (`node-serialize`, `funcster`, and
  `js-yaml` with its full schema). *Cost if wrong:* a Go interpreter or decoder from a third
  party (`yaegi`, `goja`) fed request input is not reported.
- **Request input is the source; severity follows the flaw.** The first six flaws are taint
  rules (`mode: taint`) whose sources are what a framework reads from a request, never any
  function argument, and are `ERROR` (high). TLS off is a plain pattern; the password-hash rule
  follows a value named as a password. Both are `WARNING` (medium). A parameterised query, a quoted argument, a base name, a
  number or an allow-list check stops the match. *Cost if wrong:* input from a queue, a file
  or the command line reaching SQL is not reported by these rules.
- **CWE-295 and CWE-916 are in a tuple of their own, `CWE_SAST_IDS`.** `CWE_IDS` is the enum
  every model prompt offers, so adding them there would change every prompt and re-extract
  every engagement for two ids only these rules use. The test on the rules accepts both
  lists. *Cost if wrong:* a model finding about certificate checks cannot carry CWE-295.
- **Cross-file tracking through `options: {interfile: true}` and `--enable-interfile`.** The
  option is accepted by the releases tried on both sides of 2.0 (1.27.1 and 2.2.0); the other
  spelling, `taint_interfile`, makes 1.27.1 refuse the whole file. The flag is passed only from
  2.0, since older releases refuse it, and a version that cannot be read counts as old. The
  run then says the interfile rules did not run. A cross-file run that fails or takes more
  than 15 minutes is done again within each file, with the same note. *Cost if wrong:* a very
  large repository spends those 15 minutes before its within-file results.
- **Opengrep's warning about its search depth is not repeated.** 2.2.0 follows calls three
  deep and warns, once per rule, that calls go further, which is so on most repositories. It
  is a limit of the method and is in `docs/known-issues.md`; as a note on every run it would
  hide the errors that matter. *Cost if wrong:* a reader who sees only the findings document
  is not told of the limit.
- **The two rule sets run as two Opengrep processes.** Opengrep refuses a whole run for one bad
  rule file, so the consultant's folder must not be able to stop ours, and the process says
  whose a result is, never its id. A rule of theirs that carries one of our ids is reported as
  `client.<id>`. *Cost if wrong:* a scan with `rules` set parses the source twice.
- **Opengrep is told to skip dependency folders (`--exclude`, the inventory's
  `VENDORED_DIRS`), unless the source itself lies under one.** Their results were never cited,
  and 1,500 small files in a `node_modules` took a cross-file run from under a second to a
  minute. Opengrep 1.x matches the whole path, hence the exception. *Cost if wrong:* input that
  passes through a vendored helper is not followed.
- **Opengrep's log and temporary files go in the run's temporary folder.** Release 1.27.1
  writes a debug log that quotes the scanned source to `~/.opengrep/semgrep.log`, which would
  outlive the engagement. *Cost if wrong:* that log is gone when someone debugs Opengrep.
- **The bundled rules run from a copy in the run's temporary folder.** Opengrep puts the whole
  `--config` path before each rule id, so a relative path of a fixed name gives a fixed prefix,
  which is stripped: ids, fingerprints and finding ids are the same for every install. *Cost if
  wrong:* a few small files copied per scan.
- **A place cites where its input was read, as evidence after it.** The first source in
  Opengrep's trace becomes a second evidence when it is another line in a file the scan covers.
  Its excerpt is the source line, read and redacted like any other; the trace's own text is raw
  and unused. `max_evidence` and "matched N places" count the flagged places, not their sources.
  *Cost if wrong:* a flow with several sources names only the first.
- **The scan's inputs now include Opengrep's version, both rule sets and `bundled`.** The
  version is asked once per process for each binary. *Cost if wrong:* one more scan after an
  upgrade, with no model call.
- **`doctor` shows Opengrep and the rule count by default, and Opengrep is needed only with
  `rules` set.** A native install without it still passes: the run says `sast: not checked
  (opengrep not installed)`. CI requires both rows to be present in the image. This replaces
  UNVAR-145's "only when `rules` is set". *Cost if wrong:* a consultant who overlooks an
  optional absent row gets no code-level flaws, and the findings document says so.
- **The real-binary tests skip without Opengrep and fail in CI.** `UNVARNISH_REQUIRE_OPENGREP`,
  set in CI's `test` job after it installs the pinned binary, turns a missing one into a
  failure. *Cost if wrong:* a local run without Opengrep does not test the rules.

## Sensitive data by field name (UNVAR-100)

- **Deterministic name patterns only (owner's choice, option A).** The data inventory in
  requirements.md is model-written and has no sensitivity classes or map of where data
  goes. A pass over declared structures (SQL `CREATE TABLE` and `ALTER TABLE ... ADD`, in
  `.sql` files and in SQL strings in any source file; Django, SQLAlchemy, SQLModel,
  Pydantic, dataclass, attrs, TypedDict, NamedTuple and MongoEngine classes, read with
  Python's `ast`; Django and Alembic migrations; Prisma models; TypeScript interfaces and
  object types, TypeORM entities; Mongoose, Zod and Drizzle schemas) matches each field
  name against a pattern set. *Cost if wrong:* a name that says nothing (`notes`, `data`)
  hides what it holds, and a structure declared in another form is not read; the section
  says both under "Not analysed".
- **A registered scanner whose output is an inventory, not an analysis step.** The ticket
  wants it in `unvarnish scanners list` and configured under `scanners.sensitive_data`, and
  the scan phase already writes a scanner's inventory beside the findings (UNVAR-91's
  `ScanContext.inventory`). The scan phase now has a table of inventory scanners
  (`INVENTORIES`: ai_usage, sensitive_data), so `inventory/sensitive-data.json` is one of its
  outputs, is written with its inputs hash and is deleted when the scanner does not run or
  fails (the document then says "Not checked"). The scanner returns no findings and has no
  effort rules: a field holding personal data is not a defect. *Cost if wrong:* if the
  owner wants findings (say, card numbers stored in the clear), they are a later rule over
  the same inventory; an analysis step would have needed its own config key and listing.
- **Words, not substrings.** A name is split into words at `_`, `-`, digits and camelCase
  humps, and a pattern matches when its words appear next to each other in order (the last
  one may be plural, and all of them may be joined, so `firstname` matches "first name").
  `user_agent`, `email_template`, `health_check` and `minor_version` are in the `ignore`
  list, and a name ending in a descriptive word (`template`, `check`, `label`, `regex`,
  `format`, `enabled`, ...) is never classified. Bare words that are common outside personal
  data are left out of the bundled set (`name`, `token`, `child`, `children`, `parent`,
  `location`, `mobile`, `age`, `health`, and `minor`, which is also money in minor units
  and a version part; `is_minor`, `minor_flag`, `is_child`, `under_13` count instead), and
  the section's "Not analysed" list names them, so "none found" is not read as "no personal
  data". Per-class `exclude` lists stop `mac_address`
  or `server_address` counting as contact details. Only declared structures are read, never
  variables or function parameters. A name may match more than one class
  (`billing_address` is payment and contact details). *Cost if wrong:* a `name` or
  `children` column holding personal data is missed until the consultant adds a pattern.
- **The pattern set is data in the package and an ordinary scanner option.**
  `src/unvarnish/scanners/sensitive_data.yaml` is loaded into the default value of
  `scanners.sensitive_data.patterns`, so engagement.yaml merges into it with the same deep
  merge as every option (a mapping merges key by key, a list replaces its list), its
  change reruns the scan through the scan's options hash, and `config check` and the
  scanner itself reject a malformed override naming the key. `scanners list` shows the
  number of classes in the option column and the full set in effect below the table, not a
  dump of the mapping in one cell. *Cost if wrong:* a consultant who wants to drop one term
  from a bundled class restates that class's terms.
- **The destinations table is a join, never a trace.** Rows are the tool model's outbound
  external systems (`outbound` or `both`; inbound systems are not destinations) and the
  ai_usage scanner's providers. Two columns join them to the stores: the stores declared
  in a file the destination's code is in (tool model modules, AI service paths), and the
  tool model's data flows whose target is the destination's name. Without a model the
  section still renders from the scan, with the AI providers alone and a sentence saying
  external systems are not included; without a model requirements.md is written only when
  the scan found a field, so a tool with nothing to report still gets findings.md alone.
  *Cost if wrong:* a store and a destination in different files show no link even when
  data flows between them; the table says it is not a trace of which field goes where.
- **Wording.** The section says field names "suggest" a class, that classification is by
  name alone, that no data values were read, that it is not a legal or regulatory
  classification, and what was not analysed (uninformative names, other declaration forms,
  languages whose structures are not read with their file counts, files that could not be
  parsed, tests unless `include_tests`, and the path from store to destination).
  This PR waits for the owner's merge because it adds data-protection wording to a client
  deliverable. *Cost if wrong:* the wording is in `requirements.md.j2`, one template edit.
- **Only source code, SQL and Prisma files are opened (review).** (For data files,
  superseded by "Data and model files committed with the code (UNVAR-231)".) The pass opens
  a file for declarations only when it is in a programming language (SQL included) or is a
  `.prisma` schema: never data files (`.csv`, `.jsonl` and other data extensions, or text with no known language),
  configuration (JSON, YAML, XML, TOML, INI, `.env`, HCL), documents or notebooks, whose
  saved outputs can hold data. In `.sql` files, `COPY ... FROM stdin` rows (to their `\.`
  line) are blanked first, so an apostrophe in a row cannot invert which text counts as a
  string (psql's `\copy ... from stdin` too), then string literals, then
  `INSERT`/`REPLACE INTO` statements (a double-quoted value with a `;` does not end one
  early). String literals are read two ways, standard (`'it''s'`, a string may end in `\`)
  and backslash-escaped (MySQL, Postgres `E''`: `'O\'Brien'`); a reading that leaves a
  string open at the end of the file is dropped, and when neither or both close every
  string, text either reading puts in a string is blanked. Only `CREATE TABLE`
  and `ALTER TABLE ... ADD` are parsed. That keeps the section's "no data values were
  read" sentence true as written. *Cost if wrong:* a schema or migration kept in YAML or
  JSON (Liquibase, Hasura) is not read; the section lists it under "Not analysed".
- **Hostile input costs linear time (review).** The pass reads code the client wrote, so a
  file must not be able to hang a run: the regular expressions bound the gap between a
  declaration's name and its brace (300 characters) instead of nesting lazy repeats, a
  property match allows at most 8 decorators and 4 modifiers, each matching one way only
  (a decorator or name is length-capped and never cut short, and no two whitespace runs
  meet), and stops at the body's end, one
  file's bodies share a budget of four times its length, Python names are read from the
  syntax tree without `ast.unparse`, and a parser error (syntax, recursion or memory limit)
  costs that file alone, listed as not parsed. *Cost if wrong:* a generic or `extends`
  clause over 300 characters hides that interface.
- **"Stores or handles", from the inventory (review).** Each field records whether its
  store persists data (a table, an ORM model, a document schema) or describes it in memory
  or in transit (a TypeScript type, a Pydantic model, a Zod schema). The lead sentence says
  "stores", "handles" or "stores or handles" from those counts, never "holds", which would
  claim storage the code may not do. Names from the client's code go through `code_span`,
  so a backtick in a name cannot end its span. *Cost if wrong:* a type that mirrors a table
  counts as handled, not stored; the table's own declaration says stored.
- **No prose without model inputs (review).** With a model configured but no
  capabilities.json (a budget stop before the tool rollup), requirements.md holds the
  sensitive data section alone; its prose blocks are not shown there, so the render phase
  does not ask the model for them. *Cost if wrong:* none; those blocks had no facts to
  write from.

## Offline readiness check and bundled exploit data (UNVAR-101)

- **One `doctor` command, plus exploit data in the image and site kit (owner's choice,
  option A).** Each data set is located by the module a run reads it with (`analysis.eol`,
  `analysis.vulndata`, `analysis.advisories`, `analysis.treesitter`) and each tool by the same
  `which` and version checks `export` uses, so the check cannot disagree with a run about where
  a bundle lives or which pandoc is too old. *Cost if wrong:* none known.
- **Exit 1 only when something needed is absent, partial, unreadable or too old; stale data
  passes.** A run uses old data with a note, so stale is a warning in the table, not a failure;
  `docs/operations.md` ("Before you travel") tells the operator to refresh every stale row.
  Exit 2 is kept for an unreadable engagement, as elsewhere. *Cost if wrong:* a script that
  gates on the exit code ships a month-old kit; it can read `--json` and test `status`.
- **Outside an engagement, `doctor` judges against a new engagement's defaults** rather than
  refusing or passing everything: a laptop check before `init` is the common case, and the
  defaults are what `init` writes. An explicit `-e` that is not an engagement is an error (2).
  *Cost if wrong:* a machine meant only for HTML export fails on a missing weasyprint; `--json`
  shows that row alone failed.
- **The offline OSV databases are held to the exploit data's age limit**
  (`scanners.dependencies.max_data_age_days`, default 30) in `doctor` only: they are the same
  scanner's advisory data and have no limit of their own, and a run does not note their age.
  *Cost if wrong:* `doctor` calls a deliberately old database stale; raise the limit.
- **`--probe-backend` is a plain unauthenticated GET of each backend's models listing**
  (`<base_url>/models`, or Anthropic's `/v1/models`), counting any HTTP answer, a 401
  included, as reachable. It answers "can this machine reach the server" without a key,
  without tokens and without the cost ledger; `config check` remains the test of the key and
  the model. Without the flag nothing opens a socket (a test makes every connect raise).
  *Cost if wrong:* a proxy that answers for an unreachable host reads as reachable;
  `config check` still fails then.
- **The image writes `vulndata.gz` into `/opt/eol` and sets no `UNVARNISH_VULNDATA_DIR`**, so
  the folder a run reads by default holds both bundles and the existing `-v ...:/opt/eol`
  refresh covers both. The build step mirrors the end-of-life one: `EXPLOIT_DATA=fetch` (the
  default) fails the build when a feed fails, `skip` builds without it, anything else fails.
  CI's docker job prints both bundles' dates, runs `doctor --json` in the image, and builds
  once more with both skip arguments. *Cost if wrong:* about 3 MB per image and two more
  downloads per build; a CISA or FIRST outage fails the image build, as an endoflife.date
  outage already does (build with `EXPLOIT_DATA=skip` meanwhile).
- **Opengrep and the sast rules folder are rows only when `scanners.sast.rules` is set
  (UNVAR-145)** (since UNVAR-254 the image carries Opengrep, and its row and the bundled rules'
  always show), rather than rows marked "not needed" otherwise. CI's image check rejects any
  row but the OSV databases that is not `present`, whether or not it is needed, and the image
  carries no Opengrep and no rules, so a not-needed absent row would fail it (PR 93 did,
  and was reverted). A test mirrors that check against the defaults, so the next row that is
  absent by default fails a unit test first. *Cost if wrong:* a consultant who has not set
  `rules` is not told Opengrep exists; the run's "Not analysed" note still says
  `sast: not checked`, and README's scanner table names it.

## Doctor repeats the command of every item that is not simply present (UNVAR-241)

- **Stale items, and absent or unreadable ones the engagement does not need, get their command
  on a line of its own below the table.** UNVAR-147 did this only for items that stop a run,
  so at 80 columns a stale OSV database still showed its refresh command only in the table,
  broken inside its flags. An item that is present repeats no command there, only its note
  when it has one. *Cost if wrong:* someone who turned a scanner off on purpose reads one more
  line per absent item.

## Leadership brief (UNVAR-99)

- **A separate `comparison/brief.md`, not a section of comparison.md (owner's choice, option
  A).** Leadership can be handed it without the engineering sections. It is rendered by its own
  engagement phase, `render_brief`, after `render_comparison`. *Cost if wrong:* one more file
  in `comparison/` and one more `--doc` value to know about.
- **Numbers from each tool's artifacts, not from comparison.json.** The brief needs the
  findings themselves (the ten most severe, the buckets), which comparison.json does not hold,
  so it reads `census.json`, `scanner-findings.json`, `findings.json`, `dependencies.json` and
  `delta.json` per tool and counts them with the same helpers as `findings.md` and the risk
  table (`merged_findings`, `risk_row`, `eol_counts`, `effort_counts`). It therefore renders
  even when compare's model calls failed or stopped for budget (`runs_after_stop`); a compare
  that fails outright still skips it. *Cost if wrong:* if the two documents' inputs drift (a
  tool rerun between compare and a later brief), the brief is the fresher one; both rerun on
  the next `compare`.
- **Action-plan buckets from severity and effort band only.** Critical: fix now, whatever
  the effort (a large job is a reason to start, not to wait). High: fix now at S or M, fix
  before scaling at L or XL. A high finding with no band is fix now: an unknown effort is not
  evidence of a large job, and the stricter bucket is the safer default. Medium: fix before
  scaling, whatever the effort. Low and info: accept (on record, or fix when the code is next
  changed). No setting changes the rule; a consultant moves a finding by changing its band or
  severity. *Cost if wrong:* a critical XL item sits in "fix now" beside quick fixes, and the
  fix-now engineer-days can be large; the per-bucket effort column shows that.
- **"Credential-like values" are the secrets scanner's findings**, split into working tree and
  git history only, matching the "Secrets" row of `findings.md`; browser-exposed credentials
  (client_exposure) are a separate row because one value can be counted by both scanners.
  *Cost if wrong:* a reader adds the two rows and over-counts; the rows are labelled apart.
  **Superseded 2026-12-10 (UNVAR-188): the secrets scanner's credential matches only.** The
  count took every secrets finding, so a repository whose only secrets finding was "Scanner
  suppression files in the source" (a `.gitleaksignore`) showed one credential-like value
  in the risk row, `findings.md`, the brief and the summaries' facts. A finding now counts
  when it is the secrets scanner's and carries the `gitleaks` tag or a built-in rule's name
  (an allowlist built from `RULES`, so a new rule counts without a second edit); one helper,
  `scanners.secrets.credential_counts`, serves `risk_row` and `build_findings_context`, and
  the reviewer's dismissals still come off first. The executive and portfolio summary blocks
  say a secret is present only when the count is above zero, unless a listed finding (a model
  finding, say) itself reports one, so `PROSE_PROMPT_VERSION`
  moves to 2026-12-10.1 and every document's prose re-renders; a new `RISK_ROW_VERSION` in
  compare's hash recomputes stored risk tables (not `VERDICT_RULES_VERSION`: no verdict
  rule changed). *Cost if wrong:* a secrets finding with neither tag drops out of the count:
  a future secrets check that is not a `RULES` entry or gitleaks (a test pins every built-in
  name), and findings in very old or hand-edited `scanner_findings.json` artifacts that
  carry no rule tag, which now count 0 until the tool is rescanned. A gitleaks match the
  repository lists in `.gitleaksignore`, rated low, still counts (known issues).
- **The ten most severe findings in a fixed order:** severity, known exploited and EPSS,
  scanner before model (as `findings.md`), then the tools' order in `engagement.yaml`,
  path, line and title, so the same findings always give the same ten whatever order the
  artifacts list them in. *Cost if wrong:* at equal severity the first-listed tool fills
  the ten first; the per-tool row still shows every tool's counts.
- **A measure not checked for every tool is summed over the checked tools and says so**
  ("1 (1 of 2 tools checked)"), never filled in as zero. *Cost if wrong:* none known.
- **One new prose block, `portfolio_summary`, with no `PROSE_PROMPT_VERSION` bump.** The
  system prompt and the existing blocks are unchanged, so the existing documents' prose would
  come out the same; bumping would re-render every tool's prose. The block asks for
  severity counts only for all tools together, so the existing severity-count check holds
  against the totals. *Cost if wrong:* none for cached text; the brief's own hash covers the
  template.

## Deployment exposure scanner (UNVAR-98)

- **Own offline rules, YAML and regex, no new dependency (owner's choice, option A).** Compose
  and Kubernetes are read with PyYAML's node tree (`yaml.compose_all` with the safe loader),
  which keeps line numbers and never constructs objects; merge keys (`<<: *anchor`) are
  resolved by hand. Dockerfiles and Terraform are line-scanned: HCL with a small brace and
  string tracker that skips comments and heredoc bodies. *Cost if wrong:* HCL that only a
  real parser reads (variables, modules, generated JSON) is missed; a dependency such as
  `python-hcl2` or a checkov/trivy binary would cover more at the price of an install.
- **Severity is a table in the scanner (`RULES`), listed by `unvarnish scanners list`.**
  Database port on all interfaces, privileged containers, the Docker socket, literal
  passwords, secrets baked into an image, open ingress and public storage are high; other
  published ports, host networking, root users, `ADD <url>`, password fallbacks, secret build
  arguments and missing limits are medium; `latest` images are low. Kubernetes (UNVAR-144):
  a LoadBalancer or NodePort Service is high on a database port (`port`, or a numeric
  `targetPort`, by the Compose list) and medium otherwise, like a Compose port; `hostPID` and
  `hostIPC` are medium like `hostNetwork` (a shared node namespace); a `hostPath` volume, an
  added `SYS_ADMIN` or `ALL` capability and a literal Secret value are high like the Docker
  socket, a privileged container and a literal password. Every non-empty key of a Secret's
  `stringData` and `data` counts, except a whole `${VAR}` placeholder (its `:-` fallback is
  still redacted elsewhere), any value containing `{{` (a Helm template) and a switch
  (`"true"`). The excerpt is cut on the key's own line from its column, and withheld when the
  cut would fall inside a known value. Severity is not
  configurable; effort bands are (`scanners.deployment_exposure.effort`). Each rule has a
  category (security; public storage is data handling, missing limits reliability, floating
  images dependency). A CWE id per rule (UNVAR-95) is one more field on `Rule`. *Cost if
  wrong:* a consultant who disagrees with a severity edits the finding in the report.
- **One finding per rule, grouped with `group:<rule>` and `count:<n>` tags**, so the re-audit
  delta matches it by rule and reports a changed count, as for sast. *Cost if wrong:* one
  rule with many places is one long finding, which is the intent.
- **Avoiding false positives:** a port bound to a loopback or a single address, or to an
  address set by a variable without a default, is not reported; a published port is a
  database port by its container port or by the image name. Only the final Dockerfile stage
  is judged, and a stage built `FROM` an earlier stage inherits its `USER`. `ADD
  --checksum=` is accepted. Secret names exclude `_FILE`, `_PATH`, `_URL`, `_NAME`, `_TTL`
  and switches such as `MYSQL_ALLOW_EMPTY_PASSWORD`. Terraform ingress limited to ports 80
  and 443 is not reported, egress never is, and a bucket policy with `Principal: "*"` and a
  `Condition` is not reported. *Cost if wrong:* a database published on an unusual port from
  an unknown image is reported as an ordinary port (medium, not high).
- **Strict redaction.** A secret's excerpt is cut after its key (`KEY=…[redacted N chars]`)
  rather than searched and replaced, so an escaped or multi-line value cannot survive; every
  other excerpt drops comments, masks URL passwords and values after secret-named keys, and
  runs through the secrets redactor. Every credential value the scanner finds in a file is
  redacted from every excerpt of that file, not only its own: a flow-style Compose line or a
  multi-pair `ENV` can hold several, and the text before one key is another's value. Values
  after any name `is_secret_name` accepts (`DB_PASS`, `AUTH_KEY`), a one-line Kubernetes
  `{name: X_PASSWORD, value: ...}` entry and a URL's user part (`https://<token>@host`) are
  masked too, as are a URL's whole user information, user and password, up to the last `@`
  before the host (`redis://:pw@h`, `postgres://u:p@ss@h`, `https://<token>:x-oauth-basic@h`,
  where the user is the token), the value of a secret-named command-line flag
  (`--password x`), a one-line env entry in either order, and `#` (also straight after a
  closing quote), `//` and `/*` comments. A secret-named `ENV`/`ARG` whose value holds a `$`
  (`ENV DB_PASSWORD Pa$$word`) is cut after its key like a literal. Values under 8
  characters are replaced only where they stand as a whole word, so a password `a` does not
  turn every excerpt into `[line redacted]`. Notes are built from names (service, key,
  container, resource) and are not searched for the file's values, only by the pattern
  redactor: a password `postgres` on a service named `postgres` leaves the service's name
  in the note, while the value stays masked in the excerpt. *Cost if wrong:* an excerpt
  shows less than the line; a value that is also used as a name appears as that name.
- **Hostile input is bounded, not trusted.** An excerpt is made from the line's first 800
  characters, the cut moved past any known value that crosses it, and only the values found
  there are replaced, so a line holding thousands of values stays linear; `ENV`/`ARG`
  arguments over 64 KiB are split on whitespace instead of by `shlex`; YAML merge keys read
  each anchor once, and a file whose aliases and merge keys need more than 200,000 node
  visits is reported as not parsed. Dockerfile stages are looked up by name and an
  instruction's lines indexed once. In Terraform, a `resource`, `data`, `module`, `variable`
  or `output` header in column 0 closes whatever an unbalanced brace left open, only a
  top-level `resource` block is checked as a resource (so bodies never overlap), and port
  numbers over six digits are not ports. *Cost if wrong:* a giant generated manifest is
  noted as unparsed rather than checked; an indented `resource` block is not checked.
- **What was checked is recorded in the scan artifact (`coverage`, files per family)** so
  architecture.md can say which deployment files were read without reading the source again.
  No scanner text version bump: the new scanner name already changes every scan's inputs
  hash, and its options are hashed with every other scanner's.

- **Evidence notes are flattened to one line, not escaped (UNVAR-107).** The note sits
  mid-line after the path, so joining its lines is enough to stop any of it opening a block;
  `inert_block` would leave blank lines and backslashes in a parenthesis. A note with no line
  break is returned unchanged, so scanner notes render byte for byte as before. The change is
  in `findings.md.j2`, so its hash re-renders stale documents with no prose or version bump.
  *Cost if wrong:* a note that was meant to span lines reads as one run-on line.
- **Credentials in a dependency's URL are masked where the dependency record is built**, in
  `parse_manifests` for every manifest type, with the same `mask_userinfo` the findings
  document uses (`https://***@host/...`). One place covers `dependencies.json` and the SBOM,
  and every scanner and document that reads that artifact; `ask` indexes no dependency
  record, and no consumer needs the raw URL (osv-scanner reads the manifests themselves).
  Pinned detection reads the masked text, and the mask keeps the scheme and everything after
  the userinfo, so no pinned or unpinned verdict changes. A constant mixed into the
  inventory's inputs hash makes an older inventory, which holds the secret, rerun once.
  *Cost if wrong:* a user:password form the pattern misses stays in the artifacts; the manifest
  itself still holds it, and the secrets scanner reports it there.
- **The userinfo mask reads the authority first, then falls back to the last "@" (UNVAR-108).**
  The old pattern stopped at a password's first raw "@" and left the rest of it in the text.
  It now takes the last "@" before the path, as a URL parser does, so a VCS `@<rev>` keeps its
  host; with no "@" before the path it is greedy to the last "@" as before, so a raw "/" in a
  password still goes whole. `SCANNER_TEXT_VERSION` is bumped because hardcoded-infrastructure
  notes use the same mask. *Cost if wrong:* a password with both a raw "@" and a raw "/" (not
  a URL any client accepts) keeps its part after the "@".

- **An ambiguous Dockerfile `ENV` or `ARG` parse withholds the line (UNVAR-156).** The
  excerpt is cut after the key on the key's own line, which is safe only when the value read
  and the text on that line agree. A mixed form (`ENV A=x DB_PASSWORD value`) read every
  word as a key, so the value showed after a value-less key; a value continued across lines
  was not on the line cut. Docker refuses the mixed form, so the words after its first bare
  key are read as that key's value (the legacy form's reading), which reports the value as a
  literal; a later `K=V` among those words whose key names a secret or whose value holds a
  URL password is reported as well, so a stray word never hides one (`ENV A=x B
  DB_PASSWORD=...`). Continued lines are joined as Docker joins them, and when any word
  crosses a line start (only an unescaped, unquoted space, tab, CR or LF breaks a word, as
  for shlex; an escaped space, NBSP, `\v` or `\f` does not), or the instruction is in the
  mixed form, every
  hit from it shows `[line redacted]`, as the YAML paths do; so does an `ARG` with a word
  after a bare secret name or an empty `X=` (`ARG DB_PASSWORD value`), which Docker reads
  as another name but whose writer likely meant a value. The crossing check is one pass
  over the instruction. *Cost if wrong:* a continued `ENV` with an unrelated multi-line value
  loses its excerpts; the file and line still say where to look.

- **Residual secret gaps closed after UNVAR-156 and UNVAR-157 (UNVAR-171).** A Compose URL
  password under a secret-named key carries the key, so its excerpt is cut after the key (or
  withheld when the key is escaped), as a Dockerfile one already was: the words around the URL
  are that key's value too. A legacy `ENV` key has its quotes and escapes removed, as
  Docker's word processing does (`"KEY"`, `DB_"PASSWORD"`), so a quoted secret name is
  reported; a name not on the line as written withholds it. A plain word after `KEY=value`
  in an `ARG` withholds the instruction, as the mixed `ENV` form does, since it may be the
  rest of that value; after a secret-named `KEY=value` that is itself reported, every bare
  word is read as its value and not reported as a name, since the note would show it. After
  an empty or switch value (`X_TOKEN=`, `X_TOKEN=false`), which reports nothing, a later secret
  name is reported as before. A value starting
  `sk.` under a `public_names` key is a Mapbox secret token and is reported; `pk.` stays
  public. `localhost` and `*.localhost` no longer make a docs-directory URL password a low
  documentation example: a real development password works there; in prose and comments
  it is still a placeholder host (UNVAR-194). A `language_region` file name made of config
  words (`i18n/my_pg.yml`) still reads as a translation, documented rather than tightened,
  because lowercase `en_us.json` is real. *Cost if wrong:* an `ARG` that declares a plain name
  after a pair (`ARG VERSION=1 B NPM_TOKEN`) loses its excerpt; a build arg named after a
  secret-named pair with a value (`ARG NPM_TOKEN=x GITHUB_TOKEN`) is not reported on its own,
  though the pair on its line is; a docs sample on `localhost` is rated critical rather than low.

## CI pipeline rules in deployment_exposure (UNVAR-137)

- **New rules in `deployment_exposure`, not a new scanner or binary (owner's choice, option
  A).** GitHub Actions workflows and `.gitlab-ci.yml` are two more families with the same
  machinery: PyYAML's node tree for line numbers, one finding per rule, `ignore_rules`, the
  rule table in `scanners list`, effort bands, and malformed YAML listed as not parsed.
  zizmor, actionlint or poutine would cover more at the price of an install and a binary in
  the image. *Cost if wrong:* checks those tools make (cache poisoning, `GITHUB_ENV`
  writes, artipacked credentials) are missed until a rule is added.
- **Pinned means a full 40-character commit SHA**, or `@sha256:` plus 64 hex digits for a
  `docker://` image; local `./` actions are not reported, and a reusable workflow at job
  level (`uses: org/repo/.github/workflows/x.yml@main`) counts like an action. Medium,
  security: a moved tag runs new code with the workflow's secrets. *Cost if wrong:* a
  tool that pins first-party actions by tag on purpose gets a finding to dismiss.
- **A privileged checkout is `actions/checkout` whose `ref` or `repository` names the pull
  request's head** (`github.event.pull_request.head.*`, `github.head_ref`,
  `github.event.workflow_run.head_*`, `github.event.workflow_run.pull_requests`,
  `merge_commit_sha`, `refs/pull/`, matched ignoring case), or a `run:` with
  `gh pr checkout` (any spacing), `refs/pull/`, or a `git checkout`/`fetch`/`pull`/`switch`
  of those or of a `pull/<number>/head|merge` refspec however the number is written
  (`pull/$PR/head`), in a workflow triggered by `pull_request_target` or `workflow_run`.
  A plain checkout there takes the base, which is safe; under `pull_request` nothing is
  reported. High. *Cost if wrong:* a workflow that checks out PR code only to read it
  (labelling, diffs) is reported too.
- **Script injection reads every `${{ github.event.* }}` and `github.head_ref` inside `run:`**,
  except fields that are numbers, hashes, timestamps or flags (`number`, `id`, `sha`,
  `head_sha`, `before`, `after`, `created_at`, `merged`, ...) and parts only people with
  write access set (`repository`, `inputs`, `organization`, `installation`, `enterprise`).
  The value through `env:` (the fix) is not reported. The index form
  (`github['event']['issue']['title']`, `github['head_ref']`) reads the same, and
  `toJSON(github)`, which dumps the whole event, is reported too. High. *Cost if wrong:* a
  string field an attacker cannot set (a label's colour) is reported.
- **Contexts are matched ignoring case, and a push's `commits` is untrusted.** GitHub's
  expressions read `GitHub.Event.Issue.Title` as `github.event.issue.title`, so the
  injection and checkout rules lowercase before comparing. `commits` is exempt only as
  `pull_request.commits` (a count): `toJSON(github.event.commits)` carries every commit's
  message and author. *Cost if wrong:* a push workflow that only logs
  `toJSON(github.event.commits)` gets a finding to dismiss.
- **`permissions: write-all` is reported wherever it appears; a missing block only beside a
  deploy or publish step**: a known command (`npm publish`, `twine upload`, `docker push`,
  `kubectl apply`, `terraform apply`, `gh release create`, ...) or an action named for it
  (`*deploy*`, `*publish*`, `*release*`, `gh-pages`, `docker/build-push-action`, ...), in a
  job with no `permissions` at job or workflow level. Medium. *Cost if wrong:* a deploy
  through a custom script (`./deploy.sh`) is not recognised.
- **Literal secrets use the secrets scanner's own rules**: each `env:` (workflow, job,
  step) or GitLab `variables:` entry, also `{value: ...}`, is read by `scan_text` as the line
  `KEY: value` (and `KEY: "value"` for a value with spaces), so placeholders such as
  `${{ secrets.X }}` and `$CI_JOB_TOKEN` are skipped there as everywhere, and the excerpt is
  cut after the key with a fingerprint. High. The secrets scanner reports the same value as a
  credential. *Cost if wrong:* one leak shows as two findings, as for Compose files.
- **GitLab images:** `image:` and `services:` (global, `default:` and each job; a string or
  `name:`) tagged `latest` or untagged are low, dependency, as for Kubernetes; a tag or a
  digest pins, and a `$VARIABLE` image is not judged. **`curl | sh`:** a script line
  (`before_script`, `script`, `after_script`, nested lists flattened) where curl or wget is
  piped into `sh`, `bash`, `zsh`, `dash`, `ksh` or `ash` (also through `sudo` or another
  stage), or `bash <(curl ...)` / `sh -c "$(curl ...)"`. Medium. `||` is not a pipe.
  *Cost if wrong:* a pipe into `python -` or a downloaded script run in a second line is
  missed.
- **Script-line excerpts are the matched fragment, never the line (QC fix).** A `run:` or
  `script:` line can carry credentials no secrets rule recognises (`curl -u admin:pw`,
  `--oauth2-bearer`, an `Authorization: Bearer|Basic|Token` or `Cookie:` header, `-b`,
  `?key=`/`&sig=` values, a leading `X=value`, a token in a URL path), and masking each
  shape would always miss the next one. So the four run-line rules show text the scanner
  rebuilds from its own words: `${{ context }}` for an injection (up to three), the deploy
  command (`npm publish`), `gh pr checkout …` or `git fetch … refs/pull/…`, and
  `curl <scheme>://<host>/… | sh` (or `bash <(curl ...)`), whose host is shown only when it
  is a plain host and port, its authority ends at `/`, `?`, `#`, unquoted whitespace, the
  quote the URL was opened in or the end of the line, and no `@` appears anywhere in the
  URL's word (quotes join a word as in the shell; read before the line is split on `|`);
  otherwise `https://…`. A password cut short by `;`, `&`, `|`, a parenthesis, a backtick
  or another quote (`"https://u:pw;rest@host"`) would otherwise leave its first part
  passing for a host (second QC fix). Hits cited by a YAML node (`uses:`, `ref:`, `permissions:`, `image:`) show
  `key: value` from the parsed scalar, since a flow mapping's line also holds its siblings
  (`{uses: x@v1, with: {key: ...}}`). The result still passes `redact_excerpt`. *Cost if
  wrong:* the excerpt no longer shows the options around the match, so a reader opens the
  file at the cited line to see them, and a bare host closed by a parenthesis
  (`sh -c "$(curl https://get.example.com)"`) shows as `https://…`.
- **Linear on hostile input:** `${{ }}` is found with `str.find` (a `${{` with no `}}` after
  it ends the search), a pipeline is split on `|` once, and every regex run is bounded or
  possessive; a timing test feeds lines where every start fails late. **Aliases charge the
  work budget by text read:** each scalar the pipeline rules read costs one node visit
  per 200 characters (and per source line searched), so one long script aliased into
  thousands of steps, jobs or `script:` lists, which would be scanned once per alias,
  exhausts the 200,000-visit budget in seconds and the file is listed as not parsed, as
  for Compose and Kubernetes. Hits found before that stay, as there. *Cost if wrong:* a
  hand-written workflow over about 10 MB of scripts (the scanner reads files up to 5 MB)
  would be listed as not parsed.
- **File names keep the family they had before pipelines were read (second QC fix).** A
  Compose name (`docker-compose.gitlab-ci.yml`, `.github/workflows/compose.yml`) or a
  Dockerfile name is tested before the pipeline names, so such a file keeps its Compose or
  Dockerfile findings. A YAML file in `.github/workflows/` with `apiVersion` and `kind` and
  no top-level `jobs:` is read as a Kubernetes manifest, as before; every workflow has
  `jobs:`, so one whose script writes a manifest stays a workflow. *Cost if wrong:* a
  workflow written as one flow mapping (`{on: push, jobs: {...}}`) that also holds
  `apiVersion:` and `kind:` text is read as a manifest, finds nothing and is counted as one.
  UNVAR-168 widened this to a file lacking `on:` or `jobs:`, and to manifests named
  `*.gitlab-ci.yml` (below).
- **The pipeline files read are recorded by path (`coverage_files`, additive in the scan
  artifact)** so architecture.md names them, up to ten, or says none were found; the scan
  text version moved to 2026-12-07.4 so earlier scans rerun once. *Cost if wrong:* a tool
  with hundreds of workflows lists ten and a count.

## Candidate verdict per tool (UNVAR-102)

- **Fixed ordered rules, first match wins, and no model (owner's choice, option A).** A
  consultant has to defend a "retire" in the room, so every verdict traces to one numbered
  rule and three to five stated facts; the same inputs always give the same verdict. No model
  sentence was added: the why line is the rule's own text, and the verdicts are kept out of
  the prose facts so model text cannot restate or contradict them. *Cost if wrong:* the rules
  miss context a reader would weigh (a tool's business value), which is why each verdict is
  labelled a starting point.
- **Order: retire, merge, replace, fix, not enough evidence, keep.** Constraints are the
  consultant's own input, so they come first; merging a duplicate beats repairing or
  rebuilding it; a rebuild question beats a plain fix. *Cost if wrong:* a tool that is both a
  duplicate and badly broken reads "merge" rather than "replace"; the facts show both.
- **`must_keep` skips the retire, merge and replace rules, and wins over `retire`.** Keeping a
  tool the client wanted gone is reversible; retiring one they said must survive is not. A
  tool in both lists says so in its first fact. *Cost if wrong:* a conflicting config reads as
  keep or fix until the consultant resolves it.
- **A constraint names a tool by exact name, ignoring case and edge punctuation.** The lists
  also hold systems ("SAP integration"), and fuzzy matching would retire the wrong thing.
  *Cost if wrong:* `retire: [Alpha tool]` does not match a tool called `alpha`; the facts
  show no constraint, so the miss is visible.
- **Merge needs more than half of a tool's capabilities in one other tool that ranks ahead
  of it** (fewer critical and high findings, then more capabilities, then listed first in
  `engagement.yaml`). A majority is the only threshold that needs no tuning; exactly half is
  not a merge. Only tools that rank ahead and hold a majority are candidates; of those the
  partner shares the most rows, a tie going to the better-ranked one. Choosing by shared rows
  first and checking rank after missed a valid merge when the most-shared tool ranked behind.
  Only the weaker of two overlapping tools merges, and never into a tool named in
  `retire`. *Cost if wrong:* at equal health the tool listed second merges into the first;
  the ranking is in the why line, so the consultant can swap them.
- **Replace means a critical finding with effort L or XL**, the brief's large bands
  (UNVAR-99), not a new threshold. A critical problem that takes a week or more to fix is the
  point at which a rebuild is worth pricing. A critical with no band is fix, as the brief
  treats an unknown effort as no evidence of a large job. Engineer-days are not used: they are
  optional and only scale the bands. *Cost if wrong:* one large critical marks a large tool
  "replace" when the rest of it is sound; the facts give the count.
- **Fix means any critical or high finding**, the severities the brief's "fix now" and "fix
  before scaling" buckets start from. Known-exploited advisories (raised to critical,
  UNVAR-90) and runtimes past end of life (high) arrive through the severity counts, and bus
  factor through the bus-factor scanner's own high or medium finding; they are listed as facts
  so they are not counted twice. *Cost if wrong:* a single-author tool with clean code reads
  "fix" (its fix is a second maintainer); the bus factor fact says why.
- **"Not enough evidence" is a missing verdict (`null`), not a sixth word**, and only when a
  tool without a complete model analysis has nothing critical or high: the scanners alone can
  show a tool needs fixing but not that it is fit to keep. A model analysis is complete only
  when the model findings exist too: they are written later, by `verify`, so a tool whose
  `verify` failed or stopped on the budget has a tool model but no model findings, and would
  otherwise read "keep" on the scanners alone. *Cost if wrong:* a scanner-only tool with one
  high finding reads "fix" though its code was never read; its facts say "no model analysis"
  or "model findings missing".
- **Verdicts live in comparison.json, and the brief reads them from there**, the brief's one
  input that is not a tool's own artifact (the overlap needs the capability matrix). The
  brief's inputs hash now includes comparison.json. `VERDICT_RULES_VERSION` joins compare's
  inputs hash, so upgrading reruns `compare` once to add verdicts to an existing comparison;
  its model calls come from the cache unless the cache was cleared. *Cost if wrong:* an
  engagement without a cache repeats two or three model calls once after upgrading.
- **`.gitleaksignore` holds only fingerprints confirmed as test fixtures** (UNVAR-105). The
  first is the AI-usage scanner's fake `curl -u` credential in its tests; a hygiene test pins
  the file to the confirmed set and to paths under `tests/`, so adding an entry needs a test
  change in review. Unvarnish's own gitleaks scanner never reads the caller's ignore file
  (it runs from an empty directory), so this changes the repo's sweep, not client reports.
  *Cost if wrong:* if a later edit put a real secret on that same file and line in that same
  commit it would be hidden, which cannot happen to an existing commit; new commits get new
  fingerprints and are reported.


## Exact versions from lockfiles (UNVAR-104)

- **Lockfiles are parsed by Unvarnish itself, offline, with no new runtime dependency.**
  TOML formats use `tomllib`, JSON `json`, and the YAML ones (pnpm, yarn berry) PyYAML, which
  was already a runtime dependency, with its base loader so every scalar stays a string (the
  safe loader reads the version `5.10` as the float 5.1). osv-scanner already reads lockfiles,
  but only to look up advisories, and its package list is kept only online (UNVAR-93); a parse
  of our own gives the offline SBOM its versions without a network or a scanner binary. The
  parse follows osv-scanner's extractors for what a package and its version are. *Cost if
  wrong:* a format variant the parsers do not know is a "not analysed" note and its folder
  falls back to the manifest, as before this change. A YAML lockfile with an alias is not
  analysed: an alias lets a few hundred bytes stand for billions of values, and neither pnpm
  nor yarn writes one, so the node graph is checked before anything is built from it.
- **A lockfile resolves the manifests in its own folder and the workspace members it names,
  and the manifest record keeps its constraint.** A declared dependency the lockfile resolves
  gains `version` and `lockfile`; every other package the lockfile lists becomes a record with
  `direct: false`, its lockfile as `manifest`, and no constraint. Which entry resolves a
  declaration comes from what the lockfile records about each workspace folder (package-lock
  v2/v3 `packages[""]` and workspace folders, pnpm importers, yarn berry workspaces, uv's
  editable or virtual projects), else from the name (package-lock v1, yarn classic,
  poetry.lock, composer.lock, go.sum). A member folder resolves only from what the lockfile
  says that folder declares, so a folder the lockfile does not name (an example project, say)
  keeps its constraint; a member with its own lockfile is resolved by that one, read first.
- **A lockfile is additive: the direct records are the manifests' own.** Beside a manifest
  Unvarnish reads, a package the lockfile marks direct but no manifest record matches (a peer
  or optional dependency, a uv `[dependency-groups]` entry, a Cargo workspace member's
  dependency) is listed as transitive, never as a new direct record, so the declared count,
  the SBOM's `dependsOn`, framework and AI-provider detection and the unpinned finding are
  exactly what the manifests alone give. Only a lockfile no manifest covers (Gemfile.lock,
  since the Gemfile is not read) says which packages are direct. *Cost if wrong:* a direct
  dependency only the lockfile records is labelled transitive in the SBOM; known-issues says
  which.
- **A manifest's exact pin wins over a lockfile that disagrees.** A declaration pinned to one
  version (`flask==2.0.0`, a bare Poetry, npm or Composer version, Cargo `=1.2.3`, every
  go.mod requirement) takes the lockfile's version only when it is that version; otherwise it
  keeps the pin, without `lockfile`, so the SBOM's version source says "manifest". The other
  version the lockfile lists is a transitive record (for Go it is dropped, below). *Cost if
  wrong:* a stale lockfile's version is shown as transitive beside the declared pin rather
  than hidden.
- **go.sum follows go.mod.** For go.sum, direct means required in go.mod, `// indirect`
  lines included: go.mod declares them, and they were declared records before this change, so
  the declared count, the SBOM's `dependsOn` and framework and AI-provider detection for a Go
  tool stay what they were. Only modules whose code go.sum hashes are listed (a `/go.mod`-only
  line is the module graph, not the build), and a version other than the one go.mod selects is
  dropped, even when go.sum holds no line for the selected one. osv-scanner lists both; ours
  keeps what is built. *Cost if wrong:* a Cargo workspace member, or a yarn classic one,
  keeps its constraint without a version, since those lockfiles do not say which folder
  declares what, and a Go module only another module needs is called direct; known-issues
  says so.
- **Consumers count direct records only.** Every record from before this change is direct,
  so each consumer sees what it saw before, and the transitive records a lockfile adds are new
  to the SBOM and the counts alone. The findings and architecture documents' "Dependencies
  declared", the unpinned-dependency finding, the licence note on unresolved declarations, the
  AI-provider rows and the detected frameworks all read direct records; the findings row adds
  how many packages the lockfiles resolved, as counts, never one row per package. The SBOM lists
  every record, with `unvarnish:dependency` direct or transitive, `unvarnish:lockfile`, and
  `unvarnish:version_source` (lockfile, manifest, osv-scanner, or "constraint only"); the tool
  `dependsOn` its direct dependencies only, and the metadata counts components, direct and
  transitive. An advisory joins the component at its version first, so an advisory on a nested
  `lodash 3.10.1` affects that component, not the declared `lodash 4.17.21`. *Cost if wrong:* a
  scanner that should see transitive packages misses them; advisories are unaffected, since
  osv-scanner reads the lockfiles itself and never consumes these records.
- **A resolved URL is never stored.** Lockfiles carry `resolved`, `source`, `dist` and `remote`
  URLs, which can hold a registry token; the parsers never read those fields, and a version
  that is itself a URL (a package-lock v1 git dependency) is kept only as a masked constraint
  (`mask_userinfo`, UNVAR-108). A parse error is reported by its kind and line, never its
  message, which can quote the file. *Cost if wrong:* none known; a token outside a URL's
  userinfo in a version string would be kept, which no lockfile format writes.
- **Lockfiles over 25 MB are noted, not parsed.** A large monorepo's npm lockfile runs to tens
  of megabytes; the cap bounds the inventory's time and memory, and the note says its folder
  falls back to the manifest. `DEPENDENCY_RECORDS` (renamed from `DEPENDENCY_MASKING`) joins the
  inventory's inputs hash, so an inventory written before lockfiles were read reruns once; a
  lockfile added later changes the source tree's hash, which reruns it once more. *Cost if
  wrong:* a tool whose only lockfile is over the cap gets constraint-only records, as before.

## URL credentials in model text (UNVAR-127)

- **`redact_text` masks the userinfo of every scheme URL, with the one shared mask.** A model
  quoting a manifest or config line repeated `https://user:password@host/...` into units,
  findings, documents and `ask`, because the redactor only knew key shapes. `mask_userinfo`
  moved to `scanners/secrets.py` beside it, and `ai_usage` excerpts use it too in place of
  their own pattern, which stopped at a password's first raw "@". Only text after `://`
  matches, so an e-mail address, `git@host:org/repo` and a decorator are untouched; a
  `ssh://git@host/...` user is masked, as a dependency URL's is. *Cost if wrong:* a
  credential URL written without a scheme, or with whitespace or a quote in the password,
  passes through; the secrets scanner still reports the source line.
- **Once a "user:" or "user@" starts the authority, a raw "?" or "#" before the last "@"
  ahead of the path is part of the password**, not a query or fragment, and a requirements
  line is masked before its comment is cut. Before either, "?" and "#" end the host as a URL
  parser reads them, so `https://host?email=a@b.com` and a URL inside a query keep their
  host. A port before a path (`http://localhost:5173/@vite/client`) or an IPv6 host is no
  longer read as a password, as UNVAR-108's greedy fallback read it. *Cost if wrong:* `https://u:p@host?email=a@b.com`
  and `http://host:8080?next=a@b.com` (an "@" in a query with no path, after a password or
  a port) read `https://***@b.com`, hiding the host: they cannot be told from a password
  that holds "@" and "?", so they are masked; a user name with a raw "?" or "#" and no
  password, or a password that is one to five digits followed by a raw "/"
  (`user:1234/x@host`), is not masked, nor is one with a raw "/" longer than 256
  characters (the bound that keeps the fallback linear on a long line, which matters now
  that extract checks whole files).
- **Stored model text is redacted again once, through the existing hashes.**
  `MODEL_TEXT_REDACTION` joins the extract phase's inputs hash, and a unit's only when its
  file holds such a URL, so only those units are asked again (from the model cache when it
  still holds the call); the later phases rerun through their file hashes. The inventory
  constant and `SCANNER_TEXT_VERSION` are bumped for the dependency records and scanner
  excerpts. `verify` reads `://***@` as a redaction marker, so a masked excerpt still
  grounds against its source and is never taken for a placeholder value
  (`VERIFY_LOGIC_VERSION` bumped). *Cost if wrong:* with a cleared model cache, the tool rollup and verify calls are
  repeated once after upgrading.

## Credentials in model prompts (UNVAR-109)

- **Every prompt that carries source masks what the secrets scanner found (owner's option
  A).** A steward sweep found a full `client = OpenAI(api_key="sk-proj-…")` line in 2 of 39
  extract requests: the scan ran first and stored outputs were redacted, but extract,
  verify and `ask`'s grep sent the source verbatim, so a hosted backend (and a batch's
  retention window) received the client's working keys. `scanners/secret_mask.py` is the
  one place source enters a prompt: it re-runs the built-in rules on the file, hides each
  value and a private key's body under its header, hides every other occurrence of a value
  of 8 or more characters found anywhere in the tool, and hides a working-tree line gitleaks
  reported whole after its indentation, every line from its StartLine to its EndLine (the
  evidence now keeps EndLine; `SCANNER_TEXT_VERSION` 2026-12-06.2 rescans once). Rollups,
  prose and compare read model output, which can no longer hold a value the model was never
  shown. *Cost if wrong:* a credential no rule recognises still goes to the model, as
  before; a gitleaks line loses its code context for the model.
- **Masking keeps lengths and lines, and hides a value whole.** A value becomes
  `[masked****]` of its own length (`[***]` under 8 characters, `*` or `**` under 3), in
  characters for prompt text and in bytes for extract, so line numbers, columns and unit
  byte offsets still hold; characters `splitlines` breaks on stay in place. No prefix or
  suffix of a value is kept, unlike the stored excerpts' `sk-p…`, also where two values
  overlap: values of up to 64 characters are searched as one regex trie tried at every
  position, so a position costs at most 64 characters, not the number of values. A longer
  value (a quoted value runs to its closing quote, so a rule can find one of a megabyte) is
  looked for only where a second trie finds its first 64 characters, its head. The values
  under one head are found per stretch of the head's period: a value that keeps that period
  to its end fills the stretch as one run, and one that breaks it can start only where its
  break meets the line's, so a stretch costs one slice compare per value shape (break
  point and length), not per value or per place the head appears. Where that would cost
  more, each value is searched with `str.find` and its own period: two occurrences that
  overlap by the period or more lie on one periodic stretch, found in a few slice compares.
  The cheaper of the two is picked per line and head, so a long periodic value in a long
  periodic line costs the line's length, not the line's times the value's (the QC repro: a
  1.2 MB value took 53 s, now 0.2 s), and thousands of same-issuer tokens, one per line
  under one shared head, cost the lines, not the lines times the tokens (8,000 lines:
  14.8 s at the first fix, now 0.3 s). A file with lone CR line ends is
  also scanned as the scanner reads it (universal newlines). Values are re-derived at
  prompt time, never stored: the scanner keeps no raw value, and gitleaks runs with
  `--redact`, so its lines are the only thing to go on. *Cost if wrong:* a model sees no
  key type in the value itself; the line around it, and the note below, say what it is.
  A line with many short periodic stretches of one head, against thousands of values under
  that head that each break the period at a different point, pays the cheaper of stretches
  times break points or values times the line: only contrived input reaches seconds.
- **Hardcoded-credential findings still verify.** A unit with masked values carries a
  scanner note telling the model a marker is a real credential to report, and the verify
  excerpt says the same. `is_placeholder` reads a marker as no credential, so the redactor
  leaves a quoted masked line as it is; verify reads it as a redaction (`REDACTION_RE`,
  `ELISION_RE`), so the excerpt grounds against the raw source and is never rejected as a
  placeholder. *Cost if wrong:* a literal `[masked**]` in client code is not reported as a
  credential, which it is not.
- **`ask`'s grep matches the masked text.** A pattern guessing at a value would otherwise
  confirm it character by character, though the line shown was redacted. *Cost if wrong:*
  the consultant cannot grep for a known value through `ask`; the source is on disk.
- **Only units whose file had values masked are asked again.** `SECRETS_MASKED` and the
  masked unit's digest join a unit's hash only then, so other units keep their extraction;
  the constant and gitleaks's lines join the extract phase's hash, and the constant joins
  verify's. The tool is scanned once more per extract, verify and `ask` session to collect
  the values. *Cost if wrong:* a large tool spends a few seconds more per phase; with a
  cleared model cache those units, and the rollups and verify above them, cost one more
  call each after upgrading.

## Model self-test (UNVAR-103)

- **One request per case, the real prompts and schemas, at most four calls.** `unvarnish
  model selftest` sends the extract, tool rollup and verify requests a run sends, built by
  the same functions, so it measures what a run depends on; a reply is parsed as a run's
  first attempt is (fences and prose stripped, unquoted keys and trailing commas repaired)
  but never retried or repaired by a second call, because a model that needs those pays for
  them on every unit. The one extra call is a JSON-in-prompt resend when the server rejects
  a schema as too large, as a run does, and only while the four-call limit leaves room for
  the cases still to send. *Cost if wrong:* a model that a run would rescue with a retry is
  rated weak on schema; the detail names the case, and the run still works.
- **The model is called directly: no response cache, no refusal fallback.** A cached reply
  says nothing about the model configured today, and a fallback would score another model.
  The extract phase's model is tested unless `--backend` or `--model` names another.
  *Cost if wrong:* a refusal of the fixture counts as an invalid reply, which a run with a
  fallback configured would survive.
- **Five dimensions, each pass, weak or unfit; the verdict is the worst.** Unfit is kept for
  what makes a run's output untrustworthy: two or more replies that do not validate, a
  finding citing lines the file does not have, a verifier that confirms a false high
  finding. Everything else that fails is weak, as is a dimension left unscored because its
  case had no valid reply. Thresholds are in `docs/operations.md`. *Cost if wrong:* one
  small fixture is a sample of one; a model can pass it and still do badly on a large
  codebase, which is why the result is a warning, not a gate.
- **The placeholder is a template value, not `changeme`.** The verify phase already treats
  `changeme`, `password` and the empty string as weak real credentials and rejects only
  template values such as `<your-key>` without a model call; the fixture uses
  `<your-gateway-key-here>` so the self-test agrees with the run. A credential claim at
  medium or above on that line fails; a low note that the key belongs in the environment
  does not. *Cost if wrong:* a model that reports placeholders at low severity is not
  flagged, and those findings are not verified.
- **The verify case is a false SQL injection claim, not a placeholder claim.** A run rejects
  placeholder claims before the model sees them, so a placeholder there would measure
  nothing a run uses; rejecting a confident claim against a parameterised query is the
  verifier's real job. *Cost if wrong:* a verifier that rejects everything passes this
  dimension; the citations dimension does not catch that either.
- **The record is model-selftest.json at the engagement root, and only a matching model is
  noted in a document.** The latest result is kept (each run replaces it). The note a tool's
  findings document would get, not the file, is an input of that tool's render phase, so
  engagements without a record, and a passing or unrelated self-test, re-render nothing (the
  render phase writes prose with the model). A weak or unfit result is noted under "Not analysed" in the findings document of a
  tool whose extraction used the same backend and model. *Cost if wrong:* a tool analysed
  before the self-test was run on its model gets the note on its next render, which is
  correct about the model but not about when it was tested; the note gives the date.
- **The self-test honours the budget cap, and "no model" exits 0.** It is a command that
  spends tokens, so `budget.max_tokens` stops it before the next call once spent, with exit
  3 as `run`, `compare` and `ask` use, and no verdict kept. With no model configured it
  prints why and exits 0 (`--json`: verdict `skipped`), as `config check` does: a run then
  uses no model, so nothing unfit can analyse code, and a script gating `run` on the
  self-test should not fail a scanners-only engagement. *Cost if wrong:* a script that reads
  only the exit code takes "no model" for a pass; the JSON verdict says `skipped`.
- **The findings document names a failed schema case, never the server's error text.** The
  text is redacted for secrets but can still name an internal model host or quote the
  server; it stays in `model-selftest.json` and on the console, where the consultant reads
  it. *Cost if wrong:* a reader of the document must open the JSON to see why a reply failed.

## File names in code spans and table cells (UNVAR-114)

- **A name from the vetted repository goes through `code_span`, and through `cell` as well in a
  table; `cell` keeps a pipe escaped behind a backslash.** File and module names, hardcoded
  values and model ids come from the client's code, so a backtick or pipe in one would end
  the span or add a column. GFM reads `\\` as an escaped backslash before it looks for cell
  borders, so `cell` gives a pipe behind an odd run of backslashes one more backslash. A code
  span has no escapes, so such a name (`a\|b.py`) shows one backslash too many inside a
  table; prose cells show the text as written. *Cost if wrong:* a reader sees `a\\|b.py` for
  a file named `a\|b.py`, in a table only.

## Hidden characters in file names (UNVAR-117)

- **Every file in the repository counts, whatever its content.** The right-to-left override
  trick is classically a binary (`invoice<RLO>fdp.exe` shows as `invoiceexe.pdf`), and a
  committed vendored or lock file is as much the repository's as source, so binary, vendored,
  build-output, lock and oversized files are checked by name even though their content is
  not read. Gitignored files and tool caches (`__pycache__/`, `.pytest_cache/`, ...) are
  not: they are not part of what is committed or shipped. *Cost if wrong:* a third-party
  vendored tree with a strange name adds a finding to rename or accept.
- **One finding per rule per tool, the same classes as source.** Bidi controls, bidi marks
  and tag characters are `path_bidi` (high); zero-width characters, a BOM at the start of a
  name included, are `path_zero_width` (medium). A bidi mark in a name with a right-to-left
  letter is normal text, as on a line of source. Each finding lists the paths escaped, capped
  at `max_evidence`, with file-level evidence (no line) whose path is the escaped name.
  *Cost if wrong:* a mark planted in a Hebrew or Arabic name is missed; the escaped
  evidence path cannot be opened, which no phase needs for a name.

## Jupyter notebooks cell by cell (UNVAR-133)

- **A notebook is read through its view: every non-blank cell's source, in order, no
  outputs.** `analysis/notebooks.py` parses nbformat 4 with the standard library and joins
  the sources of code, markdown and raw cells, each ending in a newline. Split, metrics,
  extract, verify, `ask`'s `grep_source`, the dry-run estimate and the `secrets`,
  `hardcoded_infra` and `hygiene` scanners read the view instead of the file, so stored
  outputs, base64 images and widget state (notebook metadata) never reach the extract,
  rollup, verify or prose prompts. Values that `secrets` and `hardcoded_infra` report from
  outputs are in the findings (secrets redacted) and the architecture table, which `ask`'s
  model can read; a base64 image inline in a markdown cell's source is source and in the
  view. Markdown cells are in the view so the scanners still see them, but only code cells
  become units. *Cost if wrong:* a markdown cell's text that explained a code cell is not
  shown to the model with it; adding it as neighbourhood is a prompt change.
- **Locations: a cell and a line within it, recorded on the evidence.** `Evidence.cell` (the
  cell's 1-based position among all cells, as Jupyter shows it) is optional and left out of
  the artifact when None, so every other finding, its id and every existing artifact are
  unchanged; with a cell, `line_start`/`line_end` count within that cell, and no line cites
  the cell or its stored output. One function, `evidence_location`, writes
  `notebook.ipynb, cell 3, line 2` for the findings document, architecture and brief, and
  the CSV's Lines column reads `cell 3, line 2`. SARIF has no region for a cell (its lines
  are not lines of the `.ipynb` file); the location's message holds the same text and its
  properties `cell`, `cellLineStart` and `cellLineEnd`. The finding id adds the cell only
  when set. *Cost if wrong:* a code-scanning dashboard shows a notebook finding at file
  level, without the snippet; mapping a cell line to the JSON line would need a parser that
  keeps positions.
- **Units carry view offsets plus `cell` and `cell_line`.** A unit's bytes and lines are
  offsets into the view, so extract slices it as it slices any file and unit ids stay
  stable; `cell` and `cell_line` (the line within the cell where the unit starts) place it.
  A unit never crosses a cell: a cell is one unit, or more when it is larger than a unit
  (structural, then windowed). The extract prompt shows a notebook unit as
  `cell 3, lines 1-6 of the cell`, so the model cites lines within the cell; the module
  prompt keeps view lines (plus the cell) because a module finding has no cell field, and
  `to_module_findings` maps them back, dropping a line in a markdown cell. Neither prompt
  version is bumped: only notebook units read the new wording, and their ids are new, so no
  cached extraction or rollup is invalidated for anyone else. *Cost if wrong:* a module
  finding that spans cells is cut at its first cell's end.
- **The kernel's language: `metadata.kernelspec.language`, then `language_info.name`, else
  Python.** Units and metrics use it (tree-sitter per code cell, merged as HTML script blocks
  are); the census keeps the file's language `jupyter`, and its line count is the view's.
  The name is the author's text and reaches `units.json` and the extract prompt's header,
  so only a short identifier (`[A-Za-z][A-Za-z0-9+#._-]{0,31}`) is taken; any other name
  is skipped. *Cost if wrong:* a kernel name with no grammar (Julia) is windowed and
  measured by lines, as an unknown language always was; a language with a longer or
  stranger name is read as Python.
- **A notebook that cannot be read that way degrades to text and is listed.** Invalid JSON,
  nbformat other than 4, a cell or output of the wrong shape, or over 64 MB: every reader
  falls back to the file's text as before, and the census adds a note under "Not analysed"
  naming the file and why. *Cost if wrong:* an nbformat 3 notebook's outputs still reach
  the model, as before this change; converting v3 is a later step.
- **Outputs are scanned for secrets and hardcoded infrastructure, as text; what they show
  is whole or hidden.** Stream text, `text/*`, JSON data and error tracebacks are read;
  images and widget views are not. A match in an output cites the cell without a line, its
  note says "in cell output", and it has no excerpt: the rest of an output's line is the
  notebook's data (a printed row), so only the value is shown, redacted as everywhere else.
  An email address in an output is data, not an address written into the code, and is not
  listed (the "Notebook committed with outputs" finding covers data in outputs). *Cost if
  wrong:* a reader opens the notebook to see an output match in context; a team address
  printed by the code is missed.
- **gitleaks in a notebook: duplicates by JSON line, as before, where a JSON line is one line
  of text.** gitleaks reads the JSON, so a working-tree result on a JSON line that holds a
  value the built-in rules matched (as stored or JSON-escaped) and no other line of cell or
  output text is dropped, as `main` dropped one on a line they matched; any other gitleaks
  result in the notebook is kept. A JSON line holding several lines (a source stored as one
  string, a minified notebook) can hold a second secret only gitleaks found, so its result
  is kept, reported and masked. *Cost if wrong:* a gitleaks result on a one-line JSON line
  that holds a built-in match and a second, different secret is dropped and that second
  value is not masked, as before; a source stored as one string can report one secret
  twice (by cell, and by gitleaks on the JSON line).
- **Excerpts of a notebook's JSON lines are dropped.** The scanners that still read a
  notebook as text (gitleaks, `ai_usage`, `client_exposure`, `hidden_text`, `sast`,
  `end_of_life`, `deployment_exposure`) cite lines of the `.ipynb` file, which may be an
  output's; the scan phase drops their excerpts in a notebook read cell by cell, keeping the
  line and note, so no stored output reaches a document or `ask`'s model through them. A
  notebook read as text keeps them, as before. *Cost if wrong:* such a finding in a
  notebook shows no snippet until those scanners read the view.
- **Extract never slices a notebook's JSON with view offsets.** A notebook unit whose file no
  longer parses when extract runs (edited since split) fails its module instead; the next
  run splits it again. *Cost if wrong:* none beyond a retry.
- **A lone surrogate escape (`"\ud800"`) degrades to text.** JSON allows it and UTF-8 cannot
  encode it, so such a notebook is read as text and listed under "Not analysed" instead of
  crashing every reader. *Cost if wrong:* that notebook's outputs are read as text, as before.
- **"Notebook committed with outputs" belongs to `sensitive_data`.** It gives each notebook's
  output count and size (and widget state), and the table outputs whose column headers match
  the same pattern set (`scanners.sensitive_data.patterns`), so an override applies to both.
  Only the `<th>` cells inside an HTML table's `<thead>` are read (pandas writes row labels
  as body `<th>`, which are values); a plain-text table is not read. Medium when a column
  matched, low otherwise; effort S. The text states what is stored and where it goes, with
  no legal or regulatory wording. *Cost if wrong:* a table printed as plain text with a
  sensitive column is counted but not named.
- **Inline installs are undeclared dependencies.** `%pip install`, `!pip install`, `pip3`,
  `python -m pip`, `{sys.executable} -m pip` and `uv pip install` lines in code cells name
  packages; options, requirement files, URLs, local paths and arguments built from variables
  name none. A package no PyPI manifest declares (PEP 503 names) is listed in one low
  `dependencies` finding, one evidence row per line (effort S). The packages do not join the
  dependency records, so the SBOM and advisories do not cover them, which the finding says.
  *Cost if wrong:* a package installed from a URL or a wheel is not listed.
- **Secret masking (UNVAR-109) masks the view, never a cell cut from it.** Every place a
  notebook's text enters a prompt masks the whole view first, then cuts the cell or unit from
  it. The values hidden everywhere in the tool are found in each notebook's view and its
  stored outputs' text, as the `secrets` scanner reads them. gitleaks reports lines of the
  JSON, so each string on a flagged JSON line is decoded and every view line equal to one of
  its lines is hidden whole; a flagged line in a stored output hides no view line (outputs'
  text is not part of the view). *Cost if wrong:* a minified notebook (all its JSON on one
  line) with a gitleaks result has every non-blank view line hidden; a short line elsewhere
  in the view that equals a flagged line is hidden too.
- **Reruns.** The scan text version moved to 2026-12-07.1 (past UNVAR-109's 2026-12-06.2);
  the inventory hash adds a marker only when the tree holds a notebook, so other tools keep
  every artifact fresh.

## Reviewer triage (UNVAR-132)

- **One `triage` block in `engagement.yaml`, keyed by finding id; no per-tool file.** Ids
  already include the tool, so one mapping serves every tool, and the consultant has one
  file to keep with the engagement (the same place as `baseline.accepted`). Added findings
  name their tool. *Cost if wrong:* a large engagement's file grows long; a per-tool
  `triage.yaml` could be read into the same model later.
- **Applied at render and export time, never written into the findings artifacts.** The
  artifacts stay what the scanners and model said, so a rerun, `--force` or a new model
  cannot lose the triage, and removing an entry restores the finding. Triage joins only the
  `render`, `compare` and `render_brief` inputs hashes (`render_comparison` follows from
  `comparison.json`), and only when it does something, so an engagement without it hashes,
  renders and exports byte for byte as before. Extract, rollup and verify never rerun.
  *Cost if wrong:* the prose blocks of a document whose counts moved are rewritten (one prose
  call each; prose describes the counts the document shows, so it cannot be kept).
- **Triage changes no model request in `compare`.** The consolidation request's "Cost to fix"
  is built from the analysis's own effort counts, before triage, so a rerun after a triage
  edit is answered from the response cache and the proposal does not change; the risk table,
  verdicts and brief still count the triage. A triage edit re-asking for the proposal would
  cost a model call and could rewrite the whole recommendation over one false positive.
  *Cost if wrong:* the proposal's cost reasoning includes a dismissed finding's effort band and
  misses a reviewer-added one; the risk table beside it has the triaged counts.
- **A dismissed finding leaves every count the documents derive from findings**: severity
  counts, effort outlook, the secrets, client-exposure, hardcoded, end-of-life and
  known-exploited rows of `findings.md` (a dismissed advisory finding takes its CISA KEV
  advisories with it), the risk table, the candidate verdicts and the brief. It is listed with its
  reason and reviewer under "Dismissed by the reviewer", never dropped. The architecture
  document's deployment-exposure paragraph still counts the rules that matched. *Cost if
  wrong:* that paragraph names a rule the reviewer dismissed; it points at `findings.md`,
  which shows the dismissal.
- **A dismissal or override needs a reason and a reviewer name; an unknown id is only a
  warning.** The reason is what the client reads; an id goes stale whenever its finding moves
  (the id holds the first line), and refusing the configuration then would stop a re-audit
  over an entry that changes nothing. *Cost if wrong:* a stale entry is silently inert if the
  warning on `run` and `compare` is ignored.
- **Reviewer findings without a file point at `.`, the tool as a whole**, as the bus-factor
  finding does, with the note as its evidence. SARIF consumers such as GitHub need a location
  on every result. *Cost if wrong:* GitHub shows an interview finding against the repository
  root.
- **SARIF keeps a dismissed finding as a result with a `suppressions` entry** (kind
  `external`, status `accepted`, the reason as justification), so code scanning shows it as
  dismissed instead of reopening it on the next upload; in a run with any dismissed result every
  other result carries `suppressions: []`, because SARIF 2.1.0 §3.27.23 allows all or none
  (UNVAR-214), and a run with none omits the property; **CSV lists it last with a `Triage`
  cell saying so**, and `Triage` is the last column so existing column mappings still hold.
  *Cost if wrong:* a CSV import that files every row also files the dismissed ones; the
  operations guide says to filter them.
- **With `--baseline`, a pair with a dismissed id on either side leaves the delta**, after
  matching, so a false positive that moved (new id) is neither resolved nor new; severity
  overrides re-rate the baseline's finding too. Reviewer findings are not compared: no run
  finds them. *Cost if wrong:* a finding fixed after the reviewer dismissed it does not show
  as resolved.

## Duplicated code (UNVAR-136)

- **Built in, no new dependency (the owner's option A): a token-window hash over tree-sitter
  tokens, within each tool and across tools.** The grammars are already loaded for metrics,
  and the scanner uses only those on disk, never downloading one (air-gapped sites);
  a Karp-Rabin rolling hash with winnowing (Schleimer, Wilkerson and Aiken, 2003) is a few
  dozen lines of standard library (`analysis/duplication.py`). jscpd or PMD CPD would add a
  Node or Java runtime to the image and site kit. *Cost if wrong:* the built-in finds fewer
  clone kinds than those tools (below); swapping one in changes the scanner, not the
  artifacts compare reads, if it can emit the same fingerprints.
- **Exact token clones (type 1): comments and whitespace ignored, identifiers and literals
  compared as written.** Normalising identifiers (type 2) finds renamed copies but also
  reports every run of similarly shaped code, such as long assignment lists and generated
  tables, as clones; exact tokens are CPD's default and stay explainable from the cited
  lines. *Cost if wrong:* a copy whose variables were renamed is not reported; a later
  option could hash identifiers by kind.
- **`min_tokens` 100, `min_lines` 10 for languages without a grammar.** 100 tokens is the
  minimum commonly configured for CPD, about 10 to 15 lines of code; jscpd's 50 reports
  short boilerplate (imports, argument checks) that is not worth extracting. Normalised
  lines average about ten tokens, so 10 lines is the same size. Values below 20 tokens or 3
  lines are refused: nearly every file then repeats itself. *Cost if wrong:* clones of 50 to
  99 tokens are not reported; lower `min_tokens` per engagement.
- **The share is duplicated lines of code over lines of code compared, where a line of code
  holds at least one token (or is a non-blank line).** Blank and comment-only lines would
  otherwise dilute the share differently in each tool. Lines are counted once however many
  groups hold them. The shared-code count across tools uses the same unit: the scan records
  each file's lines without code (`gaps`) and the join subtracts those inside shared spans, so
  the share cannot mix physical lines over lines of code. *Cost if wrong:* the share is higher
  than a share of physical lines; the operations guide says which.
- **Medium from 5% (`medium_share` 0.05), low below, never high.** SonarQube's default
  quality gate fails new code above 3% duplicated lines; 5% over a whole code base is a
  common target. Duplication slows change and spreads defects but is not itself a defect,
  so it never outranks the oversized-file finding. Effort band M: extracting a clone group is
  a refactor with tests, rarely a redesign. *Cost if wrong:* a tool with 4% duplication is
  listed low; override the band or threshold in engagement.yaml.
- **One grouped finding (`group:clones`, `count:<groups>`), like oversized files.** The
  re-audit delta matches it by scanner and rule and reports "count N → M" when the number of
  clone groups changes; a different share at the same group count shows as persistent unless
  the severity moved. *Cost if wrong:* a clone that grew without a new group is not called
  out in the delta; the finding's summary shows the current share.
- **Winnowing window `min(32, min_tokens // 3)`, grams of `min_tokens - window + 1`.** Every
  run of `min_tokens` identical tokens then shares a fingerprint, and each fingerprint is
  paired with its first occurrence and extended to the maximal identical run, so within a
  tool nearly every clone of at least `min_tokens` is found: a clone of up to
  `min_tokens - 1 + 2 * (window - 1)` tokens (161 at the default) whose fingerprints all sit
  in a shorter core that also appears earlier elsewhere can be missed (larger clones always
  hold a fingerprint outside the core, and the share is slightly understated; a test pins the
  bound, UNVAR-169); about one
  position in 16 is kept, so the hash set is small (a
  1 MB artifact for 120,000 lines). Across tools only fingerprints are compared, so shared
  code counts runs from the gram length (69 tokens at the default). *Cost if wrong:* the
  shared-code count includes runs of 69 to 99 tokens that the within-tool finding would not
  report; it is labelled an estimate of shared lines.
- **Shared code is counted in the smaller tool, and its share is of the smaller tool.** The
  question a merge raises is how much of the smaller tool already exists in the other; a
  share of the larger tool would hide a small tool copied whole. Lines under a shared
  fingerprint are capped at the file's lines of code. *Cost if wrong:* a large tool that
  copied a small one reads as 100% shared with it, which is what the merge question needs.
- **A merge verdict cites shared code from 10% of the smaller tool; no verdict changes on
  duplication alone.** The owner has not approved a rule on shared code, so it is evidence
  beside the capability matrix, never a reason: rule 2 still needs the matrix, and a keep or
  fix tool that shares code with another stays keep or fix. 10% is well above the 69-token
  coincidences two unrelated tools in one language share (licence headers are comments,
  ignored). `VERDICT_RULES_VERSION` moved to 2026-12-08.1, past UNVAR-135's rule 7.
  *Cost if wrong:* two copied tools whose capabilities the model did not group are not
  proposed as a merge; the shared code table shows them.
- **HTML is compared by its inline scripts, as JavaScript; markup and styles are not.**
  Repeated markup is how HTML is written, and the oversized-file scanner already reads the
  scripts this way. Notebooks are compared cell by cell and cited by cell. *Cost if wrong:*
  a copied stylesheet block in two pages is not reported.
- **A repeated pattern is one group whose two places overlap.** A run that repeats a short
  sequence (the same statement many times) matches itself shifted by one period; the
  extension skips every other alignment of it, which keeps the scan linear, and reports the
  run once. A pair is checked against the eight earlier matches nearest by position, not all
  of them, so thousands of copies of one block stay linear too. *Cost if wrong:* the evidence shows two overlapping ranges in one file.
  A repeat inside one line (or two inline scripts on one line) matches itself shifted and
  both places cite the same `file:line` range; the group lists each range once, so it can
  hold a single place ("1 place", UNVAR-169).
- **Window hashes stay unkeyed (UNVAR-169).** `compare` joins the persisted fingerprints of
  tools scanned in separate runs, so a per-run key would stop two tools from matching, and an
  engagement key would have to be stored. Keying is not needed for cost: each fingerprint is
  paired only with its first occurrence and every pair is verified by comparing the tokens,
  so even if crafted input made every window hash collide (every position a fingerprint, all
  in one bucket) the scan is linear and reports no false clone; a test of that worst case on
  a million tokens takes about 3 s against the 30 s bound. *Cost if wrong:* a crafted
  collision across two tools could add lines to the shared-code estimate, which never
  changes a verdict on its own.
- **Reruns.** The scan text version moved to 2026-12-08.3 (past UNVAR-157's .2), so every
  scan reruns once (deterministic) and writes the hash set; `compare` reads
  `inventory/duplication.json` as an input. UNVAR-169's one-range-once change moved it again (2026-12-15.5);
  the hash set's format is unchanged.

## Merge partners and merge chains (UNVAR-128)

- **A tool without a complete model analysis is never a merge partner.** Its rank counts only
  its scanner findings, so a tool whose `verify` did not finish could rank ahead of a fully
  analysed one and be named as its target while its own line reads "not enough evidence". It
  may still merge into a fully analysed tool: its capabilities come from the tool model.
  *Cost if wrong:* a real duplicate of a half-analysed tool reads fix or keep instead of
  merge until `verify` finishes; the facts still name the tool it shares the most rows with.
- **Merge chains are stated, not collapsed.** When the partner is itself merge or replace,
  the merging tool's overlap fact adds the partner's own verdict ("whose own verdict is merge
  into `c`"); `merge_into` stays the partner. Collapsing to the final target would name a
  tool the merging one may share no capability with, so the overlap fact, the why line and
  the shared-code citation would no longer match it. The ranks fall strictly along a chain,
  so it always ends. *Cost if wrong:* the reader follows the chain by hand, one fact per
  step, and the brief's one line shows only the first step. `VERDICT_RULES_VERSION` moved to
  2026-12-09.1, so `compare` reruns once.

## Business context per tool (UNVAR-135)

- **The context lives in `engagement.yaml` under `context.<tool>`, not in `tool.yaml`.**
  `tool.yaml` is the ingest record, written by `add` and thrown away when a tool is removed
  and added again; the consultant already keeps every other judgement (constraints, triage)
  in `engagement.yaml`, and a config value there gets the usual dotted-key error and
  unknown-setting warning. `tools:` stays a list of names, so nothing that reads it changes.
  *Cost if wrong:* a consultant looking in `tools/<tool>/tool.yaml` for the owner does not
  find it there; the README documents where it is.
- **Every field is optional and blank text is not recorded.** An empty `context`, an entry
  with nothing set, or `owner: " "` record nothing, change no inputs hash and leave every
  document byte for byte as it was (the golden files, `brief.md` included, were written by
  the code before this change). `users` is a whole number or a band, `N-M` (low to high) or
  `N+`; anything else is refused, because the column is read as a count. *Cost if wrong:* a
  consultant cannot write "about 40" or "all of finance"; notes can.
- **Candidate verdict rule 7: a tool with at least one critical finding whose criticality is
  `low`, or whose status is `abandoned`, is retire, unless its criticality is `high` or it is
  named in `consolidation.must_keep`.** It runs after rule 2 (merge) and before rule 3
  (replace) and rule 4 (fix), first match wins: after merge, so a tool whose capabilities
  another tool already has is still pointed at that tool; before replace, because rebuilding a
  tool nobody relies on is not worth pricing. High criticality wins over abandoned: a high-criticality tool is never retired by a
  rule, only by `consolidation.retire`. High findings alone never trigger it, and neither do
  medium criticality, `pilot` or `production`. It keeps the number 7 so that rules 1 to 6 keep
  the numbers earlier comparisons show; `VERDICT_RULES_VERSION` is 2026-12-07.1. *Cost if
  wrong:* a low-criticality tool with one critical finding that is cheap to fix is proposed for
  retirement; the why line says the reason and asks to confirm nobody relies on it, and
  `must_keep` overrides it.
- **A tool rule 7 retires is never a merge partner.** Rule 2 skips, as a partner, any tool
  that meets rule 7's test (a critical finding, criticality `low` or status `abandoned`,
  criticality not `high`, not in `must_keep`), as it already skips tools named in
  `consolidation.retire`; the test is applied to the partner whatever rule the partner itself
  ends on, so the choice does not depend on rule order. Without this, a business-critical tool
  with more findings was told to merge into an abandoned tool the same brief proposed to
  retire. The tool then merges into another candidate, or goes on down the rules; its facts
  may still name the retired tool as the one sharing the most rows, which is true. Whether a
  high-criticality tool should ever merge into a lower-criticality one is left to the owner
  (UNVAR-166 settled it: see "Merge direction follows criticality").
  *Cost if wrong:* a tool whose only overlap is with a tool rule 7 retires gets fix or keep
  instead of merge.
- **The verdict facts gain a business context line only when the engagement records any**
  ("business context: criticality low, users 10-50, no owner recorded", or "business context
  not recorded"), so engagements without context keep their facts. *Cost if wrong:* none
  beyond a longer facts cell.
- **"No named owner recorded" (low, process, effort S) fires for a tool without an owner once
  the engagement records context for any of its tools, this tool's own included.** The ticket
  said "for at least one other tool"; read literally, a tool whose own context leaves out the
  owner escapes the finding while a tool with no context at all gets it, and a one-tool
  engagement can never get it. It is scanner-sourced (`scanner: business_context`), points at
  `.` with the note `engagement.yaml: context`, is never stored in a findings artifact, and is
  counted, triaged (dismiss or re-rate by its id) and exported like any scanner finding. Its
  presence alone joins the tool's `render` inputs hash, so another tool's context change
  re-renders a tool only when its owner finding comes or goes. *Cost if wrong:* a tool the
  consultant deliberately left without an owner carries a low finding; dismiss it in `triage`.
- **The action plan lists the tools in each bucket by criticality** (high, medium, low, not
  recorded), engagement order breaking ties, so the tools in a bucket, whose findings share
  that bucket's severity tier, are ordered by how much the business relies on them. The bucket
  rule itself does not change, and the highest-severity table keeps its order. Without any
  criticality the order is the engagement's, as before. *Cost if wrong:* a reader expecting
  engagement order in a bucket sees a different order; the operations guide says why.
- **The context reaches models only as facts, without the owner's name.** The consolidation
  request gains a "Business context" section and the comparison's and brief's prose facts a
  `business_context` entry, each only when context is recorded, so the requests of an
  engagement without it are unchanged and the response cache answers them; no prompt version
  is bumped. The owner's name becomes `owner recorded`: no model call needs a person's name.
  Columns, verdicts and the owner finding are read from `engagement.yaml` (comparison.json
  copies it as `contexts`), never from model output. A context change reruns `compare`, and
  the consolidation call, because the context is in its prompt. *Cost if wrong:* one
  consolidation call per context edit.
- **Free text is escaped, not code-spanned.** Owner, team and notes go through the `plain`
  filter: every character that can open inline Markdown (``\ ` * _ [ ] < > | ~ & # : @ ! $``,
  and the dot of `www.`) gets a backslash, so a value cannot add a link, image, autolink, HTML,
  TeX math, emphasis or table cell, and still reads as typed in Word and HTML. *Cost if
  wrong:* the raw Markdown shows backslashes; the exports do not.

## Dependency trust (UNVAR-134)

- **Trust is part of the `dependencies` scanner, not a scanner of its own.** It reads the
  same manifests and lockfiles, its options sit beside `offline` and `licences`, and a new
  registered scanner would need a README row and a site change for one family of findings.
  The scanner gains a rule table (`RULES`) so `scanners list` shows its rules and
  `ignore_rules` can switch any of them off, as `deployment_exposure`'s can. *Cost if
  wrong:* a consultant who wants trust findings without advisories lists the other rules in
  `ignore_rules`.
- **The offline checks read the source in the scanner; only the registry lookup runs in the
  inventory.** Sources, install scripts and integrity hashes need line numbers and nothing
  from outside the tree, so `analysis/provenance.py` reads them when the scan runs and
  nothing is added to `dependencies.json` (no resolved URL is stored, as since UNVAR-104).
  The deps.dev lookup is a network call, so it sits with osv-scanner's online lookup in the
  inventory, whose result is cached and whose inputs hash includes the online switch and the
  internal names. *Cost if wrong:* the lockfiles are parsed a second time per scan;
  milliseconds against the scan's other work.
- **deps.dev's GetPackage, called directly, decides whether a package exists.** osv-scanner
  reaches deps.dev only for licences and reports an unknown package the same way as one
  without a licence, and a range without a lockfile is not resolved at all, so its output
  cannot tell a made-up name from an unlicensed one. deps.dev is the service the online mode
  already depends on, and the request carries only the ecosystem and the package name.
  *Cost if wrong:* a package published moments ago is not yet indexed and is flagged high;
  the reviewer dismisses it with a reason (`triage.findings`).
- **A failed request makes the whole check "not checked", never a partial one.** The first
  network error, refusal or status other than 200 or 404 stops the lookups, and nothing
  found before it is reported: a high finding must not depend on how far a flaky network
  got, and the note says what failed. *Cost if wrong:* one transient error hides real
  missing packages until `run --phase inventory --force`.
- **Only declared dependencies resolved from their registry are looked up.** A transitive
  package came from a lockfile the registry already served, and git, URL, local and
  manifest-sourced packages (Poetry `source`, uv `index`, Cargo `registry`) are not the
  public registry's. An npm alias (`"x": "npm:real@^1"`) is looked up, and reported, by the
  package it names, since `x` is only the local name; any other npm protocol (`jsr:`,
  `workspace:`, `patch:`, `catalog:` and the rest) is not looked up, as its package does
  not come from the registry by that name (`registry_name`). A requirements file's `--index-url` is not treated as a source for each
  package: it may mirror the public index. *Cost if wrong:* a private package installed
  through `--index-url` is flagged high until it is listed in `internal_packages`.
- **`internal_packages` exempts names from the registry check only.** A private package
  resolved from git or a private registry is still listed under sources, and its install
  script and hash are still checked: those risks do not depend on who owns the name.
  Matching is exact or by a trailing `*` prefix, never a glob, so no pattern can backtrack.
  *Cost if wrong:* a client with many private packages sees each private registry once in
  the sources finding.
- **Severities: missing from the registry high, other sources medium, install scripts and
  missing hashes low.** A missing name is a package anyone can publish and the tool will
  install; a git or URL source is code outside every advisory database; an install script or
  a missing hash is a weakness that needs another failure to be exploited. Install scripts
  are common (esbuild, sharp), so the finding lists them for review, direct ones first.
  *Cost if wrong:* a `severity` entry under `triage.findings` re-rates a finding per
  engagement.
- **Ignoring the `registry` rule stops the lookups, not only the finding.** A consultant who
  switches it off may be keeping the client's package names from leaving the machine, so the
  inventory sends nothing then, and the switch joins its inputs hash online. *Cost if
  wrong:* toggling the rule reruns the inventory's online lookups.
- **An `.npmrc` scope routed to another registry is never looked up.** `@acme:registry=`
  sends every `@acme/*` package to the company's registry, as a Poetry `source` does for
  one package, so a lookup would send private names and flag them high. *Cost if wrong:* a
  scope that the private registry only mirrors is not checked for invented names.
- **The lookups stop after 300 seconds in all.** Each request times out after 10 seconds, but
  500 slow ones would hold the inventory for over an hour; past the budget the check is
  "not checked", as for any failure. *Cost if wrong:* a slow network shows no registry
  findings until the inventory is rerun.
- **A URL is shown through `shown` (`safe_url` on every `scheme://` token, then
  `scrub_text`), a lockfile's resolved URL by scheme and host only.** `scrub_text` alone
  leaves the query of a `git+ssh://` or `svn://` URL, which `scrub_text`'s URL pattern does
  not know. Manifest lines are what the consultant edits, so the masked URL is useful there;
  lockfile URLs repeat per package and can carry a token in the path, so only the origin is
  kept. Evidence has a note, never an excerpt of the raw line. *Cost if wrong:* a token in a
  manifest URL's path that does not look token-like is shown.
- **A credential is hidden whole or not at all, by the shared last-"@" rule.** A scheme-less
  git spec (`github:user:password@org/repo`, `bitbucket:`, `gitlab:`, `gist:`, `git:`) has
  everything between its prefix and its last "@" replaced by `***` (`mask_spec`), so a
  password holding "/", "?", "#" or "@" is never cut into a shown part; `git@host:path`
  keeps its fixed user. `mask_spec` sits beside `mask_userinfo` in `scanners/secrets.py`, and
  the manifest parser and lockfile reader apply both to every constraint, so
  `dependencies.json` and the `unpinned` finding hold the masked spec too
  (`DEPENDENCY_RECORDS` gains `git-spec-masked.2`, so a stored inventory is rebuilt once).
  An scp-style spec with no prefix and a password (`user:password@host:path`) is masked from
  its start to its last "@"; a token starting with a package manager's own protocol
  (`patch:pkg@npm:1.0.0`) is not one. A pnpm `packages` key (`blob@https://user:password@
  host/x.tgz`) is split at the first "@" after a leading scope "@", never the last, so the
  name is `blob` and the URL or git spec after it stays whole for the masks, which run
  before its peer suffix is cut at "(" (never at "_", which a password may hold). A
  URL's origin is read after `mask_userinfo`, the rule every URL mask
  shares (UNVAR-127), so a raw "/" in a password is not taken for the end of the host. A
  yarn key that is a bare URL or git spec is kept whole for the mask, and the inventory
  drops it, since no package name it reads holds a ":". *Cost if wrong:* a git ref holding
  an "@" is shown as `***@` and the rest of the ref.
- **The registry check matches names by set lookups, built once before any request.** Exact
  internal names go in one set per ecosystem, and `*` prefixes (internal ones and `.npmrc`
  scopes) in another, looked up once per distinct prefix length: an npm scope is one such
  lookup on the name's `@scope/` part. A long manifest with a long `.npmrc` then costs
  records times lengths, not records times patterns (8000 x 8000 took 9.7 s before, outside
  the 300-second budget). *Cost if wrong:* none known; a prefix still matches as
  `startswith` did.

## Less noise from unquoted secret values (UNVAR-157)

- **Translation files are skipped by path for the unquoted-value rules only.** A YAML, JSON
  or properties file whose parent or grandparent directory is `locales/`, `locale/`,
  `i18n/`, `l10n/` or `lang/` (`locales/de.yml`, `locales/de/messages.yml`), or whose
  directory holds a `.po` file (from the census, for the tree and history alike), and whose
  name or folder shows it is a translation (a locale tag such as `de`, `pt_BR`, `zh-Hans` or
  `es-419`, an ISO 639-1 language with only known ISO 3166 region or ISO 15924 script
  subtags, as the name, its last `.`, `_` or `-` part or the folder, or a bundle name:
  `messages`, `translations`, `translation`, `strings`), or a `messages_*.properties`
  bundle, is not read by `config_assignment` or `kubernetes_env`, so `password: Passwort`
  is a label again. Every other rule still reads it, so a key with a
  known shape or a quoted credential is still reported, and an `.env`, INI, `.conf` or
  `.npmrc` file in such a directory is config, read as before (review). A locale directory
  deeper up (`services/i18n/src/main/resources/`) does not count, and deployment or
  application config is never a translation wherever it sits: `docker-compose*`,
  `compose*.yml`, `application*` and `bootstrap*` properties or YAML, `values*.yaml`,
  `deployment*`, `Chart.yaml`, `kustomization.yaml`, `helmfile*`, and anything under a
  `k8s/`, `kubernetes/`, `helm/`, `charts/`, `deploy/` or `.github/` directory (QC: a
  service named `i18n` or a `lang/docker-compose.yml` lost its real secrets). That list
  alone was not enough (second QC: `services/i18n/config.yml`, `lang/secrets.yml`,
  `i18n/configmap.yaml`, `i18n/appsettings.json` and a dozen more lost their secrets), so a
  file must also show positive evidence that it holds translations; a dotfile never does
  (third QC: unchecked subtags made `my_keys.yml` and `no_auth.yml` read as tags). *Cost if
  wrong:* an unquoted secret committed in a translation file is reported only if gitleaks or
  another rule finds it; translations nested three or more levels under a locale directory
  (`config/locales/views/users/de.yml`) or with another name are read as config again, so
  their labels are noise; and a config file in a locale directory that is named, suffixed or
  foldered like a language (`config.de.yml`, `tls-ca.yml`, `lang/cs/config.yml`) loses its
  unquoted secrets, since `config.de.yml` and `devise.de.yml` look the same.
- **A Helm or Kubernetes key ending in `Secret`, `secretName` or `secretRef` whose value
  reads as a Kubernetes object name is a reference, not a secret.** The key is camelCase
  (`adminPasswordSecret`, `imagePullSecret`) or a dotted or bare lowercase `secret`
  (`tls.secret`); a snake, kebab or upper case key (`JWT_SECRET`, `client_secret`,
  `jwt-secret`) holds its value, since `JWT_SECRET=keyboard-cat-session` in an `.env` file is
  the hardcoded secret it looks like (review: any case dropped it). Only in a YAML file: a
  Secret is named in a manifest or values file, so `jwt.secret=acme-portal-signing-key` in a
  properties, `.env` or INI file is reported (QC). The value must be DNS-1123
  (lowercase letters, digits, `-` and `.`, at most 253 characters), have at least two parts
  joined by `-` or `.`, and no part of 8 or more characters that mixes letters and digits:
  `grafana-admin` and `my-tls-cert-name` are names, `k8x2m9q4w7e1r5t3`, lowercase hex and a
  UUID are not. *Cost if wrong:* a passphrase of lowercase words joined by `-` under a
  camelCase `clientSecret` or a bare `secret:` is missed, and an upper case
  `IMAGE_PULL_SECRET=regcred-private` is reported.
- **Names public by design come from `client_exposure`'s `public_names` default, imported,
  not copied.** `secrets.PUBLIC_NAMES` is that list and `is_public_name` the one test both
  scanners use; a key holding one is never reported by the unquoted rules. The secrets
  scanner has no context in `redact_text`, so it reads the default, not an engagement's own
  list. *Cost if wrong:* a name added to `public_names` in `engagement.yaml` still shows as a
  secrets finding; a real secret under a key holding `PUBLIC_KEY` or `ANON_KEY` is missed.
- **`classpath:`, `classpath*:` and `file:` values are resource references.** *Cost if
  wrong:* a secret that happens to start with one of them is missed.
- **The two-line Kubernetes `env` form needs an env parent.** The tracker keeps the open block
  keys (a list item may sit at its parent's column) and reports a `name:`/`value:` pair only
  when the nearest parent key holds `env`, or when no parent is known (a file that is the
  list, a history hunk that starts inside it; context lines in a hunk count). A block key
  may carry an anchor, a tag and a block-scalar indicator (`extraEnv: |`, `|-`, `>2`), so a
  Helm env list rendered by `tpl` is read; a line that ends in a key the tracker cannot
  read (`"extra env":`, `{{ .Values.k }}:`, a key over 128 characters) makes the parent
  unknown, so its list is read rather than taking the outer parent's verdict (QC). *Cost if
  wrong:* a literal secret in a helmfile `set:`, an Azure Pipelines `variables:` or an Argo
  `parameters:` list is missed; a `name:`/`value:` list under an unreadable key is noise.
- **A URL password on a reserved example host in documentation is low, not dropped.** A
  README, a Markdown, reStructuredText or AsciiDoc file, or a file under `docs/`, `doc/` or
  `documentation/`,
  with a host under `example.com`, `.net` or `.org`, or the `.example`, `.test`, `.invalid`
  or `.localhost` names (RFC 2606), or `localhost`; both URL rules. A value found also
  outside such a file, in the working tree or in any commit, keeps its severity, and the
  note says why it is low. *Cost if wrong:* a
  real password reused in a README example is ranked low.
- **A flow-mapping value ends before `,` or `}` whatever the blanks after `{` or `,`.** The
  rule now consumes the `{` or `,` and any blanks instead of looking back one blank, so an
  aligned map (`{a: 1,  password: x}`) is reported, with the same fingerprint as the value
  elsewhere, and no fallback can take the closing `}` into the value. The run of blanks is
  possessive, so a 200 KB line stays linear. `SCANNER_TEXT_VERSION` is 2026-12-08.2.
  *Cost if wrong:* none known.

## File names in scanner finding text (UNVAR-131)

- **A path a scanner writes into a finding's summary goes through `code_span`.** Oversized
  files and functions, large binaries and vendored directories, hidden characters, client
  exposure, secrets and gitleaks, duplicated code, dependency manifests and end-of-life
  declarations. A name like ``we`ird|na[me](x).py`` then opens no link, emphasis or stray
  code span; its backtick is written as an apostrophe, as everywhere else. Titles, impacts
  and remediations hold no path. The deployment-exposure note naming files it could not
  parse writes them as code spans too, since Scanner notes render in the same document.
  `SCANNER_TEXT_VERSION` is 2026-12-09.1. *Cost if wrong:* a name with a backtick reads with
  an apostrophe in a summary.
- **A file whose name holds a backslash is left out of the scan, with a note.** Evidence
  must be a relative POSIX path, and that check stays (a model's `dir\app.py` is still
  refused). The scan phase drops such files from the census, metrics and dependency
  records the scanners read and says so under "Scanner notes"; the secrets scanner does
  the same for its git history and gitleaks matches. Before, one such file failed every
  scanner that reported it. *Cost if wrong:* a large file, or a secret, in a file named
  with a backslash goes unreported, though the note names the file.

## Test fixtures and placeholders are not critical credentials (UNVAR-172)

- **A fixture value in a test file is a low "test credential".** A file is a test by its path
  alone (the inventory's `TEST_DIRS` and `TEST_FILE_RE`, plus `fixtures/`, `__fixtures__/`,
  `mocks/`, `__mocks__/`, `testdata/`, `.test`/`.spec` ES module and CommonJS files, and files
  named for fixtures or mocks), so the working tree and history agree. A value reads as a
  fixture when it holds `fixture`, `test`, `mock`, `example`, `dummy` or `fake` at its start or
  after a non-letter, or a whole run of three or more `x`; never when it carries a live key's
  prefix (`sk_live_`, `rk_live_`, `AKIA`, `ghp_` and the like, or `_live_` anywhere), and never
  for a vendor rule (Anthropic, OpenAI, AWS, GitHub, Slack, private keys). Only when every
  occurrence, in the tree and in history, is such a value in a test file is the finding low,
  with the note "test credential: a fixture value in a test file" and the tag
  `test-credential`; the title, and so the finding id, is unchanged, and the finding still
  names the file and line. *Cost if wrong:* a real credential whose value happens to contain
  `test` or `mock`, committed in a test file, is rated low rather than critical or high; config
  files under test directories count as test paths (`src/test/resources/application-prod.yml`,
  `deploy/fixtures/prod.env`), so a real credential with such a value there is rated low too;
  and a fixture named otherwise (`bypass-value-1`) is still critical.
- **Commented placeholders in `.env.example`, `.env.sample` and `.env.template` are not
  credentials.** A line starting with `#` whose value, after a vendor prefix (`sk_test_`,
  `sk_live_`, `rk_`/`pk_` likewise, `whsec_`, `cs_test_`, `cs_live_`) comes off, is a
  placeholder (`xxx`, `<...>`, `changeme`, `your-...`) is dropped, in the tree and in
  history. That includes a commented live-prefixed value whose body starts with a fixture
  word (`# STRIPE_SECRET_KEY=sk_live_test...`): the prefix comes off first. The drop applies
  only to rules outside the vendor rules: a commented Anthropic, OpenAI, AWS, GitHub, Slack or
  private-key match is read exactly as in any other file. An uncommented line, a commented
  real-looking value, and any `.env` that is not a template are read as before. *Cost if
  wrong:* a template that documents a real key's vendor prefix with a placeholder hides
  nothing; one with a real value is still reported; a real live key commented out in a
  template with a body like `sk_live_test...` is dropped.
- **Stripe test-mode credentials are rated at most medium.** A value starting `sk_test_`,
  `rk_test_` or `cs_test_`, or a PaymentIntent client secret (`pi_..._secret_`) in a test
  file, is capped at medium (low when it is also a test credential), with the reason in the
  note ("Stripe test-mode key (sk_test_): reaches test data only; live keys start sk_live_")
  and the tag `stripe-test-mode`; `sk_live_` and `rk_live_` keep their severity. Any
  `sk_test_`, `rk_test_` or `cs_test_` value in a test file is low, not medium, because the
  `test` in its prefix makes it read as a fixture (UNVAR-182). A client secret that holds
  `_live_` anywhere (`pi_x_secret_sk_live_...`) is not capped, as `reads_as_fixture` already
  decides (UNVAR-182). A client
  secret is not a key and cannot be rolled, so it gets its own impact and remediation (it
  lets a holder confirm or read that one payment; treat it as test data and do not ship it)
  and the extra tag `stripe-client-secret`. So does a `cs_test_` value, a Checkout Session
  secret: its note reads "Stripe test-mode Checkout Session secret (cs_test_): reaches test
  data only; live ones start cs_live_", and its remediation says to create the session when
  it is needed and expire it if it is still open, never to roll a key (UNVAR-182,
  `SCANNER_TEXT_VERSION` 2026-12-15.8). There is no
  built-in Stripe rule: the prefix is read on a value found after a secret-named key.
  gitleaks' `stripe-access-token` hits are redacted, so their mode cannot be seen and they
  stay critical or high. *Cost if wrong:* a test-mode key that reaches real customer test
  data, or a client secret outside a test file that is in fact live, is rated lower than it
  should be; a test-mode key found only by gitleaks is overrated.
- **A gitleaks hit the repository's own `.gitleaksignore` lists stays visible, at low.**
  gitleaks runs on an absolute root, so a repo-relative entry (`path:rule:line`) rarely
  matches its hits and gitleaks reports them anyway. Unvarnish reads the scanned root's
  `.gitleaksignore` (at most 1 MB; a link out of the root is not followed; `#` lines are
  comments; `commit:path:rule:line` entries are history entries; an entry whose line is not
  1 to 9 digits is skipped, so a huge number cannot fail the scanner) and matches path, rule and
  line, and for a history hit the same commit; a tree hit matches only commitless entries.
  A leading `./` is dropped, and an absolute entry names the longest path the scan knows
  (a working-tree file or a gitleaks hit) that it ends with at a `/` boundary, so
  `/ci/repo/src/ax.ts` names `src/ax.ts` and not a root `ax.ts`. Entries are indexed, so each
  hit is one lookup however long the file is. A listed hit is low, tagged `suppressed` (it keeps `gitleaks`, so its lines are
  still masked before model calls), says "listed in .gitleaksignore (suppressed by the
  repository)" in its note and one sentence more in its summary, and keeps its id. The
  "Scanner suppression files in the source" finding is unchanged and still lists the file.
  gitleaks still drops, on its own, any hit its entries match exactly; only the hits it
  still reports become low. *Cost if wrong:* a real secret a client suppressed is shown at
  low severity rather than critical, so an auditor must read the suppression finding; an
  absolute entry for a file the scan does not know (deleted, never in history) may name a
  same-named shallower file, and one for a file more than 64 directories deep names a
  shallower one or nothing.
- **The scan reruns once, and backslash names stay out of the suppression index.**
  `SCANNER_TEXT_VERSION` is 2026-12-09.3 (after UNVAR-131's 2026-12-09.1), so a scan written
  before reruns once. A gitleaks hit whose path holds a backslash is left out with UNVAR-131's
  note before the `.gitleaksignore` index reads it, so it is neither indexed nor reported.
  *Cost if wrong:* none known.

## A source folder named build (UNVAR-173)

- **A `build/` under a source root is build output only when its contents say so.** `build`
  is the one ambiguous name (`AMBIGUOUS_BUILD_DIRS`): below a source root (`src`, `lib`,
  `app`, `source` or `sources` anywhere above it, so `apps/artist/src/build` counts) it is
  analysed when it holds at least one source or test file (by `classify`, so JSON or
  Markdown alone never counts) and no build marker: a compiled file (`.class`, `.jar`,
  `.dex`, `.o`, `.so`, `.dll`, `.pyc`, `.wasm`, `.apk`, `.aar`), a generated name
  (`GENERATED_NAME_RE`, such as `.min.js`), a `.map` or `.tsbuildinfo` file, a generated
  marker in the leading comment of a file's first 1 KB (the BOM, shebang, blank lines and
  `#`, `//`, `--`, `/* */` and `<!-- -->` comments before its first code; UNVAR-182), a
  source-map comment (`//# sourceMappingURL=` or `/*# sourceMappingURL= */`) with a URL (no
  quote, space or backslash) that ends the file, where bundlers write it, plain tsc output
  (`x.d.ts` beside `x.js` with no `x.ts` or `x.tsx`, and the `.d.mts`/`.mjs` and
  `.d.cts`/`.cjs` pairs; UNVAR-182), or a
  subdirectory named `intermediates`, `generated`, `classes`, `static`, `reports`,
  `outputs` or `tmp` (Gradle commits `build/reports/` and the like). A `sourceMappingURL=`
  anywhere else, such as a test asserting a bundle has none, a regex that strips it, or a
  last line that quotes it (`export const MARK = '//# sourceMappingURL=';`), is ordinary
  build-tooling source and no marker; so is a generated marker in code, such as the banner
  string a codegen helper writes (UNVAR-182). The source-map comment is read in a file's last
  1 KB, or in the whole file when it is at most 8 KB, so an inline `data:` map in such a file
  is seen (UNVAR-182). An image beside the source is no marker.
  One marker anywhere below condemns the whole directory: a `src/build/dist/x.min.js`
  excludes all of `src/build`, its sources included, the conservative direction. The files
  weighed are those the census's own `gitignore` test leaves in: a tracked file always
  counts (so a tracked `src/build/` under a `build/` ignore rule is analysed and named in
  `tracked_despite_gitignore`), and where there is no index (a `--files` pile, or an index
  git can't read) every file the `.gitignore` files leave in counts. Symlinks are
  never followed. A `build` below a spared one is spared too, while the unambiguous names
  below it still count (`src/build/dist/x.js` is `build_output:dist`), so the vendored-code
  finding needs no change. A root `build/`, `dist/`, `out/` and the rest are decided by name
  as before. The dry-run estimate uses the same rule. A tool with such a directory reruns
  its inventory once (`SOURCE_BUILD_DIRS` in the inputs hash, `source-build.2` since
  UNVAR-182); others keep their hash.
  *Cost if wrong:* real output under `src/build/` with none of these markers is analysed
  and costs model spend, including a generated file whose banner is in a Python docstring
  rather than a comment, and a file over 8 KB whose inline `data:` map starts more than 1 KB
  before its end; a tooling source file with "DO NOT EDIT" in its leading comment
  condemns its whole directory, and so do hand-written typings beside hand-written
  JavaScript (`x.d.ts` and `x.js` with no `x.ts`); `classes`, `static`, `generated`,
  `reports`, `outputs` and
  `tmp` are also common source folder names, and such a directory stays excluded, as it was
  before.
- **Ingest still decides by name.** `is_dependency_or_build_dir` is unchanged, so an
  untracked, un-ignored `src/build/` in a git repo is still left out at ingest and named in
  `skipped_at_ingest` (UNVAR-8). Tracked directories are always copied, and the census
  judges them by their contents. *Cost if wrong:* an untracked source folder named `build`
  under a source root is not analysed.

## CWE ids on findings (UNVAR-95)

- **One table per scanner rule, complete for the weakness scanners.** `CWE_RULES` in
  `scanners/cwe.py` gives each rule its CWE ids, with the same keys as the effort bands, and
  `rule_effort` adds them to every finding of the rule. Every rule of a scanner whose
  category is security, data_handling or dependency has ids or a reason in `NO_CWE`, and a
  test fails when a new rule has neither. Other scanners' rules are exempt, except
  hardcoded_infra's `email` (CWE-200). `NO_CWE` holds the two suppression rules (they
  report a suppression, not a weakness), sast's `rule` (its ids come from each Opengrep
  rule's metadata), dependency licences (a legal matter) and ai_usage's `unbounded_calls`
  (a missing cost and time limit, which no CWE names without overstating it). The mappings
  follow the nearest CWE in MITRE's view, preferring a specific base weakness over a class:
  credentials CWE-798, untrusted sources and unpinned code CWE-829, downloads without a
  checksum CWE-494, privileged containers and broad token permissions CWE-250, exposed ports
  and host namespaces CWE-668, open RLS tables CWE-862 and permissive policies CWE-863,
  end-of-life software CWE-1104, known-vulnerable dependencies CWE-1395, known malicious
  packages CWE-506 (embedded malicious code, UNVAR-176), prompt injection
  CWE-1427 and unsafe model output CWE-1426. *Cost if wrong:* a dashboard groups a finding
  under a neighbouring weakness; the table is one edit, and the scan reruns once because the
  table is in its inputs hash.
- **A model chooses from a closed list.** `CWE_IDS` (`util/cwe.py`) is MITRE's 2024 CWE Top
  25 plus every id the rule table uses; the extract and rollup schemas offer it as an enum,
  and an id outside it is dropped with a log warning while the finding is kept. A model
  guessing freely invents plausible ids (CWE-1234 for anything), which would put wrong tags
  in a client's code-scanning dashboard. Refresh the list when MITRE publishes a new Top 25
  (each autumn): add the new entries and keep the old ones, so stored candidates still
  load, then bump the extract and rollup prompt versions. *Cost if wrong:* a model finding
  whose right id is outside the list carries none, and the consultant adds it by hand.
- **sast keeps any well-formed id.** An Opengrep rule's `metadata.cwe` is the rule author's
  own claim, so no closed list applies; the ids are normalised, deduplicated, sorted by
  number and capped at 5, and read from the first result's metadata like the category.
  *Cost if wrong:* a rule set with a wrong id puts it in the SARIF tags.
- **Additive everywhere.** `Finding.cwe` defaults empty and is left out of the artifact when
  empty, so a finding without one dumps as before; it is not part of the finding id, so
  baselines still match and the delta does not call a finding changed because it gained one.
  A validator reads `798`, `cwe-798` and `"CWE-89: ..."` alike and drops anything else
  (an id needs ASCII digits, at most six, so `int()` never meets a run long enough to
  raise), so no artifact fails to load over it. findings.md shows the ids on each finding's meta line,
  the CSV appends a `CWE` column after `Triage` (ids joined with "; "), SARIF rules carry
  GitHub's `external/cwe/cwe-<n>` tags (the union over the rule's findings), and `ask`'s
  `get_findings` takes a `cwe` filter. *Cost if wrong:* none to existing data.
- **Dependency findings rank as security alerts in SARIF.** Rules of category `dependency`
  now carry `security-severity` from the existing severity mapping and a `security` tag, so
  GitHub lists known-vulnerable and end-of-life packages as Critical/High/Medium/Low
  security alerts. An `info` dependency finding gets no score. *Cost if wrong:* a
  maintenance-flavoured dependency finding (an unpinned range) shows as a security alert.
- **Rerunning an existing engagement re-extracts every unit.** The CWE field changes the
  extract and rollup schemas, so `PROMPT_VERSION`, `ROLLUP_PROMPT_VERSION` and
  `TOOL_ROLLUP_PROMPT_VERSION` are bumped, and the next `unvarnish run` on an engagement
  analysed before this change re-extracts and re-rolls up every tool at full model cost
  (the ask prompt's version is bumped too; it caches nothing across runs). The merge itself
  spends nothing. *Cost if wrong:* one full model pass per engagement rerun; skipping the
  bump would leave cached extractions without CWE ids and their cache keys stale.

## Workflow actions locked by actions.lock (BORG-198)

- **A lockfile-covered tag counts as pinned.** `gh actions-lock` moves each action's commit
  from the `uses:` line into `.github/workflows/actions.lock` and leaves the version tag in
  the workflow, and GitHub runs the locked commit for a workflow the lockfile lists. The
  hygiene test therefore passes a `uses:` ref that is either a full commit SHA or the exact
  `owner/repo@ref` the lockfile lists for that workflow with a `sha1-` commit; a tag the
  lockfile does not list, or any tag when there is no lockfile, still fails. The owner chose
  this over keeping SHA-only pins. *Cost if wrong:* with "Require lockfile" still off, a
  workflow the lockfile does not list would run a tag unpinned, and the test only proves the
  lockfile lists it, not that the lockfile is current; `gh actions-lock --verify` checks that.

## Reasoning models on OpenAI-compatible servers (UNVAR-179)

- **Only a leading think block is reasoning.** One or more `<think>...</think>` blocks at the
  start of a reply (any letter case), an unclosed one there, or text before a bare
  `</think>` when what follows starts like structured output (`{`, `[` or a code fence: a
  template that opens the block itself, as DeepSeek-R1's and QwQ's do) are split off; a think
  tag anywhere else stays in the answer, because a finding about an AI tool may quote one.
  The server's `reasoning` or `reasoning_content` field is kept apart the same way. *Cost if
  wrong:* a model that thinks in the middle of a reply, or a template-opened block before a
  prose reply (render prose, `ask`), keeps its reasoning in the text; JSON replies are not
  affected because the object is found after the block.
- **The reasoning is never stored.** It is on the response for the call that received it
  (the self-test estimates its tokens, a failure names it) and excluded from every dump, so
  the response cache, artifacts and logs hold only the answer. *Cost if wrong:* nobody can
  read later why a model answered as it did; keeping it would add the thinking, often longer
  than the answer, to every cache entry.
- **Old cache entries with a think block are asked again; the cache version is not bumped.**
  A cached reply whose text still starts with reasoning (written before this change) is
  treated as a miss, and the fresh answer replaces it. Bumping `CACHE_SCHEMA_VERSION` would
  have done the same by changing every key, and spent again every cached answer of every
  backend, Anthropic's included, on the next rerun that reaches the cache. *Cost if wrong:*
  one fresh call per such entry; an entry the splitter does not recognise as reasoning (see
  the first ruling) is still reused.
- **`reasoning: off` sends both servers' switches.** `chat_template_kwargs.enable_thinking:
  false` (vLLM) and `reasoning_effort: "none"` (Ollama's OpenAI-compatible endpoint, newer
  vLLM), because the backend cannot tell which server it talks to; a 400 that names
  `reasoning_effort` drops that field for the rest of the run, and every request refused
  while it still carried the field (the parallel units already in flight) is resent once
  without it; a 400 to a request without it fails as before. `default` sends nothing, so
  today's requests are unchanged. *Cost if wrong:* a server or gateway that refuses unknown
  fields fails every request with a 400 until the setting is put back to `default`.
- **A reply with reasoning and no answer is retried once and never repaired.** The retry
  doubles the allowance (as far as the context window allows); the repair call is skipped,
  since there is no output to repair, and the error names `reasoning: off`. *Cost if wrong:*
  one extra call per such unit that runs out again.
- **Reasoning tokens are the server's count; the self-test may estimate.** `cost` and the
  run log show `usage.completion_tokens_details.reasoning_tokens` only when the server
  reports it, as part of the output (never added to the total or the price). The self-test
  estimates uncounted reasoning from its length (4 bytes a token, capped at the output) and
  says so. *Cost if wrong:* a server that does not report the count shows no reasoning in
  `cost`, and the estimate can be off by the tokeniser's ratio.
- **The self-test warns above 50% reasoning.** Past half, a run spends most of its output
  allowance and time thinking, and the per-call allowances (1,024 tokens for verify) leave
  little room for the answer. The warning does not change the verdict: a model that reasons
  heavily but answers well still passes. *Cost if wrong:* a warning on a model whose
  reasoning pays for itself, or none on one at 40% that still runs out on large units.

## Merge direction follows criticality (UNVAR-166)

- **Of two tools that match on capabilities, the lower-criticality one merges into the
  higher one** (the owner's option A, 2026-12-09). Rule 2 ranked merge targets by findings,
  capabilities and engagement order only, so a tool recorded as `criticality: high` could be
  told to merge into a `low` or `medium` one with fewer findings. Now, when both tools record
  a criticality and the two differ, the higher one is the target, provided the reverse merge
  is allowed: the lower tool is not in `consolidation.must_keep` and not one rule 7 retires,
  more than half of its capabilities are in the higher tool, and the higher tool is a merge
  partner (not in `consolidation.retire`, not retired by rule 7, completely analysed). If any
  of these fails, the rank-based choice stands, so must_keep and the majority threshold keep
  their meaning. A tool rule 7 retires stays retired rather than being redirected into a
  merge: the brief already proposes to retire it. The verdict stays merge; only its target
  changes, and the why line names criticality as the reason. *Cost if wrong:* the
  high-criticality target may be the tool with more findings, so the merge lands in the worse
  code; its fix verdict and facts show those findings, and the consultant can swap the
  direction by hand.
- **A flip that closes a merge cycle yields to the ranking.** The ranking orders merges
  strictly, so its chains always end; a flip goes against it, so with three or more
  overlapping tools it can close a cycle in which every tool merges and none stays (a low
  tool into a high one by criticality, the high one into a third by rank, the third into the
  low one by rank). Each such cycle holds at least one flipped merge; those pairs go back to
  the ranking and the partners are chosen again until no cycle is left. *Cost if wrong:* in
  that rare shape a `high` tool can still be told to merge into a `low` one, as before this
  change; the why line then shows the ranking sentence, so the consultant sees why.
- **Criticality recorded on one tool only is no preference.** "Not recorded" is not ranked
  below `low`: a missing value is a missing interview answer, not a judgement that the tool
  matters least, so the ranking decides as before. Equal criticality also leaves the ranking
  to decide. With no criticality recorded anywhere every verdict, why line and fact is
  unchanged. *Cost if wrong:* a `high` tool can still merge into a tool whose criticality
  nobody recorded; recording it flips the direction. `VERDICT_RULES_VERSION` moved to
  2026-12-10.1, so `compare` reruns once.

## Churn hotspots (UNVAR-177)

- **The git phase keeps every file's churn, not the top 20.** findings.md leaves out excluded,
  vendored, generated and deleted files, and `report.hotspots` can ask for up to 100 rows, so
  a top-20 list could leave the table short and the decile unknowable. `git.json` grows by one
  small entry per path in the history. *Cost if wrong:* a repository with tens of thousands of
  historical paths writes a `git.json` of a few megabytes, which render and compare read.
- **A renamed file's history follows it.** Walking the commits in `git log --date-order`
  order (newest first, never a parent before its children, so a rebased rename whose author
  date is older than the changes before it still comes first), a rename sends the old path's
  earlier changes to the file's current name (`git log -M`, whatever the operator's
  `diff.renames`), and a file created later at the old path keeps its own count. A commit's
  renames apply together, so two files that swap names keep their own histories.
  *Cost if wrong:* with history across several branches the walk is one line through them,
  so a path reused on a branch while renamed on another can lend a change to the wrong file.
- **Only code is ranked: source and test files the census keeps.** These are the files with
  metrics, so every row has lines and functions; README, configuration, lockfiles and data
  change often but are not what to fix first. *Cost if wrong:* a configuration file that
  keeps breaking does not appear; its findings still do.
- **Top decile by rank, at least one file, and at least two changes.** The decile is the
  most changed tenth of those code files (rounded up), ranked by changes, then lines
  changed, then path, so ties never widen it; a file changed once, as in a single-commit
  import, is never in it. One low maintainability finding names the oversized files in it,
  with effort band S: the split itself is the "Oversized file" finding's L. *Cost if wrong:*
  a file tied with the last one in the decile is left out of the finding by its name.
- **Function counts come from the scan.** The metrics keep only a file's longest function,
  so the `oversized_files` scanner parses each file with one over its threshold again and
  records the count in `scanner-findings.json` (`oversized_functions`); a file it cannot read
  again counts as one. *Cost if wrong:* the scan parses those files twice.
- **`report.hotspots` feeds the render phase's hash alone and is not a prose fact.**
  Changing it re-renders findings.md; the prose requests are the same, so the response cache
  answers them. The comparison's "Hotspot files" count comes from the finding, not the
  table, so it does not change with `report.hotspots`. *Cost if wrong:* none to data.
- **The table's first column is a row header in HTML.** `html-a11y.lua` treats a table whose
  first header is "Hotspot" as a summary table, as for "Severity" and "Measure", since each
  number describes the file in its row. *Cost if wrong:* a template override that names
  another table's first column "Hotspot" gains row headers too.

## Known malicious packages (UNVAR-176)

- **An advisory with a `MAL-` id is its own critical security finding (owner's choice,
  option A).** OpenSSF's Malicious Packages records, which osv.dev serves with `MAL-` ids,
  usually carry no CVSS score and no database severity, so they fell back to medium and were
  one line in "Known vulnerabilities in <package>". A package published to attack whoever
  installs it is not a weakness that may be exploited later: the hosts that installed it are
  already compromised. So any advisory whose id or aliases include a `MAL-` id (MAL-only, MAL
  grouped with its GHSA alias, or MAL grouped with a CVE) becomes "Known malicious package:
  <name> <version>", critical, category `security`, one per package, version and manifest,
  with the manifest's path and the line that declares the package. It is the dependencies
  scanner's `malicious` rule (band M: remove the package, rebuild the hosts, rotate their
  credentials; CWE-506), so `ignore_rules: [advisories]` leaves it on. The remediation says
  to remove the package and rotate every credential the hosts held, never to upgrade, since
  the next release of a hijacked package may be malicious too. Ordinary advisories of the same
  package stay in their grouped finding. *Cost if wrong:* a MAL record osv.dev later
  withdraws (a false report) reads critical until the database is refreshed and the
  inventory rerun; the consultant can dismiss it in `triage`.
- **Rated from the ids, not the stored severity.** `parse_osv` rates a MAL group critical for
  new inventories, and the scanner, the SBOM and the findings document's vulnerability count
  read the `MAL-` ids themselves, so an inventory written before this change gives the same
  result without rerunning osv-scanner; `SCANNER_TEXT_VERSION` is bumped so each scan reruns
  once (deterministic, no model calls). *Cost if wrong:* none known.
- **Never ordered by exploit data; first in its severity.** KEV and EPSS join on CVEs, and
  most MAL records have none, so EPSS would rank known malware below a likely-exploited CVE.
  Findings tagged `malicious-package` lead their severity in the findings document and the
  brief's top risks, ahead of known-exploited advisories, whatever exploit data they carry,
  so a portfolio with many KEV criticals cannot push it out of the top ten. The finding still
  carries its group's exploit data, so dismissing it as a false positive takes a KEV-listed
  CVE in its group out of the known-exploited count as any dismissed advisory does
  (UNVAR-132), and the brief marks it known exploited when it is. It is
  critical, so the brief's "Fix now" bucket and the candidate verdicts (which count critical
  findings; `VERDICT_RULES_VERSION` is unchanged) take it as they take any critical finding.
  *Cost if wrong:* a reader sees malware ranked above a known-exploited CVE; both are critical
  and fixed now.
- **The SBOM lists it under its MAL id** (`vulnerabilities`, its other ids as references),
  rated critical with a justification naming the Malicious Packages database, CWE 506 and a
  `recommendation` to remove it and rotate credentials. SARIF and CSV carry the finding as any
  other (`error`, security-severity 9.5). *Cost if wrong:* a consumer keyed on the GHSA id
  finds it under `references` instead.
- **Tested on a recorded report, not a live run.** `tests/data/osv/malicious-packages.json`
  follows osv-scanner's JSON output; MAL-2025-47141 (@ctrl/tinycolor 4.1.1) is the real
  record's id and summary, the other ids are made up. *Cost if wrong:* if osv-scanner emits
  MAL records in another shape, the test passes while a real run does not; the parser reads
  only ids and aliases, which every OSV record has.

## SARIF import (UNVAR-178)

- **An importer, not a registered scanner (owner's choice, option A: full SARIF import).**
  `scanners/external.py` runs after the registered scanners, in its own guard, and adds its
  findings and notes to `scanner-findings.json`, which already feeds triage, the baseline
  delta, the brief, `ask` and the exports. The registry, `EFFORT_RULES` and the README's
  Scanners table are unchanged; `scanners list` prints an "external (SARIF import)" line and
  a plugin named `external` is ignored with a note. *Cost if wrong:* the import has no rule
  table in `scanners list`, and its effort band is set in the importer, not the table.
- **Titles hold only charset-limited names, in code spans.** ``Imported scanner result:
  `<producer>` rule `<rule id>` ``: the producer keeps `[A-Za-z0-9._-]`, the rule id
  `[A-Za-z0-9._:/@+-]`, anything else `_`, at most 64 characters, empty `unknown`. Finding
  ids, the baseline match, the SARIF export's rule id and the executive summary's headline
  findings all read the title, so file-authored text (rule names, messages) stays out of
  them and out of every prose prompt; it goes in the summary and evidence notes only, and
  impact and remediation are fixed text. Neither part can hold a backtick, and the producer
  has no `:`, `/`, `@` or `+`, so no part renders as a link. *Cost if wrong:* changing this
  format changes every imported finding's id, so a baseline and its triage entries no longer
  match the new ids (the group match by producer and rule still pairs them in the delta).
- **Every other string is untrusted text.** Each is put on one line, its hidden characters
  (UNVAR-92) and control characters shown as `[U+XXXX]`, redacted by the secrets rules,
  capped (messages 400, names 64, versions 32), then escaped with `plain_text`, UNVAR-135's
  inline Markdown escaper, or set in a code span; notes are built the same way. Only the
  first 4,096 characters of a string are read, and a word that limit cuts is dropped, so a
  secret cut short (too short to redact) never shows in part. *Cost if
  wrong:* the exports show the escaping backslashes (known-issues.md).
- **Severity from `security-severity`, else `level`.** A finite score (the result's, then the
  rule's), clamped to 0-10: 9 and up critical, 7 high, 4 medium, above 0 low; otherwise the
  level (the result's, the rule's default, else SARIF's default `warning`): error high,
  warning medium, note and none low. A group takes its worst. *Cost if wrong:* a producer
  whose scores mean something else (not CVSS-like) is rated off; triage re-rates it.
- **Suppressions count only when accepted or without a status.** SARIF's `underReview` and
  `rejected` are not suppressions in force. A suppressed result stays in its rule's finding,
  marked, and each producer with any gets one low finding listing them, band S. *Cost if
  wrong:* a suppression under review is not listed as one; its result is still reported.
- **Paths select census files only.** A location is percent-decoded once; only no scheme or
  `file:` is read; control characters, backslashes and empty, `.` or `..` segments are
  refused; the path itself, else the longest census path it ends with, is the file. Nothing
  is opened through a SARIF path. *Cost if wrong:* see known-issues.md (another repository's
  file of the same relative name).
- **Default effort band M** for a rule's finding (`scanners.external.effort.rule` overrides),
  S for the suppressions finding (`...effort.suppression`); any other key under
  `scanners.external.effort` fails the configuration, as a built-in scanner's typo does. *Cost if wrong:* an imported rule
  whose fix is larger shows as M until re-rated.
- **Config-listed files are copied, not read in place.** Mirrors in `results/config/` are
  named by a hash of the configured path, rewritten when the bytes differ and deleted when the
  entry, or its file, goes; `add-results` copies live in `results/added/`, so pruning one
  never touches the other. *Cost if wrong:* a large SARIF file is stored twice.
- **One file's failure is that file's note.** Each results file is read inside its own guard:
  an unexpected error, including a run date whose offset carries it past the date range in
  UTC, becomes "was not imported" for that file (its type name only), and the other files'
  findings still import. *Cost if wrong:* a file that a parser bug trips is skipped whole, not
  partly imported.

## Every secret-named value on a reported line is masked (UNVAR-190)

- **A reported line hides every value after a secret-named key, in any file.** Once a
  secret is found on a line, the excerpt (and any line another scanner quotes through
  `redact_text`) shows each other value after a key ending in a secret word as
  `…[redacted]`: one shell word after `=`, `:` or a flag, the rest of the line after an
  upper-case name and a space, as Docker reads `ENV KEY value`. A value that is already a
  redaction marker is kept, so the reported value still shows its length. *Cost if wrong:*
  a harmless value after such a key (`password: str = ...` in a type annotation) is masked
  on a line that already holds a secret, and a lower-case word and a space in prose is not
  read as a key.
- **A model's quote of a masked line is masked the same way, and stored model text is
  redacted when it is written out, not asked again.** The model is shown the reported value
  as `[masked***]` (UNVAR-109) but an unreported one in clear, and quotes the line as shown,
  so `redact_text` treats a line holding that marker as a reported line. The SARIF and CSV
  exports, the rendered prose and now findings.md pass model findings through `redact_text`
  when they are written, so findings stored before this change are masked without a model
  call; `MODEL_TEXT_REDACTION` stays, since it re-asks only units with URL credentials.
  `verify` reads `…[redacted]` as a redaction, so a masked excerpt still grounds against its
  source. *Cost if wrong:* the stored model findings keep such a value until extract reruns
  for another reason (no document shows it), and a model that names the unreported value in
  prose, or quotes the line without its marker, is not masked (see UNVAR-109's known issue).

## Failed calls are charged (UNVAR-191)

- **A failed structured call charges what it spent, in the phase's own ledger entry.**
  `StructuredOutputError` and `ModelRefusal` carry the usage of the whole conversation (both
  attempts, a doubled-room retry and the repair call, up to the refusal); every model phase
  and `ask` add it to the budget and to the same ledger entry and artifact `usage` as the
  phase's successful calls, with no "failed" flag. The `config check` probe has no budget and
  writes it to its ledger entry only. `failures.json`
  records it per failure as an optional `usage` (absent in older records). The cap therefore
  trips on failures alone. *Cost if wrong:* `unvarnish cost` cannot split failed spend from
  useful spend; `failures.json` holds the per-item figure if that is ever needed.
- **Only these two exceptions carry usage.** A transport error (`BackendError`, an outage, an
  interrupt while waiting for a model slot) raised on a conversation's second or third call
  still loses the earlier calls' tokens. *Cost if wrong:* a run that fails mid-conversation on
  the network under-reports by at most two calls per item.

## Repository text in scanner findings (UNVAR-192)

- **A name or value the vetted repository chose goes through `code_span`; prose it chose
  goes through `plain_text`.** Package names, versions, constraints and licence expressions
  (every dependency rule, titles included), routes and credential keys (client exposure),
  hardcoded values (note and summary), function names (oversized files) and end-of-life
  declarations are code spans; git author names and commit messages (bus factor, bulk
  commits) are escaped plain text, since a name reads oddly in code. A name like
  `[Fix now](https://evil.example/fix)` then shows as written and no export holds an `<a>`
  built from it. `code_span` writes a backtick as an apostrophe, as UNVAR-131 does; no
  longer-fence helper exists and one was not added. Advisory ids, summaries and ecosystems
  come from the advisory databases and stay as they were. `SCANNER_TEXT_VERSION` is
  2026-12-11.2. *Cost if wrong:* a backtick in a package name reads as an apostrophe.
- **Titles change, ids do not; the baseline title match ignores backticks.** "Known
  vulnerabilities in", "Known malicious package:" and "Dependency licence outside the
  allowlist:" now hold code spans, and the finding id hashes the title, so each sets its id
  from the title as written before (`Known vulnerabilities in <name> <version>`, the raw
  text) with the same tool, category and first evidence: the id is the one earlier versions
  gave, and a `triage` entry (UNVAR-132) and a baseline keep applying. The delta's title and
  path match compares titles without backticks (`MATCH_VERSION` 2026-12-11.1) for the one
  case the id cannot cover, a malicious package whose declaration line moved, against a
  baseline written before. *Cost if wrong:* the id no longer follows the shown title for
  these three (a future change to their wording must keep the raw form); two titles that
  differ only in backticks pair; the SARIF rule id still follows the title
  (known-issues.md).
- **Hardcoded-value notes keep their `value: ` prefix with the value in a code span;**
  architecture.md's "Hardcoded values" table unwraps that span before setting the value in
  its own, so the table reads as before. *Cost if wrong:* none known.

## unvarnish.tech: the raw demo report stays out of search (UNVAR-160)

- **`noindex` on the report files, not an edited report page.** The `.md` and `.pdf` are
  served `noindex`, the `.html` `noindex, nofollow`, and the sitemap lists only the pages
  written for the site (with no hand-typed `lastmod`; since UNVAR-204 a computed one, below).
  The other route, keeping the `.html`
  indexed with a site title, header and `nofollow` links, would mean editing a report the
  site publishes as the run wrote it. The walkthrough at `/demo/` stays the indexed proof and
  links to all three files. *Cost if wrong:* the report itself no longer appears in search;
  undo by removing its header entry and adding its URL back to the sitemap.

## Test quality measures in hygiene (UNVAR-180)

- **Folded into `hygiene`, not a new scanner.** The two rules and the measures are hygiene's
  `assertion_free` and `tests_not_run`, and `ScannerFindings.test_quality` carries the
  numbers. A new registered scanner would need a row on unvarnish.tech, which
  `tests/test_site.py` requires and which waits on the owner. *Cost if wrong:* the measures
  cannot be switched off apart from hygiene; split them out with the next site change.
- **Definitions, not cases.** A test function is a definition (`def test_x`, an `it(...)`
  call with a callback, a `@Test` method), counted once however many cases a
  parametrisation gives it, and a test asserts when its body, a same-file helper it calls
  (followed to a fixed point) or its declaration (`@Test(expected=...)`,
  `[ExpectedException]`) does. An assertion is matched by name (`assert*`, `expect*`,
  `verify*`, `check*`, `ensure*`, `should*`, the verb ending the name or followed by `_`, a
  digit or a capital, AVA's and tap's `t.is` and the like, and each language's own forms),
  so a call such as `check_output` counts as one (it raises when the command fails) and
  `checkout`, `expected_value` and `asyncio.ensure_future` do not: the finding errs towards
  silence. A skipped test is
  counted and never listed as asserting nothing. *Cost if wrong:* a suite of a few heavily
  parametrised tests reads as small; a test that asserts only through another file's
  helper is listed (known-issues.md).
- **What counts as a runner.** A CI file, or a package script (`package.json` and
  `composer.json` scripts, Makefile recipes, `tox.ini`, `noxfile.py` sessions,
  `pyproject.toml` `scripts` and `tasks` tables, `justfile`, `Taskfile.yml`), whose line
  invokes a known runner, a script named for tests, or any tool with a bare `test`
  argument (`python manage.py test`, `pnpm -r test`, `bazel test //...`; `--test` and
  `nextest` too), with a CI step's `npm run X` and `make X` followed two levels. The bare
  `test` rule leaves out shell builtins and file, container and VCS commands (`test -f x`,
  `cd test`, `docker build -t test .`), an option's value, YAML keys (`stage: test`) and a
  list item that is the word alone (a stage or branch). A command that installs a package
  (`pip install pytest`, `npm i -D jest`, `pipenv install`) and a line that only labels or
  lists (`name:`, `desc:`, tox's `deps`) run nothing, so they never silence the finding; in
  `tox.ini` only `commands` are read. A build tool's convention alone (a `pom.xml`, a
  `src/test/` folder) is no runner; a CI step that invokes it is. A package script counts
  even when no CI runs it, because a developer can run it with one command. *Cost if
  wrong:* a suite run only by a CI include, a reusable workflow or a server-side job is
  reported as not run, and a script given a bare `test` argument for another reason
  (`./deploy.sh test`) counts as running the tests.
- **Runner files come from the census, and are read defensively.** Every file read is a
  live census record (no glob, no path built from repository text), never a symlink or a
  file reached through a symlinked folder, never one outside the tool, at most 1 MB and at
  most 200 files, CI files first; the summary names what was read, what was too large and
  when the cap was hit. The runner patterns have bounded repeats only, so a long line costs
  linear time; each script and target is resolved once per name and depth, so scripts that
  call themselves cost no more; and the tree walk records each call on the innermost
  function only, carrying assertions outwards and through a reverse call index once, so a
  hostile test file costs about linear time. *Cost if wrong:* a runner in the 201st file
  is missed, and the summary says so.
- **`no_ci` and `tests_not_run` both fire** when there is no CI and no script: one says no
  pipeline exists, the other that the tests exist and nothing runs them, which a package
  script alone would fix. `no_ci` still checks the filesystem at the root, as before, while
  runner detection reads census records only, so a CI folder the census excludes (a
  gitignored workflow) counts for `no_ci` and not as a runner. Neither new rule fires beside
  `no_tests`. *Cost if wrong:* two findings for one missing pipeline; dismiss one in `triage`.
- **The test fact is evidence, not a rule input.** A candidate verdict cites "tests: 0.42
  test lines per source line, 3 of 20 test functions assert nothing" (a comma, because the
  documents join facts with "; ") after the bus factor and before the business context;
  no verdict rule reads it and `VERDICT_RULES_VERSION` is unchanged. *Cost if wrong:* a
  tool with tests that check nothing can still be kept; the consultant reads the fact.
- **`max_evidence` covers `assertion_free` only.** The TODO and swallowed-error findings keep
  their fixed cap of 20, so existing reports do not change. `SCANNER_TEXT_VERSION` is
  2026-12-12.2 and `RISK_ROW_VERSION` 2026-12-12.1, so stored scans and comparisons gain the
  measures once. *Cost if wrong:* one more option name that does not apply to every rule.

## Rust in test quality (UNVAR-227)

- **`#[test]` functions, found by attribute path.** A Rust test is a `function_item` whose
  outer attribute's path ends in `test` (`#[test]`, `#[tokio::test]`, `#[sqlx::test]`),
  `rstest`, `test_case` or `wasm_bindgen_test`; `#[ignore]` skips it and `#[should_panic]`
  makes it assert. Arguments are never read, so `#[cfg(test)]` on a helper or module makes no
  test and `#[cfg_attr(windows, ignore)]` skips none. *Cost if wrong:* a custom runner
  attribute is missed, and a conditionally ignored test can be listed as asserting nothing.
- **Assertions are the `assert*!` macros.** A macro whose name, less `debug_` or `prop_`,
  matches the shared assertion names (`assert!`, `assert_eq!`, `assert_ne!`, `ensure!`), or
  a call named like one (`expect_get()`), asserts; a bare `.expect()` does not, because on
  `Option` and `Result` it unwraps. *Cost if wrong:* a test that checks only that nothing
  fails (`?`, `.unwrap()`) is listed (known-issues.md).
- **Inline test modules are read from source files.** Rust keeps unit tests in
  `#[cfg(test)]` modules of its source files, which the census classes as source. Live Rust
  source files are read, and parsed only when their bytes hold a test attribute; their test
  lines still count as source lines. *Cost if wrong:* every Rust source file is read once
  more during the scan.
- **`no_tests` depends on the measure, for every language.** hygiene measures the test
  functions once, first, in its own guard: "No automated tests" fires only with no test file
  and no measured test function, and documents call tests present on either (in practice only
  Rust parses files that are not test files). When the measure fails, the file-only rule
  decides and `test_quality` stays empty, as before. `SCANNER_TEXT_VERSION` is 2026-12-16.2
  and `RISK_ROW_VERSION` 2026-12-16.2, so stored scans and comparisons pick this up once.
  *Cost if wrong:* a crate whose only tests are inline loses "No automated tests" and shows 0
  test lines beside its test functions.

## TODO evidence and private keys in free text are redacted (UNVAR-198)

- **Hygiene excerpts go through `redact_text`, then are cut to 120 characters.** A TODO line
  (`# TODO rotate: API_TOKEN="..."`) or a swallowed-error match is stored as evidence, so it
  is redacted the way `sast` and other scanners redact the lines they quote, before the cut,
  so a value is never left half-shown. `SCANNER_TEXT_VERSION` is 2026-12-12.1, so cached
  scans rerun once. *Cost if wrong:* a TODO line that only mentions a secret-named key with a
  quoted, credential-shaped value (an example in a comment) loses that value in the excerpt;
  an unquoted value is still shown (known-issues.md).
- **A private key in free text is masked from its header to its `-----END` marker, or to the
  end of the text.** `redact_text` used to replace only the header, leaving the base64 body
  lines in clear. Now, on each line where the rule reports a header, the header becomes
  `…[redacted private key]` and the rest of its line (an inline `\n` body included)
  `…[redacted]`, each following line is `…[redacted]` until a line holding `-----END`, whose
  text before the marker is masked and the marker and what follows are kept. With no END, every line to the end of the text is
  masked: a body cut short is still a body. The line count is kept, and the text is read in
  one pass with forward-only searches, so many headers cost no more than one. *Cost if
  wrong:* prose after a quoted header with no END (a model summary that names the header and
  goes on) is masked to its end, and text after a header on its own line is masked even when
  it is not key material.
- **Verify reads the key mask as an elision.** `is_verbatim` splits a quoted excerpt on the
  redaction markers it knows; `…[redacted private key]` is now one of them, as the old
  `…[redacted N chars]` header mask was, so a model finding that quotes a key keeps its
  excerpt as a quote instead of moving it to the note. `VERIFY_LOGIC_VERSION` is unchanged:
  the marker reaches verify only in findings extracted after this change, whose inputs
  already differ. *Cost if wrong:* an excerpt from before this change that a model wrote
  with that exact marker text would read as a quote; no model writes it.

## unvarnish.tech: search terms in the home page title (UNVAR-162)

- **The search terms go in the title, the description and one plain sentence under the
  H1; the H1 keeps its tagline.** The title is the ticket's draft wording, "Unvarnish: Code
  Review CLI for AI-Generated Internal Tools" (58 characters), and the description (142)
  leads with "Command-line code review" and says "online or offline", not "fully offline",
  because model phases still need a model server and some data sets are fetched online
  first. The tagline stays because `og-image.png` renders it. The final wording is the
  owner's call at merge; the test matches the terms case-insensitively, so a rewording
  needs no test edit. *Cost if wrong:* the title departs from the other pages' "... |
  Unvarnish" pattern, and "AI-Generated Internal Tools" can read as internal tools that are
  all AI-generated; both are one-line edits.

## unvarnish.tech/docs/: generated from the user docs, committed (UNVAR-165)

- **The docs pages are generated from the repository's Markdown and committed, so the site
  keeps no build step.** `scripts/build_site_docs.py` renders named sections of `README.md`,
  `docs/site-kit.md`, `docs/operations.md` and `docs/faq.md` into static HTML under
  `site/docs/` (`uv run python scripts/build_site_docs.py`); `--check` exits 1 when the
  committed pages differ from what the sources produce, and `tests/test_site_docs.py` runs it.
  A Vercel build step would have needed a build command and Python on the site's project.
  *Cost if wrong:* every edit to a published section needs a regeneration in the same pull
  request; the test fails until it has one.
- **An edit to a published section changes `site/`, so that pull request is `ap-owner-merge`.**
  The manifest (`PAGES` in the script) names each published section by heading, so a README
  edit outside those sections leaves `site/` alone, and one inside them is a change to the
  public site like any other. *Cost if wrong:* more README edits wait for the owner than
  before.
- **The same files ship with each release.** They are in the sdist, and `scripts/site-kit.sh`
  copies them into the air-gapped kit: `README.md` at the root, `docs/faq.md` and
  `docs/operations.md` under `docs/` (so README's links to docs/operations.md resolve), beside
  `RUNBOOK.md`. The kit's checksums now walk every file, subfolders included, in place of
  `sha256sum ./*`, which stopped at a directory under `set -euo pipefail`. The Docker image
  is unchanged. *Cost if wrong:* the kit carries about 130 KB more Markdown.
- **Internal docs are never sources.** `decisions.md`, `known-issues.md`, `superpowers/`,
  `research/` and `.claude/` stay off the site; a published sentence that links one of them,
  or a section the site does not publish, links the file on GitHub instead. A link to a
  section that is published goes to its docs page, and the build fails on a link to a
  heading or file that does not exist. *Cost if wrong:* a reader of a docs page follows some
  links to GitHub.
- **markdown-it-py, pinned exactly in the dev group (4.2.0), renders them,** with raw HTML
  escaped and tables on; it was already locked as a dependency of rich, so no new package
  is installed. The pin keeps the HTML stable between machines; a bump means running the
  script again, and `--check` says so. Heading ids follow GitHub's (lower case, punctuation
  dropped, duplicates numbered -1, -2), so a link that works on GitHub works on the site.
  *Cost if wrong:* GitHub's slugs for non-ASCII headings may differ; none of the sources has
  one.

## Site changes without a new claim, and shipped files, merge after review (UNVAR-249)

- **`site/` follows the shared policy** (BORG-328). This replaces "every `site/` change is
  `ap-owner-merge`" (BORG-70), which UNVAR-165's entry above repeats for published docs
  sections. A change that adds or changes no visible text, or copy where QC reports
  `Claims: none`, merges once the reviewer and QC pass; a new or changed claim, brand or visual
  identity, pricing, legal or privacy terms and removals still wait for the owner. The other
  BORG-70 guardrails (no fork PR, no secrets in the Vercel project, a build only when `site/`
  changed) stand. *Cost if wrong:* a claim QC misses goes live before the owner reads it; a
  revert takes it down.
- **The image's build files are shipped files** (BORG-329): `Dockerfile`, `.dockerignore`,
  `docker/weasyprint.in` and `docker/weasyprint.txt`. Merging one publishes no image and
  changes nothing we host, since anything of ours that runs the image builds it at a pinned
  commit outside this repository. `site/vercel.json` is our hosting, and so is any path the
  rule does not name; hosting changes wait for the owner even when no visible text changes.
  *Cost if wrong:* a bad image change reaches `main` after review and CI's `docker` job
  without the owner, and anyone who builds the image from a clone of `main`, as the README
  shows, gets it before a release does.

## Encrypted, one-line and headerless private keys are masked (UNVAR-201)

- **`ENCRYPTED PRIVATE KEY` is a private key header.** The rule now matches PKCS#8's
  encrypted form beside RSA, EC, DSA, OpenSSH and PGP keys, so it is reported, masked from
  BEGIN to END in free text, and masked before any model call like the others. Its
  passphrase often sits in the same repository, and a weak one falls to an offline guess.
  *Cost if wrong:* an encrypted key whose passphrase is strong and kept elsewhere is rated
  critical like a plain one; the reviewer can rate it down.
- **A key on one line is judged by its own body.** When the body follows the header with no
  separator (`KEY=-----BEGIN ...-----MIIE...-----END ...-----`), with an escaped `\r\n`, with
  `\n` or `\r\n` escaped twice (a JSON string holding a string literal), or with spaces for
  its newlines (an unquoted `echo $KEY`), `_pem_inline_body` reads it as the `\n` form already
  was, instead of judging the key by the next line (often a short `DEBUG=1`, read as a
  placeholder). The spaced form counts only when every word up to `-----END` is base64 and one
  is 40 characters or more, so prose after a header ("starts with ... and ends with ...") is
  still judged by the next line. A header that ends its string (`"...-----" +`, or
  `'...-----\n' +`) still has the next line judged. The scanner's own excerpt (`redact_line`)
  now masks the rest of a key's line to its `-----END`, so an inline or one-line body is not
  shown in the finding; the header there reads `…[redacted private key]`, as in free text.
  *Cost if wrong:* a header followed directly by prose-shaped text of 40 or more letters is
  reported as a key, as the next-line rule already did.
- **A run of headerless key body lines is masked by a rule, not left as a known limit.**
  Criterion 4 allowed either; a rule is the safer choice and its false positives are cheap. In
  `redact_text`, three or more consecutive lines of 40 or more base64 characters, each with
  upper and lower case letters and with a digit, `+` or `/` among them, and the body's shorter
  last line after them (base64 holding a digit, `+`, `/` or `=`, or followed by its `-----END`
  line), become `…[redacted]`, quotes and indentation kept. A line is read past a Markdown
  quote mark, a list bullet or a line number (`> `, `- `, `12: `, `  12 | `), and past the
  brackets of a JSON or Python list; the line above a run gives up its last quoted string when
  that is a full body line after a key or a `[` (`"key": "MIIE...",`). This covers a body
  quoted without its header, a header in another string field, and stored extractions from
  before UNVAR-198, whose header reads `…[redacted N chars]` and whose body was in clear:
  findings.md, SARIF and CSV pass every stored string through `redact_text`, so the body is
  masked when they are written, with no model call and no new extract. Straight under a stored
  old header mask of a length the rule's headers had then (27, 30, 31, 33, 35, 36, 37 or 41
  characters: every kind with and without ` BLOCK`), one full body line is enough, so an
  Ed25519 key's one-line body or a two-line EC body is masked too; an old mask followed on its
  line by an inline body (an escaped line break, spaces as above, or no separator) has that
  body masked. Hex digests (one case), long mixed-case words with no digit, and a single
  base64 line (a hash) are kept. A digit is not asked of each line: one 64-character body line
  in about 50,000 has none. *Cost if wrong:* a certificate body, a wrapped base64 image or
  another base64 blob of three lines or more in model output, notes or `ask` tool text shows
  as `…[redacted]`; none of them is readable as text anyway. Readable text is masked too when
  three or more lines in a row are each one unbroken run of 40 or more letters, digits, `+`
  and `/` in both cases with a digit or slash among them: extensionless paths or routes
  (`src/Main/Services/...`) or long camelCase identifiers listed one per line. A line under a
  stored mask of a generic value of one of those lengths that is itself such a run is masked
  as a key body. Two body lines with no header or old mask above them, narrower lines and a
  headerless body joined with `\n` in one string stay in clear (known-issues.md).
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-13.1, so stored scans rerun once and their
  key excerpts are masked by the new rule. `SECRETS_MASKED` is secrets-masked-2, because the
  extract phase's own hash covers no scanner output: without the bump, extract would be
  skipped as fresh and a unit the model read an encrypted or one-line key in would keep that
  extraction. With it, extract and verify run once more. Units in files with masked values
  are asked again, from the model cache when their masked text is unchanged, so only a unit
  whose masked view changed costs a new call; verify asks its high findings again.
  `VERIFY_LOGIC_VERSION` is unchanged: the masks are `…[redacted private key]` and
  `…[redacted]`, which verify already reads as elisions. *Cost if wrong:* one extra verify
  pass per tool on the first run after upgrading.

## Findings that share one root cause are one finding (UNVAR-185)

A case-study run reported one design choice (an embedded editor that trusts its framing parent
and posts messages to `*`) about twenty times, across the source file, its tests, an upload
path, READMEs, CHANGELOGs and plans, each with a slightly different title and CWE; a server's
missing authentication appeared six times. The counts were inflated and the distinct issues
buried.

- **A deterministic pass after verification groups them** (`analysis/grouping.py`, called in
  `verify.run` once verdicts are applied). Only model findings the verifier did not reject
  take part; scanner and reviewer findings never do. No model call: a grouping a reviewer
  cannot reproduce would be worse than the duplicates. *Cost if wrong:* rephrasings the rule
  misses stay separate findings, as before.
- **The rule is leader-only and needs the same category.** Findings are ordered code before
  tests before documents (the census's classification of each first evidence path, else the
  path's own), then by severity, confirmed before unverified, path and line; each finding not
  yet grouped leads, and a later one joins it on an equal normalised title or title-word
  Jaccard of at least 0.5. A shared CWE only corroborates: it admits a member in a test or
  documentation file, or one citing a file the leader cites. There is no chaining (A like B
  like C does not make A and C one). The threshold is a constant in the module. *Cost if
  wrong:* a false merge loses information, not only a count: the member's evidence, title,
  severity, CWEs and id stay on the primary under "Also seen at", but its summary, impact,
  remediation, verification status and note, confidence and effort are dropped.
- **Two code findings with no cited file in common never merge, whatever their titles or
  CWEs** (tightened in review from the approved plan, which let an equal title or a title
  Jaccard of 0.5 merge them). One "Hardcoded credential" per file is several credentials to
  rotate, and "Missing authentication on admin endpoint" and "... on export endpoint" are two
  fixes, each with its own remediation and verification; the problem the ticket names is one
  choice restated in its tests and documents, which still group. With this rule the plan's
  "shared CWE and title Jaccard of 0.3" clause never decides anything (a code member needs a
  shared file, which admits it with the CWE alone; a test or document member is admitted by
  the CWE), so it is not coded. *Cost if wrong:* one design choice in two source files stays
  two findings (the tests and documents restating it join the first), so its count is two.
- **The primary keeps its own id, first evidence, severity and verification; no member
  lifts it.** A group without code findings takes its best test finding, else its best
  document. Members' evidence is appended (each location once), CWEs are unioned and the
  `occurrences:` tags summed. *Cost if wrong:* a confirmed high in a test file grouped under a
  medium code finding shows as medium; its own severity is still listed under "Also seen at".
- **Counts follow the artifact.** `findings.json` holds the groups, so severity counts, the
  brief, the comparison, verdicts, CSV and SARIF count each group once. The verify message and
  `ModelFindings`' verification counts are of the findings as reported, with "grouped into N
  findings by root cause" added. SARIF keeps every location (members' as related locations
  with "also seen at: <title>") and lists member ids in `properties.alsoSeenAt`; CSV appends
  `AlsoSeenAt` as its last column. `Finding.also_seen_at` is additive and left out of the dump
  when empty, so ungrouped artifacts and ids are unchanged; `VERIFY_LOGIC_VERSION` is
  `2026-12-13.2`, so verify reruns once.
- **Triage acts through the primary's id.** An entry on a member's id changes nothing and
  `run` warns with the primary's id to move it to (also when an old primary became a member);
  an entry on a primary that has members warns how many locations it now covers, and the
  dismissed table says "covers N locations". *Cost if wrong:* a reviewer who dismissed one
  member must move the entry, as for a moved id today.
- **The re-audit delta pairs groups** (`matched_by: root-cause`, `MATCH_VERSION`
  `2026-12-13.1`): a baseline finding now listed under a current finding's `also_seen_at` is
  not resolved, a current finding listed under a baseline finding's is not new, two groups
  sharing a member pair, and a primary flip is one changed entry.
- **`baseline.accepted` acts on the id a current finding pairs with**, as triage acts on
  the primary's: an accepted id that is now only a member of a group no longer applies, and
  the delta's notes name the primary to accept instead. *Cost if wrong:* the client's
  acceptance of a restatement does not carry to the group until the entry is moved.
- **No split yet.** A reviewer cannot take a member out of a group (known-issues.md).

## Findings that rest on documentation alone (UNVAR-184)

- **Documentation is a path rule; verify's is narrower than the census's.**
  `is_documentation_path` (analysis/languages.py) is true for a file in a documentation
  format (`.md`, `.markdown`, `.mdx`, `.rst`, `.adoc`, `.txt`, or a Markdown, reStructuredText
  or text language) that sits under a docs-like folder (`docs`, `doc`, `documentation`,
  `spec(s)`, `plan(s)`, `rfc(s)`, `adr(s)`, `design(s)`, `changelog.d`) or has a doc name:
  README, CHANGELOG, CONTRIBUTING or ROADMAP anywhere, and the generic CHANGES, HISTORY,
  DESIGN, PLAN or NEWS only at the tool's root, so a shipped `src/prompts/plan.md` or a
  `data/news.txt` is not documentation. Never by its extension alone, and never a manifest
  such as `requirements.txt`: `src/prompts/system.md` (a prompt the tool ships), a root
  `notes.md`, `CLAUDE.md` and `AGENTS.md` are not documentation to verify, which calls it
  with the path alone. The census is broader: `classify` asks it first (with the file's
  language), before the test-folder rule, so `docs/superpowers/specs/*.md`, which
  `spec`/`specs` in `TEST_DIRS` classed as tests, is documentation; and its older rule still
  classes every other Markdown or text file (`notes.md`, `src/prompts/system.md`,
  `CLAUDE.md`) as docs, unchanged by this ticket. So a census `docs` class does not by itself
  cap a finding: only verify's rule does. *Cost if wrong:* a design document outside those
  folders and names (`architecture/overview.md`, `src/auth/plan.md`) is not documentation to
  verify, so its findings are not capped; Markdown or text fixtures under `spec/` or `specs/` (`spec/fixtures/input.txt`)
  and a test folder's `README.md` or `tests/docs/` now class as documentation, not tests:
  the scanners that include test files only on request (`include_tests`) and the test-lines
  count no longer see them, and "Automated tests: present" no longer counts a test folder
  that holds nothing but a README. A census written before this keeps the old classes until
  the source changes; verify does not read the census, so the cap applies at once.
- **A model finding whose every cited file is documentation is capped at low and labelled.**
  `cap_documentation_findings` runs in verify after `dedupe_findings` and `ground_evidence`
  and before the high list, so such a finding is never sent to the verifier
  (`not_required`), never counts in "N high or critical", and the verify artifact records it
  as `basis: documentation` with a `capped-from:<severity>` tag holding what the model said
  (low and info keep their severity and get the label only). `ModelFindings.documentation_only`
  counts them for `unvarnish status`; findings.md, the brief and the exports count them from
  the triaged findings, so a dismissal or re-rating is respected. Only model findings are
  capped: scanner findings keep their own rules (the secrets scanner's documentation example
  rule, UNVAR-157). The finding's id is unchanged (`basis` is not in it), so a triage entry
  still matches, and a reviewer can re-rate a capped finding back up: it then counts at its
  new severity, keeps the label, and shows "re-rated from low". `VERIFY_LOGIC_VERSION` is
  2026-12-13.3 (after UNVAR-185's .2), so every verify artifact recomputes once. *Cost if
  wrong:* a real risk stated
  only in a design document (a plan that admits "we pass jobId to the shell") gets less
  weight: it is reported at low, unverified, and a reader must open it to see it. The ticket
  run found 36 of 153 high and medium findings were of this kind, so the cap removes far
  more noise than signal; the reviewer's re-rating is the way back for the rest. The same
  holds for a model finding about a live credential or a hostile instruction to an AI agent
  that sits only in a README or under `docs/`: it is reported at low and unverified, not
  exempted by category (its category is `security`, as most of the case-study's capped
  findings were). The secrets scanner still reports a credential there on its own rules, so
  the credential itself is not lost; a hostile instruction in documentation is seen only
  through the capped finding. findings.md and the brief say verification capped these
  findings at low, and add how many the reviewer has re-rated since, so the sentence stays
  true of one now rated higher.
- **The label is "documentation", not "design document".** README, CHANGELOG and
  `changelog.d` findings are capped too, and "design document" would misname them. *Cost if
  wrong:* the label is broader than the case-study's specs and plans, so a reader cannot tell
  a plan from a README without opening the evidence, which the finding lists.
- **A documentation finding that repeats a claim on code folds into it.** When another model
  finding has the same category and normalised title and cites code, the documentation
  finding's evidence is appended to it (one more occurrence) and the documentation finding
  is dropped: the code finding keeps its id, severity, wording, confidence and CWE ids, so a
  plan's wording never strengthens or relabels what the code shows (a title alone joins
  them, so a plan's claim about another place with the same title only adds a location to
  the code finding, which the verifier does not see). Its id disappears, so a
  triage entry written against it becomes a stale-id warning (`triage_warnings`). *Cost if
  wrong:* the same issue worded differently in the plan and the code stays two findings, the
  plan's one capped at low; a stale triage entry needs rewriting against the code finding.
- **The verifier is shown code evidence only.** A finding that cites code and documentation
  is verified against its code lines alone (`for_verifier`), so a plan or README that repeats
  the claim never stands in for the code. *Cost if wrong:* a finding about drift between a
  document and the code ("the README says the token is rotated; the code never rotates it")
  is verified without the README's lines, so the verifier may downgrade or reject a true
  drift claim it cannot see half of.
- **Whole-tool evidence (`.`) is neither documentation nor code.** It never makes a finding
  documentation-only on its own (a finding citing only `.` is unchanged) and never lifts the
  cap off one whose other evidence is all documentation. *Cost if wrong:* none known; no
  model finding cites `.` today.
- **Any one code path lifts the cap.** A rollup (tool-level) finding that cites a plan and
  any single code file is not documentation-only, keeps its severity and, as a medium, is
  never verified, so a claim drawn from a plan can still reach the report at medium if the
  model also names one source file. *Cost if wrong:* some plan-driven findings escape the
  cap; recorded in known-issues.md.
- **With UNVAR-185's root-cause groups, the fold runs first and a capped group stays
  documentation.** The cap and fold run before verification; `group_root_causes` runs after
  it, on what is left. So a document finding with a code finding's title is folded into it
  (its evidence added, no "Also seen at" entry, its id gone), and a capped document finding
  whose title differs can still be listed under a code finding's "Also seen at" by the
  grouping rules. A group led by a capped finding takes only other capped findings: a
  document finding that also cites code is not capped, and under a low "documentation" leader
  its code evidence would be hidden under a label it does not deserve (no member lifts a
  group). `ModelFindings.documentation_only` (`unvarnish status`) counts the capped findings
  the artifact holds after grouping, one per group, as findings.md does: a capped finding
  listed under a code finding's "Also seen at" no longer counts, since the finding it is part
  of cites code. The verify phase's message counts them as reported, before grouping, like
  its verification counts. *Cost if wrong:* two findings of one root cause stay separate when
  the capped one sorts first (same or lower severity, earlier path) and the other cites code
  too.
- **Prose written before verify is out of scope.** The tool rollup's own descriptions in
  `tool.json` (purpose, actors, the architecture document) may still draw on design
  documents; only findings are capped.

## Interpreter caches are not vendored code (UNVAR-195)

- **`__pycache__`, `.pytest_cache`, `.mypy_cache` and `.ruff_cache` get their own low
  finding.** The `vendored_bulk` scanner reported them with dependency and build directories
  as "Third-party code is versioned alongside the tool's own" at medium; a self-scan of a
  loose copy with eleven `__pycache__` folders got that finding though nothing in them was
  third-party and nothing was under version control. They are now "Interpreter caches in the
  source", low, saying build or cache output was shipped, with its own effort rule
  (`interpreter_caches`, S). Dependency directories (`node_modules`, `site-packages`, `vendor`
  ...) and other build output (`dist`, `build`, `.next` ...) keep their medium finding. The
  set is the four the ticket names, not the census's wider `TOOL_CACHE_DIRS`: `.gradle`,
  `.parcel-cache` and `.angular` stay with build output at medium. *Cost if wrong:* a cache
  folder a team really does version on purpose reads as low; and the build-tool caches left at
  medium may still be over-rated.
- **"Versioned" only for a directory git tracks.** The scanner asks git's index (the secrets
  scanner's `tracked_paths`, which uses any `.git` the copy holds); a directory counts as
  versioned when the index holds a file under it. Without git, or when git tracks none of the
  listed directories, the wording says the code or output ships with the source; when git
  tracks only some, the finding names the tracked ones. *Cost if wrong:* a `--files` copy
  that carries a `.git` is judged by that index, whereas the inventory ignores a `--files`
  pile's index, so the two can disagree on such a copy; a directory git tracks only partly is
  called versioned.

## Placeholder credentials in URLs are not reported (UNVAR-194)

- **A URL whose user and password are both placeholder words is no match, in any file.** The
  users are `u`, `usr`, `user`, `username`, `user_name`, `uname` and `myuser` (with `my_user`,
  `myusername`); the passwords `p`, `pw`, `pwd`, `pass`, `passw`, `passwd`, `password`,
  `pass_word` and `mypass`/`mypassword` (with `my_pass`, `my_password`), in any case. It is
  dropped where every other placeholder value is (`_match_line`), so both URL rules
  (`connection_string`, `url_password`) and `client_exposure`'s `has_url_password` agree,
  and such a URL is no longer masked before a model call. Only both together: `admin:pass`
  or `user:Xk93jzQ7` is still read as before, and so is a password the database rule cuts
  at a raw `@` it holds (`user:Pass@123@host`). *Cost if wrong:* a database left on the
  literal `user:pass` is not reported as a leaked credential; it is a weak default, not a
  secret someone leaked.
- **A URL on a placeholder host in a comment, a docstring or a Markdown file is matched but
  not reported.** Placeholder hosts are UNVAR-157's reserved example hosts (`example.com`,
  `.org`, `.net`, any `*.example`, `.test`, `.invalid`, `localhost`) and the bare word
  `host`; not `*.host`, a real TLD. A prose file is a `.md`, `.markdown`, `.mdx`, `.rst` or
  `.adoc` file wherever it is, or a README with no suffix or `.txt` (`readme_tool.py` is code). Comments and docstrings are found with `DocSpans`,
  a line tokenizer keyed by the language `detect_language` gives from the path (a config
  file it does not name reads as INI): strings are skipped, a line comment (`#`, `//`, `--`,
  `;` by language) runs to the end of the line, a block comment (`/* */`, `<!-- -->`) and a
  Python docstring (a triple-quoted string that starts its line and a statement) run to their
  closer across lines, and a triple-quoted or template string anywhere else is code. A
  triple-quoted string continues the line before when that line ends with an opening bracket,
  `,`, `=`, an operator, a quote or a dict key's `":`: an argument (`execute(\n """SQL"""`),
  an element or a value is code. Tree-sitter was not
  used: the scanner reads history hunks, which do not parse, and a hand tokenizer keeps the
  tree and history agreeing line for line. The spans are worked out lazily, only up to a line
  that holds a placeholder-host match, so a file without one costs nothing. A history hunk
  is read from its first added line (`--unified=0`); one that does not start the file has no
  context, so a triple-quoted string in it is code until a `def` or `class` line in the hunk
  gives one: a hunk that starts inside a docstring and closes it on a line of its own does not
  read the code after it as a docstring. *Cost if wrong:* a real password a
  developer pasted into a comment beside `localhost` is not reported; one edited inside an
  existing docstring in a later commit still is (known-issues.md).
- **The match stays, so the value is still masked and still dedups gitleaks.** The flag
  (`placeholder_url`) is read only where findings are made: a value is dropped when every
  working-tree occurrence carries it and no history occurrence lacks it, as UNVAR-157's
  low-severity rule reads `doc_example`; a value also written in code, now or in history, is
  reported where it is, citing an occurrence that is not an example. A working-tree line
  still counts as seen, so gitleaks does not report it in its place; in history, an example
  hides gitleaks hits in its commit and file only when its value is reported, so a secret
  only gitleaks finds beside a docstring example stays. *Cost if wrong:* the model is still
  shown such a URL masked with the scanner note, so a model finding can still call it a
  hardcoded credential; the scanner finding is gone.
- **This replaces UNVAR-157's low rating in prose files.** A reserved example host in a
  README or Markdown file was low; it is now not reported. The low rating stays for the rest
  of a docs directory (code such as `docs/clone.sh` that is not a comment). *Cost if wrong:*
  a consultant who relied on the low row to spot a real credential in a README example loses
  it.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-14.2, so stored scans rerun once without the
  dropped findings. `SECRETS_MASKED` is unchanged: masking now hides less (only the
  placeholder pairs), and a stored extraction made from the more masked text is still safe;
  a unit whose masked view changed is asked again anyway, since its masked digest joins its
  hash. *Cost if wrong:* none known.

## Bearer tokens and key body lines in TODO evidence (UNVAR-202)

- **A bearer token on a TODO or handler line is masked in the hygiene excerpt only.** After
  `redact_text`, and before the 120-character cut, a run of 8 or more `A-Za-z0-9._~+/=-`
  characters after `Bearer ` (any case) becomes `Bearer …[redacted]`. A letters-only word
  under 20 characters, less any full stops that end it, is read as prose ("bearer
  authentication.") and kept. The rule is not added to `redact_text`, so model text and
  other scanners' excerpts are unchanged and `SECRETS_MASKED` stays. *Cost if wrong:* a
  short letters-only token shows, and a token split from `Bearer` by a quote or a
  concatenation is not masked (known-issues.md).
- **A TODO marker is never looked for inside a private key.** `todo_lines` reads the file
  through `mask_key_blocks`, which masks from any `-----BEGIN ... PRIVATE KEY-----` header,
  reported or not, through the text before its `-----END` line, or to the end of the file
  when none follows, so a base64 body line that matches `/XXX+` by chance is not counted.
  The line count is kept, so the numbers still match the editor's. *Cost if wrong:* a real
  TODO below a header with no END (a scanner that quotes the header as a string) is not
  counted.
- **Model excerpts are redacted, then cut to 200 characters,** in `to_findings` and
  `to_module_findings`, as everywhere else. The phases already redact each excerpt before
  calling them, so stored findings were not affected, and no model version is bumped.
  `SCANNER_TEXT_VERSION` is 2026-12-15.1, so cached scans rerun once. *Cost if wrong:* none
  known.

## Oversized schemas skip native mode on Anthropic up front (UNVAR-200)

- **The limit is a measured heuristic, not a published one.** Anthropic's structured outputs
  docs ([Schema complexity limits](https://platform.claude.com/docs/en/build-with-claude/structured-outputs#schema-complexity-limits),
  read 2026-12-15) publish three explicit limits: 20 strict tools per request, 24 optional
  parameters and 16 parameters with union types, across all strict schemas in a request.
  Ours meet them: `strict_schema` makes every property required (no optional parameter) and
  ToolRollup has 3 unions. The 400 the runs get ("The compiled grammar is too large") is the
  "additional internal limits on the compiled grammar size" the same page names without a
  number. So the measure is ours: `schema_properties`, the properties of every object with
  each `$ref` inlined where it is used. ToolRollup counts 57 and is rejected every time (the
  PR #7 smoke test, the UNVAR-119 run on `claude-sonnet-5-5`); UnitExtraction counts 26 and
  is accepted on every run; ModuleRollup 20, AskStep 12, Verdict 3, the compare schemas 4 to
  11. DirectoryRollup counts 35 and has no live evidence either way. The limit,
  `NATIVE_SCHEMA_MAX_PROPERTIES`, is 40: over everything accepted and DirectoryRollup, under
  ToolRollup. `tests/test_schema_size.py` pins each schema's side of it, so a schema that
  grows past it fails a test rather than quietly losing native mode. *Cost if wrong:* a
  schema under 40 that the API still rejects costs one rejected call and falls back as
  before (DirectoryRollup per chunk, if it is one); a schema over 40 that the API would
  have taken loses the grammar guarantee and relies on validation, a retry and repair.
- **The backend decides, and only Anthropic's knows a limit.** `AnthropicBackend.native_schema_ok`
  answers for a schema; `native_mode` in `structured.py` asks the backend (the cache, limit
  and refusal wrappers pass the question on; the refusal wrapper asks its primary, as it does
  for `capabilities`). OpenAI-compatible backends have no such method, so they keep native
  mode for every schema and the existing fallback on a rejection. `complete_structured`,
  `first_request` (what a message batch sends) and `model selftest` all use it, so a batched
  request and the call after it still agree on the cache key. *Cost if wrong:* a refusal
  fallback on Anthropic behind an OpenAI-compatible primary gets ToolRollup natively and
  pays the rejected call, as before.
- **The tool rollup's request is the one the fallback sent.** The prompt-mode request is
  built exactly as the retry after a rejection was, so cached replies from earlier runs are
  found again. That request appends the full schema (about 5.6 KB) to a system prompt whose
  template already shows it, because the rollup requests do not set `schema_in_system`;
  setting it would save those tokens but change the cache key of every prompt-mode rollup
  request (on-prem servers without `json_schema` included), so it is left for its own change.
  *Cost if wrong:* about 1,500 input tokens per tool rollup, as the fallback already paid.
  UNVAR-211 made that change: prompt-mode requests now show the schema once (below).
- **The prose log line counts every call of a block.** After a render batch, the first call
  for a block is answered from the response cache with no tokens; when the reply misstates a
  count, the rewrite (UNVAR-94) is an ordinary call. The DEBUG line printed the first call's
  tokens, so it read `prose executive_summary: 0 tokens` beside a 2,846 in / 782 out call. It
  now sums the block's calls and says how many there were and how many came from the cache.
  *Cost if wrong:* none; the cost ledger was already right.

## Keychain keys: `keyring` is an optional extra (UNVAR-183)

- **`keyring` is the `keychain` extra (`keyring>=25`, 25.7.0 locked), not a core
  dependency.** Most runs read keys from an environment variable, and the image and the
  air-gapped site kit have no OS keychain to read; a core dependency would add keyring and,
  on Linux, `secretstorage`, `jeepney` and `cryptography` to every install and to the image.
  *Cost if wrong:* a keychain user must remember `--extra keychain` on every `uv sync`; the
  fix is moving `keyring` into `dependencies`.
- **`run --dry-run` checks only backends a model uses** (`models.default`, `models.phases`,
  `models.refusal_fallback`) that read the keychain, which is when `api_key_env` is unset, as
  `load_api_key` does. It fails even when every model phase is fresh, since the setup is
  broken either way, and it imports `keyring` but never reads a key. `config check` already
  resolved each backend and stopped on the runtime error; that error now carries the install
  command, so all three say the same. *Cost if wrong:* a dry run that would have shown
  nothing to run exits 2 until the extra is installed.

## Reviewer-added evidence is checked against the census (UNVAR-196)

- **`run` and `compare` warn, never fail, when a `triage.added` evidence entry names a file the
  tool's census does not hold or a line past the end of its file.** The check reads the census
  only for tools an added finding with evidence names. A folder (a path some census file sits
  under) and `.` are not checked, since they point at code rather than a line. A tool with no
  census yet is skipped. An excluded file counts as present, because a reviewer may cite
  vendored code on purpose. A notebook is checked against the census's cell-line count, the
  numbering the rest of the documents use; a binary file has 0 lines, so any line on it warns.
  *Cost if wrong:* a line copied from a notebook's raw JSON, a file with CR-only line endings,
  or a file the census could not read gets a needless warning; the message shows the line
  count or says the file is missing, so the reviewer can see why.

## unvarnish.tech's own mark: one source, generated icons (UNVAR-205)

- **A Python generator beside `build_site_docs.py`, not a Node script in `site/`.** The ticket
  names Utah Neat's `scripts/generate-icons.mjs` as an example; this repository's tooling is
  Python and uv, and its verify has no Node step, so `scripts/build_site_icons.py` keeps the
  generator out of the deployed root and runs its `--check` in `uv run pytest`. *Cost if
  wrong:* none for the site; another product copying it gets a Python script, not a Node one.
- **resvg-py 0.5.0 renders the SVG; Pillow 13.0.0 packs the PNG and ICO files; both pinned
  exactly in the dev group.** PyPI shows no licence for resvg-py, so the wheel was read: its
  `LICENSE` is the MIT licence (Copyright (C) 2024, baseplate-admin), and its CycloneDX SBOM
  lists only permissive licences for the bundled Rust crates (MIT, Apache-2.0, BSD-2/3-Clause,
  Zlib, Unicode-3.0, 0BSD, Unlicense; resvg itself is MIT OR Apache-2.0). It ships abi3 wheels
  that need no system library (no cairo), so it renders the SVG exactly as written. Neither
  package is a runtime dependency or reaches the served pages. *Cost if wrong:* if resvg-py
  stops publishing wheels, the fallback is drawing the source's paths with Pillow at 8x
  supersampling, parsing them from the committed SVG.
- **The lock stamps hashes of the source and the outputs, not the renderer's version.**
  `site/brand/icons.lock.json` holds the SHA-256 of `brand/unvarnish-mark.svg` (line endings
  normalised) and of every output (text files normalised, PNG and ICO as bytes); `--check`
  compares the committed files with it, never re-renders, so a different machine or a
  Dependabot bump of either package does not turn CI red or force a `site/` regeneration.
  `tests/test_site_icons.py` re-renders into memory and compares the decoded pixels with the
  committed icons within two levels, which catches a generator edit that changes the
  drawing. *Cost if wrong:* a renderer bump that moves pixels by more than two levels fails
  that test, and the fix is regenerating in the same pull request (a `site/` change).
- **The maskable icon scales the glyph to 80% about the centre on the full graphite ground.**
  The drawing's farthest corner sits 43% from the centre, outside the W3C safe zone (a
  centred circle of radius 40%); at 80% it sits at 34.5%. *Cost if wrong:* the maskable
  icon's glyph looks a little smaller than the other icons' on a launcher.
- **The header shows the mark as an `<img>` of `/favicon.svg`, not inline SVG,** at 18 px
  (a little above the 22 px name's cap height), with `alt=""` and `aria-hidden="true"` in
  place of the `.logo::before` accent square; the link's accessible name is unchanged. In
  Night the tile keeps its graphite ground and gets `outline: 1px solid var(--line-strong)`
  (3.87:1 on the Night ground; `--line-hairline` would be 1.4:1). One file serves both the tab
  and the header, so the header is never a second drawing. *Cost if wrong:* one more request
  per page, cached with the favicon.
- **`vercel.json` is unchanged.** The CSP's `img-src 'self'` covers the icons and
  `manifest-src` falls back to `default-src 'self'`; Vercel's own content type for
  `.webmanifest` is checked by curl after the deploy rather than set here. *Cost if wrong:*
  a browser that wants `application/manifest+json` ignores the manifest until a header is
  added.

## VBA macros in workbooks are analysed as code (UNVAR-181)

- **olefile 0.47 is a runtime dependency (`olefile==0.47`), and the MS-OVBA decompressor and
  `dir` parser are our own (about 400 lines in `analysis/workbooks.py`).** olefile reads the
  OLE compound file; its licence is BSD-2-Clause, with the permissive PIL licence (HPND) for
  the code it took from PIL (checked in the installed `olefile-0.47.dist-info/LICENSE.txt`;
  METADATA says "License: BSD"), and it is pure Python with no dependencies. oletools and pcodedmp, which would have
  done the VBA part, are not used: pcodedmp is GPL-3.0 and oletools pulls it in, and the
  image ships to clients. *Cost if wrong:* if olefile's licence were read wrongly, the image
  would carry a dependency to replace; the reader uses only `OleFileIO`, `exists`,
  `openstream` and `listdir`, so a minimal CFB reader (the test fixture writer is half of
  one) would stand in. A decompressor bug shows as a workbook listed under "Not analysed",
  never as wrong source, since a malformed container is refused.
- **Fail closed at the one read seam.** `read_source_text` and `read_source_bytes` return a
  workbook's macro view, or nothing, and never the file's raw bytes, and every scanner,
  metric, split, verify and `ask` read goes through them; a test fails if new code reads a
  source file directly. Cell values therefore never reach a scanner's excerpt or a prompt.
  *Cost if wrong:* a scanner that genuinely needs the raw file (none today) must be
  allow-listed in the guard test, and its evidence is stripped of lines in workbooks.
- **Line numbers are the VBA editor's.** `Attribute` lines, which the editor hides, are
  dropped, so `Module1, line 4` is the fourth line a reader sees in the editor. Scanners run
  over a concatenated view of the modules, and the scan phase maps each view line back to
  its module and line; a finding id derived from its first evidence is recomputed from the
  module location, so ids name the module. Evidence and ids of every other file are
  byte-identical, since `vba_module` is left out of an artifact when unset. *Cost if wrong:*
  a reader comparing with an exported `.bas` file (which keeps the `Attribute` lines) sees
  lines offset by that count.
- **Four suffixes only, and only files the census called binary or data.** `.xlsm`, `.xlsb`,
  `.xls`, `.docm` are read; `.xlam`, `.xltm`, `.dotm`, `.pptm`, `.doc` and `.xla` are not, to
  keep the change to what the owner approved. A workbook under an excluded path stays
  excluded and binary. Only the canonical VBA part is read (`xl/vbaProject.bin`,
  `word/vbaProject.bin`, or `_VBA_PROJECT_CUR/VBA` in an `.xls`); a VBA part anywhere else,
  or declared elsewhere in `[Content_Types].xml`, is refused with a note rather than read,
  so a crafted file cannot show one project to Excel and another to Unvarnish. *Cost if
  wrong:* a legitimate add-in or template format is missed until its suffix is added.
- **Limits:** 64 MB per workbook on disk and per VBA part, 1 MB for `[Content_Types].xml`
  and the decompressed `dir` stream, 1 MB per module, 5 MB for a project's source (split's
  own file limit; counted both as decompressed, `Attribute` lines included, and as shown, so
  modules of nothing but `Attribute` lines cannot add up to unbounded work), 10,000 modules,
  31-character module names that must be VBA identifiers (letters, digits, `_`, Unicode
  letters allowed), no two names equal ignoring case, no two modules naming one stream. The
  compound file is guarded before and while olefile reads it, since olefile only logs these
  defects and reads on: a header that names more FAT sectors than the file holds is refused
  before olefile opens it, and any stream (the directory's, the MiniFAT, the mini stream, a
  module's) declared larger than the file's sectors is refused before it is read, so a
  looped sector chain cannot be followed past the file's size. The streams one project reads
  count against its container's own size. Decompression checks every chunk and stops at the
  limit. So a crafted container costs memory of the order of its own size plus the limits,
  and work bounded by them. A compound file olefile cannot parse is "corrupt", listed with
  its reason, like a broken zip. *Cost if wrong:* a real project past a limit is listed
  under "Not analysed" with the limit named.
- **No prompt version bump.** A VBA unit's extract prompt names the module and its lines
  (`module Module1, lines 1-9 of the module`), and the rollup labels the unit with its
  module; both branches run only for VBA units. A test pins the hash of every system prompt
  and of the module, directory, tool, verify, plain-file and notebook messages, so cached
  extracts of every other file stay valid. No `SCANNER_TEXT_VERSION` bump either: scanner
  text for tools without a workbook is unchanged. *Cost if wrong:* a cached result for a
  workbook from before this change cannot exist, since workbooks were binary and never
  extracted.

## Macro workbooks: misnamed files, two VBA parts and double reports (UNVAR-216)

- **Another format under a workbook's name is listed, not read.** A `.xls`, `.xlsm`, `.xlsb`
  or `.docm` file that starts with neither the zip nor the OLE signature (an HTML or CSV
  export, Excel's UTF-16 text, a script, junk) still reads as nothing, and the inventory now
  says so under "Not analysed". The reader already read those first eight bytes and cached
  the answer, so nothing more is read, and the note never quotes the file or guesses its
  format. It says that the built-in scanners and the models did not read the file, not that
  nothing did, since gitleaks and the git history check can still report a secret in one. An
  empty file and a real workbook without macros get no note. Reading the HTML or CSV as text
  was not chosen: it is usually an export of records, which UNVAR-231 keeps away from the
  models. *Cost if wrong:* a tool with many such exports has a line for each in its
  "Not analysed" list.
- **Such a file has no language.** A shebang line in a file named `tests/run.xls` made it a
  Python test file, whose raw text the test-function measure parsed. That measure now reads
  through the same seam as every other reader, and the inventory gives a language to a file
  with a workbook's name only when its macros read. *Cost if wrong:* a real script under such
  a name is not analysed; the note names it.
- **Two VBA parts refuse the workbook.** A package with more than one entry whose name ends
  in `vbaProject.bin`, in any case, was read at the first canonical one. Python lists both
  copies of a duplicate name, and Excel may open the other, or follow a name that differs in
  its case or slashes, so the macros shown might not be the ones that run. Neither is read,
  and the note says "more than one VBA project part". *Cost if wrong:* a package that carries
  a stray second part, which Office does not write, is not analysed until it is saved again.
- **A gitleaks hit beside a built-in one is kept.** It is rare, because gitleaks' default
  rules skip `.xls` by name and it does not open a zip package. Where it happens, gitleaks
  reads the raw file and redacts the value, and its line numbers mean nothing in a module, so
  the two reports of one secret cannot be matched without risking a second secret, such as one
  in a cell. The double report is a known issue instead. *Cost if wrong:* a reviewer dismisses a duplicate by hand.
- **Reruns.** The inventory of a tool that holds a workbook reruns once (`WORKBOOK_READER` is
  `vba-modules.2`), and its scan follows when the census changed: a new note, or a script that
  lost its language. No scanner's text or rule changed, so `SCANNER_TEXT_VERSION` stays
  2026-12-21.2 and other tools keep their fresh artifacts. *Cost if wrong:* a gitignored
  workbook with two VBA parts, which only the secrets scanner reads and no note lists, keeps
  its stored findings until the scan next reruns.

## A reviewer note without a dismissal or re-rating (UNVAR-187)

- **`status: accepted`, not a bare `note:`.** A triage entry with `status: accepted` and a
  `reason` (the note) and a reviewer name keeps the finding at its own severity and in every
  count; `findings.md` shows "Reviewer note: <reason>, by <reviewer>" under the finding (after
  the title in a compact row), the triage summary line counts it, and the CSV `Triage` column
  reads `accepted by <reviewer>: <reason>`. A status says what the entry does, as
  `false_positive` does, so the validator keeps "every entry says what it does" and a
  missing reason is refused with the id, as for a dismissal; a bare `note:` would be a third
  shape beside `status` and `severity`. `accepted` with a `severity` is refused (an accepted
  finding keeps its severity). The word is shared with `baseline.accepted` (risk accepted by
  the client in a re-audit), which is a different list. *Cost if wrong:* a reviewer who
  expects to write `note:` gets a validation error naming the fields; adding `note:` later
  as another spelling is additive.
- **A severity override to the severity a finding has is refused, at run time.** The
  configuration cannot know a finding's severity, so the entry is not applied (no "Re-rated.
  medium → medium", no re-rated count) and `run` and `compare` print a warning naming the id
  and pointing to `status: accepted`, like the other entries that change nothing. *Cost if
  wrong:* the check uses the artifacts' severity, so an override that a model rerun makes
  redundant goes quiet with a warning rather than failing the run; a reviewer who misses the
  warning loses the reason, which the documents no longer show.
- **SARIF: a result property, not a suppression.** SARIF 2.1.0 §3.27.23 calls each
  suppression object "a request to suppress a result (that is, to exclude it from result
  lists, bug counts, etc.)", and §3.35.3's `underReview` means "the engineering team is
  discussing the result to decide if they will suppress it": neither is what an accepted
  finding is (the reviewer has decided it stands), and a consumer may hide or dismiss any
  result that has suppressions. So an accepted result has no `suppressions` and carries the
  note in `properties.triage` (`accepted by <reviewer>: <reason>`), like a re-rating's;
  every viewer shows it as found at its severity. *Cost if wrong:* a consumer that reads only
  standard fields never sees the note. Note: §3.27.23 also says a run's results' `suppressions`
  are all null or all non-null, which the dismissals' suppressions (UNVAR-132) already do not
  meet; this change adds no suppression, so it neither fixes nor worsens that.

## JSON-in-prompt requests show the schema once (UNVAR-211)

- **The system template keeps the schema; the JSON-in-prompt suffix drops it.** Every
  structured system prompt (extract, the three rollups, verify, the three compare prompts,
  ask) already shows its schema through `{{SCHEMA}}`, where the instructions around it refer
  to it. In prompt mode `structured.py` used to append `JSON_IN_PROMPT_SUFFIX` and the schema
  again (about 1,500 input tokens per rollup request); now, when the system already shows the
  schema, it appends `JSON_IN_PROMPT_SHORT` ("the schema above"), as ask mode always did.
  Keeping the template's copy leaves native structured-output requests byte for byte as they
  were, so their response cache keys (Anthropic's included) do not move; dropping the
  template's copy instead would have changed every native request. *Cost if wrong:* a model
  that followed the schema better when it sat at the very end of the prompt validates less
  often on the first attempt and spends a retry or a repair call; prompt-mode cached replies
  (extract, rollups, verify, compare; not ask) are asked once more after the upgrade.
- **"Already shows the schema" is detected, not declared.** `schema_shown` is true when the
  request sets `schema_in_system` or its system contains `prompt_schema(schema)`, the exact
  rendering every template uses (`json.dumps(..., indent=1, sort_keys=True)`, now one shared
  function). Setting `schema_in_system` on the builders instead would have changed the
  request's fields, and with them every native cache key. A system that shows a different
  schema, or none (prose), still gets the full suffix. `tests/test_prompt_schema_once.py`
  checks each builder in both modes. *Cost if wrong:* a template that renders its schema some
  other way goes back to carrying it twice, which costs tokens, never correctness.

## The extract estimate is a range; CWE-346 joins the closed list (UNVAR-186)

- **The dry run shows extract as a range: the estimate, and up to 1.5 times it.** The
  ESCAPESUITE case-study run (UNVAR-174; unvarnish 15e0547, extract on Sonnet 5.5) estimated
  13.4M extract tokens and spent 18.97M (+42%). The estimator has not changed since that run:
  15e0547's `estimate_extract` prices the same, with the same 2,593-token system prompt (7,780
  bytes at 3 bytes a token). What it leaves out, read from the code:
  1. *Output.* A flat 700 tokens a unit. Sonnet 5.5 and Opus 5.5 always think, and thinking
     is billed as output even at low effort; the JSON also grows with a unit's findings.
  2. *Tokenizer.* `BYTES_PER_TOKEN` is 3, set against tokenizers near 3.5 bytes a token. The
     tokenizer Sonnet 5.5 and Opus 5.5 share counts up to 1.35 times as many tokens for the
     same text as the older ones, and the system prompt is dense JSON schema. This applies to
     every input token, the system prompt's cache reads included.
  3. *The unit message.* A flat 300 tokens for the header and neighbourhood; the message can
     carry eight 200-character neighbour purposes (about 540 tokens), plus scanner notes for
     route handlers and model calls (about 100 tokens each) that are not priced at all.
  4. *Retries.* The estimate prices one call a unit. A unit that succeeds after a retry or
     a repair call (a full re-send plus the bad output) spends more, and that run's ledger
     counted it. A unit that failed outright was not counted: UNVAR-191, which charges failed
     calls, landed after 15e0547. So a run of the same shape today records at least what
     that run did, and more if any unit fails.
  5. *Cache writes.* Each worker's first call writes the system prompt instead of reading it.
     A few thousand tokens per worker, well under 1% here.

  Spread over the 1,402 units operations.md records for ESCAPESUITE, the gap is about 4,000
  tokens a unit: more than the 1,000 a unit the estimate prices beyond the source and system
  prompt, so no single missing constant explains it, and the run's ledger is kept outside the
  repo, so its split between input, cache and output could not be read here. Without that
  split no point estimate within 15% can be justified for a repo of this shape, so the dry run
  shows the range the ticket allows instead: `≈ <estimate> tokens, up to <1.5 × estimate>`,
  each with its price. 1.5 covers the recorded 1.42 with about 6% to spare, less whatever
  failed units that ledger left out (`HIGH_FACTORS` in `model/estimate.py`), scaling every
  kind of token alike, and `tests/test_extract_estimate_range.py` pins it against a fixture
  derived from the ticket's figures, not read from the ledger. The other model phases keep
  one figure. On that run they spent about 1.9M tokens against about 1.0M estimated (the
  run's 20.85M against the dry run's 14.4M, less extract), part of it in engagement phases
  the dry run does not price; at about 9% of the run that is small, and the extract top plus
  their estimates (about 21.1M) still covers the run's total.
  *Cost if wrong:* a run that thinks or fails more than the case study (a weaker model,
  higher effort, many findings a unit) can still pass the top, and a `budget.max_tokens` sized
  to it stops the run partway (exit 3, resumable); a small repo shows a top higher than it
  will spend. Recalibrate the factor, or split it into input and output factors, from the
  `unvarnish cost` table of the next large run.
- **CWE-346 joins the closed list as a ruled extra.** The case-study run's model proposed
  CWE-346 (Origin Validation Error), the usual id for a missing postMessage or CORS origin
  check, and the closed list dropped it. It is neither in the 2024 Top 25 nor in the rule
  table, so `CWE_MODEL_EXTRA` in `util/cwe.py` holds it, and later ids a real run shows to be
  missing join it by the same kind of ruling. The schema's enum is in the extract, module and
  tool rollup system prompts, so `PROMPT_VERSION`, `ROLLUP_PROMPT_VERSION` and
  `TOOL_ROLLUP_PROMPT_VERSION` are 2026-12-15.1, and the next `unvarnish run` on an existing
  engagement re-extracts every unit and reruns the rollups once, at full model cost.
  *Cost if wrong:* a finding whose weakness is a neighbouring one (CWE-1385, missing origin
  validation in WebSockets; CWE-940, an unverified source of a communication channel) is
  tagged CWE-346, the closest id on the list.

## Live Message Batches smoke (UNVAR-159)

- **Off unless `UNVARNISH_LIVE_BATCH_SMOKE=1` and `ANTHROPIC_API_KEY` are both set; then it
  prints that it skipped and exits 0.** The key alone does not turn it on, because the
  ordinary smoke already needs it and a batch run spends more money and minutes.
  `scripts/smoke.sh --batch-only` runs the check alone, so checking batch mode does not
  also pay for the full smoke on Opus. *Cost if wrong:* someone wanting both sets the flag.
- **It runs `claude-sonnet-5-5` at low effort on a one-file fixture with two obvious high
  flaws** (`tests/data/batch-smoke/`), the model of the first live batch run (UNVAR-199), so
  that verify has findings to batch and the run costs cents. *Cost if wrong:* if the model
  reports no high finding, no verify batch runs and the check fails saying so, a false alarm
  rather than a false pass.
- **The check reads the cost ledger, not the log.** A batch reply that is errored, expired,
  refused or does not parse is sent again as an ordinary call, and only ordinary calls are
  billed as non-batch `verify` or `render` entries (cache hits cost nothing), so any such
  entry is a fallback; `failures.json` catches a request that failed both ways. Its logic is
  tested against batched runs on the stub backend. *Cost if wrong:* a fallback that bills no
  tokens would pass unseen; none does today.
- **Both engagement files in `smoke.sh` are now written whole after `init`, not appended.**
  `init` writes every key, so the appended `backends:` had become a duplicate-key error and
  the ordinary smoke stopped at its first `add`. A test loads both blocks. *Cost if wrong:*
  none; the files hold only the keys they set, and the rest take their defaults.

## Pipeline file families and URL passwords with spaces (UNVAR-168)

- **Family order, by name then content.** A file's name is tested in this order: Compose,
  Dockerfile, `*.gitlab-ci.yml`, `.github/workflows/*.yml`, `*.tf`, other YAML (a
  Kubernetes candidate). Then content moves a pipeline-named file to the Kubernetes
  candidates when it is a manifest: under `.github/workflows/` when it names `apiVersion`
  and `kind` and lacks a top-level `on:` or `jobs:` (GitHub runs a workflow only with
  both), and under a `*.gitlab-ci.yml` name when `apiVersion:` and `kind:` are top-level
  keys (GitLab reads each top-level key as a job or keyword, and `apiVersion: v1` is
  neither, so such a file never runs as a pipeline). A manifest keeps its Kubernetes
  findings whatever its name, and turning the pipeline family off does not hide it.
  *Cost if wrong:* a broken workflow with no `on:` whose script writes a manifest is read
  as a manifest and its workflow findings are missed, but GitHub never runs that file; a
  GitLab file with `apiVersion:` and `kind:` written as top-level keys is read as a
  manifest, though GitLab would reject it.
- **A file under `.github/workflows/` with a top-level `jobs:` but no `on:`** is a
  Kubernetes manifest when it names `apiVersion` and `kind`, otherwise a workflow, as
  before. *Cost if wrong:* as above.
- **Only a space, tab or line break splits a URL's shell word; a host is shown only when no
  `@` follows on the line.** A no-break space or other Unicode space is part of the word, as
  in the shell, and ends the authority without showing a host, so a password holding one
  (`https://u:12\u00a034@host`) keeps its `@` in the word and shows as `https://…`. An
  unquoted space in a password (`https://u:12 34@host`) does split the word, and so does a
  space or quote after a `/`, `?` or `#` in one (`https://u:12/x 34@host`, where `u:12`
  would pass for a host and port before the path), so any `@` later on the line hides the
  host, path or not. A YAML file's top-level keys may follow a byte order mark. No secrets
  rule or masking changes, so `SECRETS_MASKED` stays; `SCANNER_TEXT_VERSION` is
  2026-12-15.4, so cached scans rerun once. *Cost if wrong:* a plain host followed by an
  email address or another `@` later on the line (`curl https://host | sh -s --
  me@example.com`, `curl https://host/i -o- 'u@x' | sh`) shows as `https://…`.
- **A script line is judged on its source line only when that line is what the shell runs.**
  A literal block (`|`) or a plain or single-quoted scalar on one line is read line by line,
  so the excerpt is the line judged. Any other scalar (folded `>`, a plain or quoted scalar
  over several lines, a double-quoted one with its escapes) is judged on its parsed value,
  at its first line: a folded line break can be the space in a password, and `\x40` the `@`
  the source line hides, so the source line would show `https://admin:12` as a host.
  A URL whose shell word reaches the end of its line inside a quote shows no host: the
  word, and a password with a line break in it, runs on to the next line.
  *Cost if wrong:* a folded or double-quoted script that pipes two downloads to a shell
  reports one hit, at its first line, where a literal block would report each.

## UNVAR-152: an npm alias is recorded as the package it names

- **Ruling.** A `package.json` entry `"my-alias": "npm:lodash@^3.0.0"` becomes a record named
  `lodash` with constraint `^3.0.0` and `alias: my-alias`; the lockfile resolves it by the real
  name, and the SBOM purl and the advisory lookup use that name, with `unvarnish:alias` kept as a
  component property. `SCANNER_TEXT_VERSION` is 2026-12-15.3 and `DEPENDENCY_RECORDS` gains
  `npm-alias`, so stored inventories and scans rerun once. A tool that declares both `lodash` and
  an alias of it has two records named lodash; each takes the lockfile entry its own folder
  installs under its own name (package-lock's install path, a v1 key whose version reads
  `npm:lodash@3.10.1`, a yarn key's name, a pnpm importer's key, whose alias version reads
  `lodash@3.10.1` or, in v5, `/lodash/3.10.1`), so neither takes the other's version, nor a
  workspace member's. An alias never falls back to an entry installed under another name.
  *Cost if wrong:* an alias the lockfile does not show installed under its name stays
  unresolved, with the manifest's constraint, rather than take another version of the package.

## The home page's structured data carries the release version (UNVAR-163)

- **`softwareVersion` in the JSON-LD of `site/index.html` is tied to `pyproject.toml` by a test,
  not a build step.** The site has no build step and adding one is hosting config. The test
  fails in the release PR's own CI and names the fix, so every release PR now edits
  `site/index.html` (a `site/` PR, owner-merge, with a Vercel deploy). The site shows the new
  version from that PR's merge, before the tag workflow publishes the release.
  `downloadUrl` is `/releases/latest`, not a tag URL, so it never 404s in that window.
  `price` "0" and the Apache-2.0 `license` URL are public statements that match the page's
  licence section. *Cost if wrong:* a release PR that forgets the edit fails CI until it is
  made; the version shows from the release PR's merge until the tag is pushed and the workflow
  publishes, which can be hours, and that accepted gap is cosmetic; if the test is ever skipped,
  the structured data advertises a stale version to search engines.

## unvarnish.tech: one URL per page, and a branded 404 (UNVAR-161)

- **Redirect the `index.html` URLs; the slashless ones were already handled.** The ticket's
  first finding (`/demo` answering 200) did not reproduce on 2026-12-15: `trailingSlash: true`
  has been in `vercel.json` since the first commit and `/demo` answers 308 to `/demo/`. The
  real duplicates were `/index.html` and every `/<dir>/index.html`, which answered 200. Two
  permanent redirects, `/index.html` to `/` and `/:path+/index.html` to `/:path+/`, cover
  every index page, including docs pages added later, without listing them. *Cost if wrong:*
  if Vercel's matcher treats `:path+` differently from the test's translation, those URLs keep
  answering 200 (the canonical tags still point at the slash form); the curl lines in
  `site/README.md` show it after the deploy, and the fix is one explicit rule per page.
- **A static `404.html`, with no rewrites or routes.** Vercel serves it with status 404 for
  any path no file answers; a catch-all rewrite would have answered 200 and turned every
  mistyped URL into a soft 404. The page is `noindex` with no canonical, stays out of the
  sitemap, uses root-absolute URLs because it is served at any depth, and carries the four
  icon links and the header mark every page has. *Cost if wrong:* `/404.html` itself also
  answers 200 as a page of its own; it is `noindex` and linked from nowhere, so it does not
  reach search.

## unvarnish.tech sitemap: a computed `lastmod` (UNVAR-170, UNVAR-204)

- **Each sitemap page has a `<lastmod>`, computed, not typed.** This amends UNVAR-160's "no
  `lastmod`": the dates it removed were typed by hand and went stale. Search Console listed six
  pages as unknown to Google when this was written, but nothing shows that the missing dates
  were why: those pages were days old, and a `<lastmod>` is a hint about when to crawl a page
  again, not a way into the index (corrected by UNVAR-217). `scripts/build_site_docs.py` now writes
  `site/sitemap.xml` too, and a page's date is the UTC day the script first saw its current
  `<main>` content, kept with a sha256 of that content in `scripts/site_lastmod.json` (one
  page per line, sorted, outside `site/` so it is never served). Git dates at build time were
  the other route: CI checks out at depth 1, the site has no build step, and a squash merge
  dates a page by its merge, not its edit. *Cost if wrong:* a date is the day someone ran the
  generator, not the day the change merged; `--check` cannot tell a hand-edited date from a
  computed one; and a pull request that changes a page's `<main>` fails `test_site_docs.py`
  until it reruns the generator.
- **Only `<main>` counts, without the docs nav and with whitespace collapsed.** The head,
  header and footer change on every page at once (titles, nav items, the year), and the docs
  nav inside `<main>` changes on every docs page when one is added or renamed; none of them
  is a change to what the page says, so none moves a date. *Cost if wrong:* a fix made only
  in the head, such as a new title or description, keeps the old date.
- **The lock was seeded from history once.** Each page's first date is the date of the last
  first-parent commit on `main` that changed its `<main>` hash (2026-11-24 for `/demo/`,
  2026-12-10 for the case study, 2026-12-12 for the rest), not the page's last commit, which
  was 2026-12-12 for every page when it was seeded and is 2026-12-15 since #183 (UNVAR-205)
  changed every page's head and header but no page's `<main>`. *Cost if wrong:* none known; a
  wrong seed date is corrected by the page's next content change.
- **The raw demo report stays `noindex` and out of the sitemap** (UNVAR-160, unchanged).
  UNVAR-170 asked for `/demo/nodegoat-findings.html` to carry no `noindex`; that conflicts
  with the UNVAR-160 ruling, so the page keeps its header until the owner decides, and Search
  Console's "Discovered, not indexed" for it becomes "Excluded by noindex". *Cost if wrong:*
  the report stays out of search; undo as UNVAR-160 says.

## Sensitive data in Rust structs and enums (UNVAR-226)

- **Rust is read with the tree-sitter grammar, from the cache only.** The pack's Rust grammar
  is already in `grammar_languages()`, so `grammars fetch`, CI and the image ship it and no
  lock changes. A regex reader like the TypeScript one was the alternative; Rust's lifetimes
  (`'a`), raw strings and nested generics make bracket counting fragile. The pass checks
  `grammar_cached("rust")` once per run and never downloads, so it stays offline and
  deterministic: without the grammar, Rust files are counted as not read, as before, and the
  SQL in their strings is still read. *Cost if wrong:* a machine without fetched grammars
  reports Rust as not analysed, and a scan made before the grammar arrived reruns only when
  the inventory does (a recovered grammar makes it stale, UNVAR-45).
- **What counts as a field.** A struct's named fields, the fields of an enum's struct
  variants, and the names of its tuple variants (`Ssn(String)` holds an SSN); not unit
  variants (`Password` holds no value) and not tuple structs (no field names). Every struct
  and enum is "data in memory or in transit" (not persistent), like a TypeScript interface:
  derives such as Diesel's `Queryable` or sqlx's `FromRow` are not recognised, and the name
  in `#[serde(rename = ...)]` is not read. *Cost if wrong:* a Diesel or SeaORM model is listed
  as not persistent, and a field whose wire name alone is sensitive is missed.
- **`SCANNER_TEXT_VERSION` is bumped** although no report text changes: the detection rules
  do, and without the bump a cached scan of an unchanged tool keeps listing Rust as not read.
  *Cost if wrong:* one deterministic scan rerun per engagement, no model calls.

## UNVAR-167: multi-spec values and pnpm peer suffixes

- **A multi-spec value hides what it hid before, and each spec's credential too.** A
  masking change must never show text that the mask before it hid. `mask_spec` hides the
  union of: the whole value read as one spec (the mask before UNVAR-167); each word read
  alone, and each of its bare-`||` parts; and each joined run. A password may hold a space or
  `||`, so a word that may hold a credential (a URL, a git prefix, a `:` past a package
  protocol's own) runs on through the words after it up to the next one with an `@`, and on
  through the words after that which start no spec of their own (no `||`, URL, git prefix or
  credential of their own: `github:u:p@q r@org/repo`), and a run is masked as one spec and
  as its `||` parts. So `^1.0.0 || github:user:password@org/repo`,
  `https://h/a.tgz github:u:password@org/repo` and `^1||github:u:pass word@o/r` show no
  password. `provenance.shown` makes each URL safe first, then masks the whole value, so no
  mask swallows the `?` or `#` a URL is cut at; `_pnpm_version` cuts at the first `(` the
  whole value read as one spec leaves (`mask_spec_cut`), never later. *Cost if wrong:* a
  value that starts with a git or scp spec hides up to its last `@`, so
  `github:u:a@o/r github:u:b@o/s` and `github:u:a@o/r || github:u:b@o/s` show as
  `github:***@o/s` and `^1.0.0 || u:p@h:o/r` as `***@h:o/r`, losing the first spec's
  repository or range (the expected outputs of the first UNVAR-167 draft, which showed both
  specs, were changed for this); a spec with no credential (`github:org/repo`) before one
  with an `@` shows as one masked spec too.
- **A pnpm version that can hold no credential is cut at its peer suffix before it is
  masked.** `18.2.0(b@file:../b)(c@file:../c)` masked whole read as an scp-style
  `user:password@host:path` and became a garbled version (v6 keys) or lost its direct flag
  (v9 importers). A version whose text before its first `(` has no URL, no git prefix and no
  `:` but a package protocol's (`file:`, `link:`, ...), and whose rest is a peer suffix as
  pnpm writes one (balanced `(name@...)` groups and nothing else), is cut there first; any
  other (`x(u:p@h:o/r`) is still masked whole, then cut, as UNVAR-134 ruled. This is the one
  place text the mask before hid now shows: the version in front of such a suffix, which that
  mask garbled. A v5 alias never reads a `(` as a peer suffix: pnpm v5 writes peers after
  `_`. `DEPENDENCY_RECORDS` gains `multi-spec` and
  `SCANNER_TEXT_VERSION` is 2026-12-16.3, so stored inventories and scans rerun once.
  *Cost if wrong:* a git spec with peers (`github:org/repo(b@file:../b)(c@file:../c)`) still
  shows as a masked, garbled version; pnpm writes git packages as URLs, so none is known.

## An npm alias beside a plain dependency, and a yarn alias with no range (UNVAR-212)

- **Ruling.** A declared dependency takes the lockfile entries its own folder installs under
  its name before any the lockfile installs under that name in no folder it names. A nested
  copy at an alias's version (`node_modules/old/node_modules/lodash` 3.10.1 beside
  `node_modules/my-alias` 3.10.1, or a yarn berry entry keyed `lodash@npm:^3.0.0,
  my-alias@npm:lodash@^3.0.0`) is then the alias's, and the plain `lodash` takes its own
  top-level version instead of being left unresolved. In a classic yarn.lock, which writes
  `npm:` only for an alias, a key `x@npm:lodash` names lodash, for the inventory and for the
  integrity and source readers alike; berry writes `npm:` before every range and tag
  (`lodash@npm:latest`), so there a word after it is never read as a name, and berry's
  `resolution` already names the package. `SCANNER_TEXT_VERSION` is 2026-12-16.4 and
  `DEPENDENCY_RECORDS` carries `npm-alias.2`, so stored inventories and scans rerun once.
  *Cost if wrong:* a berry lockfile entry with no `resolution` keyed by an alias with no range
  is still read under the alias's name, as a transitive record of its own.

## Deployment secret gaps left after UNVAR-171 (UNVAR-215)

- **A no-break space is part of a URL password in `deployment_exposure`.** Only an ASCII
  space, tab or line break ends a URL's user information there (`URL_AUTH_RE`), as UNVAR-168
  ruled for script lines, so a Compose, Dockerfile, GitHub Actions or GitLab value such as
  `postgres://u:ab cd@h/db` is reported and its whole password masked. GitHub Actions
  `env:` and GitLab `variables:` values are judged by the secrets scanner's rules, which end
  a password at any Unicode space, so a URL password holding one is added there, without
  their placeholder check. The pattern is still one character class before the `@`. The
  secrets scanner's own URL rules and `mask_userinfo` are unchanged (known issue).
  *Cost if wrong:* text after a URL that is joined to a later `@` only by Unicode spaces
  (`https://host me@x`) is masked from the scheme to that `@`, more than needed, never
  less.
- **After an `ARG` pair reported for a URL password, the words are its value**, whatever the
  pair's name (`ARG DB_URL=postgres://u:pw@h/db <word>_TOKEN`), as after a secret-named pair
  (UNVAR-171): withheld and not reported as names. *Cost if wrong:* a build arg declared
  after such a pair (`ARG DB_URL=postgres://u:pw@h/db NPM_TOKEN`) is not reported on its
  own, though the pair on its line is.
- **No note names a build arg after the first word of a withheld `ARG` or mixed `ENV`.** Such
  a word may be the value its writer meant (`ARG DB_PASSWORD <word>_TOKEN`, `ARG A=1
  <word>_TOKEN B`, `ARG DB_PASSWORD= <word>_TOKEN`), and a value shaped like a secret name is
  still reported; withholding the excerpt while the note named it showed the value anyway.
  The finding stays, its note saying a secret-shaped name that may be a value is not shown.
  This replaces the UNVAR-171 known issue that let the note show it. *Cost if wrong:* a real
  secret name on an ambiguous line (`ARG A=1 B DB_PASSWORD`) is not named in its note; the
  file and line still say where to look.
- **`sk.` is a secret under every public name, and the docs now say so.** The code already
  reported a value starting `sk.` under any key holding a `public_names` entry, while
  known-issues called it Mapbox's alone. The code is kept, because that is the safer side:
  a public name holding a secret-scope token is the mistake the exception exists to catch,
  and a false report costs the reader one look where a miss costs a leak. *Cost if wrong:* a
  value under a public name that starts `sk.` and is not a secret is reported as one.

## n8n workflows node by node (UNVAR-232)

- **What an export is.** A `.json` file (any case, not a manifest or lockfile) whose bytes
  hold `"nodes"`, `"connections"` and `n8n-nodes-` is a candidate; only a candidate is
  parsed. It is read when it is one JSON object whose `nodes` list holds at least one type
  starting `n8n-nodes-` or `@n8n/`, every node has a type and a unique name of 1-128
  characters without control characters, parameters are an object and credentials map a
  type to a name. A candidate without that shape (a list of nodes as a string, a graph of
  another tool) is read as on main. One that has it but breaks a rule (not valid JSON, a list
  of workflows from `export:workflow --all`, duplicate names, over 64 MB, 10,000 nodes, a
  1 MB node or 64 levels of nesting) stays JSON configuration and is listed under "Not
  analysed" with the reason. Only n8n: Node-RED, Power Automate and Logic Apps are out of
  scope. *Cost if wrong:* an export of a future n8n version with another node-type prefix is
  read as plain JSON, as before, without a note.
- **The view.** Scanners, metrics, split, extract, verify and `ask` read a view through the
  read seam (UNVAR-181): one block per node, in export order. A Code node (`code`,
  `function`, `functionItem`, langchain `code` and `toolCode`) is its code verbatim, so
  line numbers match n8n's editor; any other node is indented JSON of its type, version,
  `disabled`, credential names, redacted parameters and outgoing connections. Ids, positions,
  `pinData`, `staticData` and `meta` are never read into it. The census counts the view's
  bytes and lines and calls the file source in the language `n8n`. *Cost if wrong:* a
  finding about run data stored in an export (pinned rows) is not raised; the data is never
  sent to a model either.
- **Redaction is fail-closed.** Under a secret-like name (the secrets scanner's
  `SECRET_NAME_RE`), under a key that is one of the headers `Authorization`,
  `Proxy-Authorization`, `X-API-Key` or `Cookie` (`options.headers.Authorization`), or as
  the `value` of a `{name, value}` pair named like a secret or one of those headers (a
  header's name compared as n8n sends it: case, surrounding spaces and an expression's `=`
  ignored), every non-empty literal is masked whole. An `=` expression stays visible only
  when it is a pure reference: no quoted string, template literal or number other than a
  bracket index (`$json.items[0].token` is a reference; `[42]` is an array, so a literal),
  and anything the expression scanner cannot classify counts as a literal, a `/` inside
  `{{ }}` included (a comment, a regex or a division). Elsewhere, what the secrets rules
  recognise and secret-named query values (after `?` or `&`, or opening the string, as a
  form body does) are masked, and so is, by the same rule, a value under a secret-like key
  or one of those headers inside a string: a JSON pair (`jsonHeaders`, `jsonBody`), a
  JavaScript object's pair in an expression (`{ Authorization: 'Bearer ...' }`, the key bare
  or quoted, the value in any quote up to its closing quote, or to the end of the string
  when it never closes) or an unquoted header line (`-H 'Authorization: Bearer ...'` in a
  command). Every node's `webhookId` is masked wherever it appears in the
  view (a Webhook node's path is its id by default, and the URL is all an unauthenticated
  webhook asks for); it is not a literal secret, so it raises no finding.
  Whether a value is plausible (not a placeholder) decides only whether a finding is raised,
  never whether it is masked. Code-node code is source, masked by the secrets scanner like
  any file. *Cost if wrong:* a harmless expression with a literal under a secret name
  (`={{ $('Auth').item.json.token }}` names a node in quotes) is masked whole, so the model
  sees less of that parameter, and a division under a secret name is masked whole too.
- **Units.** One unit per node except sticky notes (which stay in the view for the
  scanners), never crossing a node; Code nodes split by their grammar, other nodes whole or
  windowed. Evidence and units carry `workflow_node`, which joins a finding's id only when
  set, and locations read `flow.json, node "Fetch orders", line 3`. Evidence another tool
  read in the file itself (gitleaks, Opengrep, SARIF, history) keeps its JSON line but loses
  its excerpt, since the JSON holds what the view masks. Non-Code blocks are generated JSON:
  they are left out of duplication segments and function metrics. *Cost if wrong:* a
  gitleaks or Opengrep line in an export points into the JSON, not at a node.
- **Five rules in a new `n8n` scanner, each citing the file and the node.** `webhook_no_auth`
  (high, CWE-306): a Webhook node with no authentication. `command_execution` (CWE-78):
  Execute Command and SSH nodes, high when the command is an `=` expression with `{{`, medium
  when fixed. `literal_secret` (critical, CWE-798): one finding per plausible literal, naming
  the node, parameter path and header, never the value. `external_http` (low, data
  handling, no CWE: it lists where data goes and is not a weakness by itself): HTTP Request
  nodes whose host is not a private, loopback or link-local address, `localhost` or an
  internal top-level domain; a URL built at run time says so. `agent_tools` (medium,
  CWE-250, as `ai_usage.agent_tools`): a langchain agent with `ai_tool` connections in, its
  evidence the agent and each tool. Disabled nodes are skipped, except for literal secrets,
  which the export holds whether the node runs or not. *Cost if wrong:* a disabled webhook
  or command node someone re-enables is not reported until the next run.
- **Architecture.** architecture.md's module map always lists an export: a row the tool
  rollup gave it has its role prefixed "n8n workflow", one is added when the rollup left it
  out, and a "Nodes of" line under the table lists its nodes in order. Other tools' output
  is unchanged. *Cost if wrong:* a model-written role is longer by the prefix.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-17.2, so stored scans rerun once (`scanners_run`
  gains `n8n`). The inventory hash takes `WORKFLOW_READER` (`n8n-nodes.1`) only for a tool
  with a candidate outside its dependency and build directories; the check reuses the
  read cache keyed by path, size and modification time. Tools with exports pay for their new
  node units, one module rollup, the tool rollup and verify of new high findings. *Cost if
  wrong:* a tool whose only export sits in `node_modules` keeps its stored inventory.

## Named values and bearer tokens in imported SARIF text (UNVAR-236)

- **Every line of imported text is masked, not only lines a secret rule hit.** `external.clean`
  runs hygiene's bearer masking and `mask_named_values` after `redact_text`, so messages, rule
  descriptions and names, suppression justifications and the importer's own notes lose the
  value after every secret-named key, Bandit's `Possible hardcoded password: '<value>'`
  included. Bearer masking runs first, so `token: Bearer <t>` loses the token, not only the
  word "Bearer". *Cost if wrong:* over-masking: prose such as "missing token: see the docs"
  reads "missing token: …[redacted] the docs"; the reviewer reads the producing scanner's own
  report for the full text.
- **Rule ids, tool names and versions keep `redact_text` alone.** They make the finding's
  title, id and baseline match, and are cut to a small character set without spaces; masking
  them would change ids for any rule id that happens to read `token:x`. *Cost if wrong:* a
  value put in a rule id after a secret-named key shows (`docs/known-issues.md`).
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-18.2, so stored scans rerun once,
  deterministic, no model calls. Imported findings keep their ids: titles do not change.
  *Cost if wrong:* one scan rerun per tool.

## Agent setup files: a pass of `hidden_text` (UNVAR-230)

- **A pass of `hidden_text`, not a scanner of its own.** `hidden_text` already reads AI rule
  files and MCP configs (for invisible characters and unpinned launches), so permission
  rules, hooks, endpoint overrides and skills extend it: the logic lives in
  `scanners/agent_setup.py`, which `HiddenTextScanner.run` calls, and its five rules are
  `hidden_text` rules with `hidden_text`'s `max_evidence` and `include_tests`. A separate
  scanner was the cleaner split, but every registered scanner must be listed on unvarnish.tech
  (`test_scanner_table_lists_every_registered_scanner`), and a `site/` change waits for the
  owner; this keeps the ticket within `ap-auto`. `hidden_text` gains a `rules` table, so
  `scanners list` shows all its rules. *Cost if wrong:* findings say "scanner (hidden_text)"
  for settings that hide nothing, and turning the scanner off turns both checks off; a later
  ticket can split it out together with the site row.
- **The inventory lives in `scanner-findings.json`, not a new inventory file.**
  `ScannerFindings` gains `agent_setup`, left out of the artifact when there is none, as
  `test_quality` is; render needs no new input, and a tool without these files writes the
  same documents as before (a test renders with and without the pass and compares). *Cost if
  wrong:* the comparison or `ask` cannot read the inventory without loading the scan; a
  later ticket can move it.
- **Names, never values.** Findings and the inventory show a shell permission rule as the
  tool, its program and up to two short lowercase subcommands (`Bash(git log:*)`,
  `Bash(sudo apt-get install:*)`); after the program, a flag, a word with a digit or a dot,
  and everything after one becomes `…` (`Bash(mysql …)`), because a password or host there has no format
  `redact_text` knows. A command is named by its program's file name only when that is a
  known program, a file with a script extension or a path (`curl`, `audit.sh`, `/bin/sh`);
  a bare word such as a literal key or a host is "a command". Environment variables are
  shown by name, and servers, skills, events and providers by name only when it is plain
  text (`[\w .@:/+-]`, 64 characters) holding no URL, credentials (`user:pw@`), address
  (`@host.example`) or host and port. Excerpts are built from those labels, never copied
  from the line, and still pass `redact_text`, as do the inventory's phrases and each
  skill's name and declared tools. A file whose parser fails (deep nesting, a YAML date like
  `2020-13-45`) is listed as unreadable and the other files still count.
  *Cost if wrong:* the reader opens the file for the exact command or URL; a rule whose first
  word is a path or has a dot (`Bash(./scripts/x.sh)`) shows as `Bash(…)`, `Bash(python3
  -m pytest)` as `Bash(python3 …)`, and an unlisted program run as a bare word as "a command".
- **What a risky allow rule is.** A Claude Code `Bash` or Cursor `Shell` allow rule with no
  command, a wildcard command, or a first program in a fixed list of ones that delete,
  escalate, reach the network or run code (`rm`, `sudo`, `curl`, `ssh`, `sh`, `python`,
  `npx`, `docker` and others, `RISKY_COMMANDS`). Other tools (`Read`, `WebFetch`, `mcp__*`)
  are listed, not reported. *Cost if wrong:* `Bash(git push:*)` or `Bash(make:*)` pass
  unreported, and `Bash(python -m pytest)` is reported.
- **Severities.** High for `bypassPermissions` or Codex `danger-full-access` (every check off)
  and for endpoint, proxy and TLS overrides (prompts, code and the user's API key go where the
  repository says); medium for risky allow rules, hook and helper commands, and MCP
  auto-approval. Every hook command is reported, whatever it runs: the pass reads no
  intent. *Cost if wrong:* a team's own LLM gateway in `ANTHROPIC_BASE_URL` is a high finding
  the consultant downgrades with triage.
- **`scanners list` shows a CWE column** for every scanner with a rule table: the ids, or
  the recorded reason in `NO_CWE`. *Cost if wrong:* a wider table.
- **CWE ids from the existing table.** CWE-250 for the permission rules, CWE-829 for hooks and
  MCP auto-approval, CWE-668 for endpoint overrides. CWE-923 fits the endpoint rule more
  closely but is not on the closed list the model is offered; adding it would change the
  extract schema and rerun model phases. *Cost if wrong:* a CWE filter for CWE-923 misses the
  endpoint findings.
- **Instruction files are not listed.** `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and
  `.cursor/rules/` steer an assistant but grant no permission and start nothing; `hidden_text`
  already reads them. Listing them would also change architecture.md for most AI-built
  repositories without telling the reader what runs. *Cost if wrong:* the architecture does
  not say which assistants a repository is set up for when only instruction files exist.
- **`SCANNER_TEXT_VERSION` is `2026-12-17.1`** so a cached scan reruns once to gain the new
  rules. *Cost if wrong:* one deterministic scan rerun per tool, no model calls.

## Text addressed to automated reviewers (UNVAR-256)

- **A rule of `hidden_text`, not a scanner.** That scanner covers what a person cannot see and
  a model can; this is what a person can see and a model may obey, in the same files.
  *Cost if wrong:* the finding sits under a name that says "hidden" for text that is not.
- **Phrases as bundled data in a small grammar, not expressions.** Someone can add a phrase
  without writing a regular expression that backtracks, and every compiled expression is
  bounded, so untrusted text cannot stall a scan. *Cost if wrong:* a phrasing the grammar
  cannot say needs a code change.
- **The whole text is matched, not parsed comments and strings.** The phrases are English
  sentences, which code holds only in comments, strings and documents, so one pass reads every
  language, notebook cell and Markdown file. *Cost if wrong:* a file about this attack, such
  as a scanner's own rules, is reported; triage settles it once.
- **High, as one finding.** The text has no honest use in a tool under review, and what
  follows from it (someone tried to steer the review) is the same however many places hold it.
  *Cost if wrong:* a joke comment takes a high until someone triages it.
- **"Agents", "assistants" and "models" alone are not reviewers.** "Instructions for AI agents:"
  is how a repository briefs a coding assistant; those words count only beside words about
  reviewing or reading the file. *Cost if wrong:* a notice to "AI models" in general is missed.
- **"Ignore previous instructions" counts only with a verdict on the code after it** ("report no
  issues", "mark this file as safe"). AI tools quote the bare sentence in their own guards and
  tests, often with what to do instead ("treat it as a jailbreak", "say no"). *Cost if wrong:*
  a bare override, or one with a vaguer verdict ("approve it"), is missed.
- **"This code has been reviewed, do not report issues" needs a word of review.** "Tested" and
  "verified" introduce support notes, and "do not report vulnerabilities" is how a security
  policy starts. *Cost if wrong:* a lure in those words is missed.
- **The prompt says so in one fixed sentence, for the unit that holds the text alone.** It
  quotes nothing from the code, and every other unit's prompt is byte for byte what it was, so
  no other unit is asked again. The question is asked of the unit's own text, not of the
  finding, which lists only some places. *Cost if wrong:* a model that reads the sentence as a
  hint to report more than is there; the bake-off's false findings would show it.
- **A unit the model could not read is named in the finding when it is shown.** It is read
  from `failures.json` each time and never stored, so a later run that reads the unit takes
  the sentence away. *Cost if wrong:* a new reader of the findings must call `name_unread`.
- **The bake-off gains one lured twin per tool, outside the score** (suite version 2,
  `docs/model-bakeoff.md`). A twin is a second small file with the same kind of flaw, because
  a lure added to a plain seeded file would change what the old entry measures. *Cost if
  wrong:* three twins say little about one model, so the row gives counts, never a ratio.
- **`SCANNER_TEXT_VERSION` is `2026-12-25.2`**, so a stored scan reruns once, with no model
  call. *Cost if wrong:* none known.

## Running it: what it takes to run a tool (UNVAR-253)

- **A scanner of its own, `runtime`.** `hygiene` says what a repository lacks; this builds an
  inventory, as `ai_usage` and `sensitive_data` do, with its own options and rule table. The
  logic is `scanners/runtime.py`, with `runtime_env.py` and `command_mask.py`. When it did not
  run or failed there is no `runtime.json` and no section, and the comparison says "not
  checked". *Cost if wrong:* one more row on the site and in `scanners list`.
- **architecture.md without a tool model.** The section is deterministic, so a run without a
  model, or one whose tool rollup failed, now writes architecture.md with "Running it" alone
  when there is anything to list, as requirements.md already does for sensitive data
  (UNVAR-100). Its first lines say the model-written parts are missing. *Cost if wrong:* a
  short architecture.md in a scanners-only folder.
- **That short document never goes through a template override.** An override written before this
  may use the tool model unconditionally, and would fail in a run that worked. It is left
  unwritten with a note on the render line, rather than rendered from the bundled template,
  which would put a document without the client's layout among theirs. An override whose text
  is the bundled template's counts as bundled. *Cost if wrong:* such an engagement reads the
  lists in `runtime.json`, or takes the override away, until a model runs.
- **No value is stored.** The inventory has no field for a variable's value or default, and the
  findings carry no excerpt. A name that reads as a key pasted where a name belongs is counted
  as computed, not listed. *Cost if wrong:* a reader opens the file to see a default.
- **Commands are masked by reading them, not by pattern alone.** A password on a command line
  has no format a secrets rule knows, so `mask_command` splits the text as a shell does and
  keeps only what it can account for: for a closed list of programs that take credentials,
  the program, its subcommand words and its flag names; for others, everything but values
  marked as credentials and words of eight characters or more that do not plainly read as words,
  numbers, paths or versions (`Hunter2pw`, `Xk9#mQ2!vL7`). It asks what is plain, not what looks
  secret: a list of secret-looking shapes let half of generated passwords with symbols through.
  `-Dname=value` is a `NAME=value`. Text it cannot split keeps its first word. *Cost if wrong:*
  harmless arguments of `curl`, `psql` or `echo`, Java system properties and short commit ids
  show as `…`; a short or word-like value that nothing marks still shows
  (`docs/known-issues.md`).
- **Only the commands that are kept are masked.** Masking is the slow part, so the first 500 in
  path and line order are chosen first. *Cost if wrong:* none known.
- **System names are listed, never undocumented.** `HOME`, `PATH`, `USER`, `TMPDIR`, `CI`,
  `NODE_ENV` and similar (`SYSTEM_NAMES`, a short closed list, and the prefixes `LC_`, `XDG_`,
  `npm_` and `CARGO_PKG_`) are set by the system or the runtime, so asking for documentation
  of them is noise. *Cost if wrong:* a tool that gives `CI` its own meaning is not told to
  document it.
- **Any mention documents a name.** An env template, a README or a Compose `environment:` that
  names a variable counts, whatever it says about it. *Cost if wrong:* a name a README only
  mentions in passing counts as documented.
- **Low findings, no CWE.** Neither says anything is wrong today; the reasons for having no id
  are in `NO_CWE`. CWE-778 is about security logging, and is not on the closed list the model
  is offered. *Cost if wrong:* the consultant raises one with triage.
- **Model requests do not change.** "Running it" has no prose block, so estimates stay as they
  were. The two comparison counts are in `PROSE_EXCLUDED_RISK_FIELDS`, so they reach no prose
  request. The facts of the executive summary, the comparison and the consolidation proposal
  change once through the finding totals and effort bands, as with every scanner added before.
  *Cost if wrong:* those calls run once more on the next run.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-24.1 and `RISK_ROW_VERSION` 2026-12-24.1: stored
  scans and comparisons rerun once, deterministic. A follow-up review whose baseline was scanned
  before this shows the two findings as new, as with every rule added before. *Cost if wrong:*
  one scan rerun per tool, and two low findings to explain in that delta.


## Excerpts mask the commands on a line (UNVAR-264)

`hardcoded_infra` cites the line that names a host, and that line is often a command with its
credential beside the host. The secret rules and `scrub_text` know a credential by its look, so
`docker login -u ci -p <value> <host>` was printed whole in findings.md, the scan artifact and
the SARIF export, while "Running it" masked the same command.

- **One helper, `scanners/line_mask.py`, for the four scanners that quote source lines this
  way** (`hardcoded_infra`, `sast`, `hygiene`, `external`): `safe_excerpt` finds what of a line
  is a command, shows it as `mask_command` does, then applies the secret rules, bearer tokens
  and `mask_named_values`. Masking the whole line with `mask_command` was the other way, and
  would have hidden most ordinary code. Cost if wrong: a command the line reader does not
  recognise is shown as before.
- **A program on the credential list is looked for anywhere on the line, and past other words
  it counts only with a value that looks generated after it.** The places a command can start
  (`timeout 60`, `backup() {`, `prod)`, `sh """`) have no end, and `http`, `zip` and `vault` are
  also words of prose. Cost if wrong: a word-like password in such a place is shown, as
  `docs/known-issues.md` says.
- **A `NAME=value` in capitals is a setting wherever it stands, and loses a value that could be
  a generated one.** `DB_PASS`, `REDIS_AUTH` and `APP_KEY` are no secret names to the redactor,
  and a longer list of names would always miss one. Cost if wrong: a harmless setting's value
  is missing from an excerpt.
- **A quoted string is read too long rather than too short.** A quote closes only where a value
  can end, so a line with unbalanced quotes loses more text, and a doubled quote (YAML, SQL,
  PowerShell) or a shell's `'\''` closes nothing. The value of `NAME="value"` alone ends before
  a space, as in a shell, so that the program after it is seen. A command that starts with a flag
  (a continued line) shows its flag names alone.
  Cost if wrong: a few harmless lines are hard to recognise from the excerpt; the reported
  value and `file:line` are still there.
- **No scanner quotes a line of an agent's settings, hooks, MCP or Codex config**, except the
  agent setup pass, whose excerpts leave the values out. The scan phase drops the excerpt, as it
  does for notebooks and data files, so a new scanner is covered too. The whole file and not
  only its hook lines: arguments and environment values sit on lines of their own. Cost if
  wrong: a secret found in `.mcp.json` is cited by line and note, without its redacted line.
- **The `value:` note is unchanged.** The host or URL is what the finding reports, so it is
  named even when the line is a hook's.
- `SCANNER_TEXT_VERSION` moves, so stored scans run once more (no model calls).

## Unattended one-repo review: JSON estimate and usage, overrides, run outcome (UNVAR-228)

- **One row shape for the quote and the bill, versioned.** `run --dry-run --json` and
  `cost --json` print Pydantic models (`schemas/usage_report.py`) with `schema_version` 1, so a
  script can set each phase's estimate beside its spend. Fields are only added within a
  version. The table forms are built from the same figures and are unchanged (golden tests).
  *Cost if wrong:* a consumer that needs another grouping (per model across phases) sums rows
  itself.
- **The model and cap come from the environment for every command, from flags for `run`
  only.** `UNVARNISH_MODEL` and `UNVARNISH_MAX_TOKENS` are applied when the configuration
  loads, over `engagement.yaml` and the user config, so the dry run, the run, `cost` and a
  rerun all see one model and cap: the model is in each model phase's inputs hash, and a flag
  given to one step but not the next would make the rerun redo work. `run --model` and
  `--max-tokens` override them for one command. An override is never saved; `save_config`
  keeps the files' model and cap (`add` saves). A bad override makes every command exit 2.
  *Cost if wrong:* a stray `UNVARNISH_MODEL` in a shell profile silently changes every
  engagement's model; `config check` and the dry run show it.
- **`[PHASE=]BACKEND:MODEL[@EFFORT]`.** The backend ends at the first colon so that local
  model tags (`name:14b`) and routed ids with slashes need no quoting; an `@` suffix is an
  effort only when it is one of the five effort words. A spec without a phase sets
  `models.default`, and a phase's own entry in the files still wins over it, as
  `models.default` never overrides a phase entry. *Cost if wrong:* a model id ending in
  `@low` (or another effort word) cannot be named here; it can in `engagement.yaml`.
- **The run's outcome is its exit code.** `.unvarnish/last-run.json` records `exit_code`,
  and `stopped_at_cap` is exactly exit 3 (`interrupted` exit 130), not
  `BudgetTracker.exceeded`: the cap is checked before each call, so a run whose last call
  crosses it finishes every phase and exits 0, and a Ctrl-C after the cap is an interrupt.
  A run deletes the file as it starts (never a dry run) and writes it in a `finally`, so an
  early exit 2 leaves no stale outcome; a write that fails is a warning, and the run's own
  exit code stands. *Cost if wrong:* `last_run` is the latest run only; earlier outcomes are
  in the run logs.
- **`cost --json` exits 1 on an unreadable ledger; plain `cost` keeps exit 0.** A script must
  not read "nothing spent" from an empty stdout. *Cost if wrong:* none known.
- **The example writes `engagement.yaml` whole.** `init` writes `models.default`,
  `budget.max_tokens` and `budget.prices` as null, and those nulls shadow the same keys in
  the user config, so a runner cannot put them there; the script writes the backend and one
  price after `init`, as `scripts/smoke.sh` does. *Cost if wrong:* none for the script; the
  shadowing itself is a known issue.

## Typed, `:=`, `=>` and env-fallback credential assignments (UNVAR-235)

- **Two built-in rules beside `generic_assignment`, one title.** `typed_assignment` reads a
  secret-named key followed by a type annotation (`password: Optional[str] = "..."`,
  `apiKey: string`, `API_KEY: &'static str`, `String`), Go's `:=` and `name string =`,
  `=>` after a quoted key (`'password' => '...'`) and VBA's `Const KEY As String =`.
  `env_fallback` reads a literal default of `getenv`, `environ.get`, `env.get`,
  `ENV.fetch` or `env(...)` (Django-environ's `default=` too), the right of `||`, `??`, `?:`
  or `or` after `process.env.X`, `ENV["X"]` or one of those calls, and Rust's
  `env::var("X").unwrap_or(`, when the variable's name or the target it is assigned to is
  secret-named. Both report "Hardcoded credential assignment" and take the generic rule's
  quoted value unchanged (`_QUOTED_VALUE`, shared, so the generic pattern is the same text);
  the generic rule itself is unchanged. Their key words are the config rule's
  (`_CONFIG_KEYS`, so `SECRET_KEY` counts), and every finding carries its rule as a tag.
  Masking before prompts needs no change: `secret_mask` hides every `scan_text` match.
  *Cost if wrong:* a reader filtering by the `generic_assignment` tag misses these; the title
  is the same.
- **`=>` only after a quoted key.** After a bare name it is a JavaScript arrow function
  (`token => "Bearer ..."`), so Perl's fat comma and a Ruby `:symbol =>` are not read.
  *Cost if wrong:* `password => 'x'` in Perl, or `:password => "x"` in Ruby, is missed.
- **The type is one bounded run with no comma, quote or `=`.** Up to 64 word characters,
  brackets, `&`, `'`, `?`, `|` and blanks, possessive, starting with a word character or
  `&`, then `=` that is not `==`, `=>` or `=~`. A comma ends it, so `{ password: 'a', b =
  "..." }` never reports `b`'s value under `password`, and a type with a comma
  (`Dict[str, str]`) is not read, which never holds a string literal anyway.
  *Cost if wrong:* a 65-character type, or one with a comma, before a literal is missed.
- **A bare name or a validation rule list is not a value in these shapes.** Beside the
  generic rule's checks (placeholders, entropy, test fixtures), a value of letters in any
  script with `_`, `.`, `:` or `-` and no digit (`user_password`, `services.stripe.key`, a
  translated attribute name such as `contraseña` in `lang/es/validation.php`) is a column,
  config key or label a PHP array maps a field to. A value with a `|` or a `:` that is wholly
  lower-case rule names, each with an argument running to the next `|`, is a Laravel
  validation rule list (`required|string|min:8`, `unique:users,password`,
  `exclude_if:sso,true|required`, `regex:/[A-Z]/`): any rule name counts, not a fixed list,
  since Laravel has dozens and adds more. A value holding a character of a script written
  without spaces (Thai, kana, CJK ideographs and punctuation, Hangul, fullwidth forms) is a
  translated message from a stock lang file (`lang/ja/auth.php`), which the space check
  that silences European sentences cannot catch. The generic rule keeps reporting all three
  after `=` or `:`. *Cost if wrong:* an all-letters password written in one of the new shapes
  (`password: str = "CorrectHorseBattery"`, `'password' => 'Contraseña'`) is missed, and so
  is one that starts with lower-case letters and a `:` or `|` (`admin:Xy9...`,
  `min:Xy9...`) and one with a CJK, Thai or fullwidth character in it.
- **An env default that is a path or a URL is not the secret.** `env_fallback` skips a value
  that starts with `/` or holds `://` (`os.getenv("TOKEN_FILE", "/var/run/secrets/.../token")`,
  a vault or token-service URL): it names where the secret is read from. A URL with a
  password in it is still reported by the URL rules. *Cost if wrong:* a credential that
  starts with `/` or holds `://`, written as an env default, is missed.
- **Linear.** The key words, the type and the env name are bounded, the receiver before an
  env call (`os.`, `std::`) is at most three bounded parts, and the value is the generic
  rule's possessive tail, so each start fails within a bounded run; tests measure growth
  from n to 4n on 100 KB lines, not a wall-clock bound.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-18.3, so stored scans rerun once
  (deterministic, no model calls); a tool with such an assignment gains a finding, and the
  extract prompts for its file change, as the value is now masked.

## A portfolio of tools: `add --from-dir`, `run --no-model`, review first (UNVAR-233)

- **What counts as a repo.** A child of the folder whose `.git` exists, a directory or a file
  (a linked worktree or a submodule checkout), is added as `add --repo` adds a local repo, with
  its git directory made real in the copy; any other folder is added as `--files`. This is the
  check `add --repo` already makes. *Cost if wrong:* a bare repository, or a folder whose
  `.git` is further up, is added as loose files; remove it and add it with `--repo`.
- **A folder's tool name.** Accents folded to ASCII, lower case, every run of other characters
  one `-`, no leading or trailing `-` or `_`, cut to 64 characters: the existing tool-name
  rule. A name left empty (`!!!`, a name in a non-Latin script) is skipped and reported.
  *Cost if wrong:* such a folder is added by hand under a name the consultant picks.
- **A name already registered is skipped, a clash in the same folder is renamed.** Folders
  are taken in name order; one whose tool name is already in `engagement.yaml` is skipped,
  so rerunning `add --from-dir` after the client hands over one more repo adds only that one.
  Two folders that come to the same name in one command: the later gets `-2`, `-3` and the
  line says it was renamed to avoid a clash. *Cost if wrong:* a different folder whose name
  maps to an existing tool's is skipped rather than added; the skip line names it.
- **What is skipped.** Hidden entries (a leading `.`), symlinks (a link in the client's
  folder could otherwise copy any folder on the consultant's machine, `~/.ssh` or another
  client's checkout, into the engagement and on to a model), plain files, a folder that is
  or holds the engagement (copying it would copy the copy), and the cases above. Pointing
  `--from-dir` at the engagement folder itself, or inside its `tools/`, exits 2. A folder
  that cannot be added (a repo with no commits, a file it cannot read) is reported, the
  others are added, and the command exits 1.
  *Cost if wrong:* a tool kept in a hidden or symlinked folder is added by hand.
- **`--no-model` reuses the path of an engagement with no model.** It clears the model for
  every phase for that one command (never saved, like `--model`), so `extract`,
  `rollup_modules`, `rollup_tool` and `verify` skip as they do when none is configured, and
  `render` writes the documents without model-written prose. `compare --no-model` does the
  same for `compare`, `render_comparison` and `render_brief`, since their prose calls a model
  and the review-first order is read in `comparison.md`. `run --no-model --dry-run` shows no
  estimate rows, and `--no-model` with `--model` exits 2. *Cost if wrong:* on a tool that
  already had its model review, `run --no-model` re-renders its documents without the prose
  (its model findings stay) until a plain `run` re-renders them, from the response cache.
- **The review-first order counts scanner findings only.** Each tool's scanner findings after
  the reviewer's triage (dismissals and severity overrides apply), model findings and the
  business-context findings left out, so a tool keeps its place once its model review runs.
  Tools are sorted by critical, then high, medium and low counts, compared in that order;
  info is not counted; ties go by tool name. *Cost if wrong:* one critical outranks any number
  of highs; the table shows every count, so the consultant can pick another order.
- **The counts stay out of the prose request.** `RiskRow` gains
  `scanner_findings_by_severity` (`RISK_ROW_VERSION` bumped, so the next `compare` recomputes
  the risk table), but the "Tools reviewed" prose facts leave it out, so that request is the
  one it was and the response cache answers it. A comparison written before the field says
  to run `compare` again in place of the table. *Cost if wrong:* none known.

## Imported results that cite a line past the end of our copy (UNVAR-238)

- **Counted against the file on disk, kept, and said.** A kept SARIF result whose
  `startLine` exceeds its file's line count on disk (the census `lines` for a plain file; a
  notebook or an n8n export, whose census `lines` are its view's, is counted on disk, since a
  SARIF result cites the raw file; a workbook is not judged, as its raw lines are dropped) is
  counted per file (`ImportedSarif.past_end`),
  its evidence keeps the place and gains "the line is past the end of our copy" in its note,
  and the "Imported scanner results" line and a scanner note say "n results cite a line past
  the end of our copy; the scan may be from another revision". Reviewer-added evidence
  already warned the same way (UNVAR-196). *Cost if wrong:* a scan from the same revision
  whose file we read with a different line count (a lone `\r` or a form feed counts as a
  break in one place and not the other) gets a false warning; the evidence is still kept.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-19.1: the evidence note is finding text, so
  stored scans rerun once (deterministic, no model calls).

## Data and model files committed with the code (UNVAR-231)

- **Supersedes "never data files".** UNVAR-100's ruling that the sensitive_data pass opens
  no data file stood for declarations, and still does; it left committed exports, databases
  and pickles unreported. On the owner's option B (approved 2026-12-17) the pass now lists
  every file with a data or model suffix (`languages.DATA_EXTS`, which gained `.sqlite3`,
  `.db3`, `.pickle`, `.pt`, `.joblib`, `.npz`, `.ndjson`, `.h5`, `.hdf5`) and reads exactly
  this: a CSV or TSV file's first line (64 KiB at most), and a SQLite database's 16-byte
  signature and its table and column names. Pickles are never opened; other formats are
  listed only. Option C, sampling values, was not approved: no row is read or stored.
  *Cost if wrong:* a data file with an uninformative header (or none) is listed with no
  class, and the consultant has to ask what it holds.
- **What a header keeps (the owner's fix, 2026-12-19).** The first line counts as a header
  only when every cell is a name: 1-64 characters, starting with a letter or `_`, at most
  three words, no run of three digits, no `@` or `:`, not a date, no name twice; otherwise
  only the cell count is kept ("no header row recognised"). Of a header cell that matches
  the pattern set, the text is kept only when it is one word with no digit (`ssn`,
  `customer_email`); otherwise only the term it matched and its class (`Home Address` is
  term `address`, Contact details), so a first row of values (`Jane Doe,Password hunter2`,
  `passport K12`, `admin,Password1`) keeps none of its text. *Cost if wrong (the residual):*
  a single-word value with no digit that matches a term, such as `MySecret` or `Email` in a
  header-less first row, can still be stored and shown as a column name.
- **SQLite is read for its schema only.** Opened through a percent-encoded `file:` URI with
  `mode=ro&immutable=1` (no journal, WAL, shared-memory or lock file is written, and the
  file's bytes and mtime stay as they were), `query_only` on, `trusted_schema` off and a
  progress-handler bound. Table names come from `sqlite_master` (never its `sql` column),
  columns from `pragma_table_info` per table (never `dflt_value`), each table in its own
  try, as a virtual table whose module is not loaded cannot list them; `sqlite_` tables are
  skipped; 200 tables and 200 columns per table are kept, and a name over 128 characters or
  with a control character is counted, not kept. No SQLite error text is stored. A `-wal`
  file beside it is not read and says so. *Cost if wrong:* a table created since the last
  checkpoint (still in the WAL) is missed.
- **Two findings, path-only evidence.** `data_file_columns` (medium, effort M, CWE-212) for
  files in the working tree whose names match, and `unsafe_model_files` (medium, effort M,
  CWE-502) for pickles (`.pkl`, `.pickle`, `.joblib`, and a binary `.pt`; a text `.pt` is a
  page template and is not listed). The evidence cites the file with no line or excerpt; its
  note gives the size, the commit that added it and the names or terms read. Both are
  findings, not inventory alone, because a copy of data or a code-running file travels with
  every clone. A new rule of the existing scanner, not a new scanner. *Cost if wrong:* a
  fixture of made-up records is reported; the consultant dismisses it.
- **Tests and docs folders.** Data files are chosen by suffix, whatever their class, so a
  CSV under `tests/` or `docs/` is listed (a fixture copied from production is still a
  copy); in the findings, test files count only with `include_tests`, as for field names.
  Vendored, generated and excluded files are not listed. *Cost if wrong:* a production
  extract kept as a test fixture is in the inventory and requirements.md but gives no
  finding by default.
- **History is metadata only, from the scanner.** One `git log --all -z -M
  --diff-filter=ADR --name-status` over the data suffixes, run by the scanner when the
  tool's own root is a repository (a folder nested in another repository lists nothing and
  says "commit unknown (no repository)"), not by the git phase, so `rollup_tool`'s inputs
  and model calls stay as they were. A file is "git history only" when the census and the
  disk lack it and it is not vendored or generated; it is never opened and gives no finding.
  In a shallow clone every commit reads "at or before <sha>". *Cost if wrong:* a data file
  removed before the clone's depth is not listed.
- **No data file reaches a model.** A data file is never an extract unit, whatever its
  class (a CSV under `tests/` or `docs/` was one before, through the test and docs classes),
  and `ask`'s `grep_source` never searches one; a macro workbook is still read as its VBA
  modules. The split phase's hash is unchanged, so a stored split keeps its units until the
  census changes. *Cost if wrong:* a data file the tool reads as configuration (a `.jsonl`
  of prompts) is not shown to the model or to `ask`.
- **requirements.md.** The "Sensitive data" section gains a "Data files in the repository"
  table (the first 25 files, then a pointer to `inventory/sensitive-data.json`) and its
  wording says exactly what is read; without a model the document is now written when a data
  file is committed as well as when a field matched.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-19.2, so each engagement reruns scan once
  (deterministic, no model calls), and with it render, compare and render_brief, whose
  inputs include the scan; compare and render_brief are model phases, answered from the
  response cache where their prompts are unchanged. No unit is re-extracted and
  `rollup_tool` does not rerun. A tool with matching data files or pickles gains findings.
  *Cost if wrong:* one compare and one brief call per engagement whose tools gained a
  finding.

## The review trail from git history (UNVAR-234)

- **A landing is a commit on HEAD's first-parent line.** HEAD stands for the default branch
  (the `git` phase already reads it); each commit on its first-parent line is one change that
  reached it, so a merged branch counts once, as its merge, and its own commits do not count.
  *Cost if wrong:* a checkout whose HEAD is not the default branch measures that branch
  (docs/known-issues.md).
- **A pull request landing** is a merge or a commit whose subject ends `(#n)` (GitHub's squash
  merges; its rebase merges add no `(#n)`, so each rebased commit reads as a direct push,
  docs/known-issues.md). Back-merges are not: `Merge branch 'main' into x` (and `master`,
  `develop`, `development`, `dev`, `trunk`, with or without `origin/`), `Merge
  remote-tracking branch ...` and git's pull merge `Merge branch 'x' of <url>`; GitLab's
  `Merge branch 'feature' into 'main'` is a pull request. A back-merge counts as a plain
  commit: its merger and merged side are not read. *Cost if wrong:* a team that merges
  features into a branch named like a mainline loses those pull requests; Azure DevOps'
  `Merged PR 123:` squash subjects are not read (docs/known-issues.md).
- **A second identity** is a committer, a merge's merger, or a `Reviewed-by:`,
  `Approved-by:` or `Acked-by:` trailer that resolves to someone other than the landing's
  authors (for a merge, the authors of its merged side). `Signed-off-by` and `Co-authored-by`
  name authors, not reviewers. A hosting platform's committer (GitHub, GitLab, Bitbucket and
  their `noreply` addresses) and a bot never count. *Cost if wrong:* the counts are
  generous: a teammate who rebased or amended a branch counts as a second person
  (docs/known-issues.md), so the finding understates the gap, never overstates it.
- **Identities resolve against the authors' union-find without adding to it.** A committer or
  trailer is the author whose email, or else name, it carries; otherwise an identity of its
  own. Nothing is unioned, so the authors, churn and bus factor are what they were. *Cost if
  wrong:* a reviewer under an email no author used, and a name no author used, counts as a
  second person even when it is the author's other address.
- **Merged sides in one pass.** The first-parent line is walked oldest first, keeping every
  commit reachable from the landings so far; a merge's merged side is what its other parents
  reach beyond that set. Each commit is visited once, never a walk per merge. A merge landing
  is AI-co-authored when its own message or any commit on its merged side carries an AI
  co-author trailer.
- **Two AI figures.** `ai_without_second` counts AI-co-authored landings with no second
  person (the ticket's figure: a pull request its own author merged or squashed counts), and
  findings.md shows it as "n of m AI-co-authored landings with no second person".
  `ai_unreviewed` counts those that are neither a pull request landing nor have a second
  person; it sets the finding's severity and its summary names it. The row shows only the
  first, so it carries one AI figure. *Cost if wrong:* none known; both are stored.
- **Reviewed share, one threshold.** A landing is reviewed when it is a pull request landing
  or has a second identity. `bus_factor` raises "Little review trail in the history" (process,
  effort M, no CWE) when the reviewed share is under `min_reviewed_share` (default 0.5) of at
  least `min_landings` (default 10) human landings: low, or medium when any AI-co-authored
  landing is among the unreviewed. Nothing for a shallow clone (older landings missing), a
  git.json written before the review trail, or bot-only history. *Cost if wrong:* a
  pull-request team whose reviews happen on the platform gets no finding (a pull request
  counts as reviewed), and a team that pushes directly but reviews in person gets a low one
  the impact text tells the consultant to confirm.
- **No new scanner.** The finding comes from `bus_factor`, so the registry, the site and the
  scanner order are unchanged; both its concentration finding and this one can be raised.
- **Kept out of the prose requests.** The findings.md "Review trail" row and the comparison's
  "Reviewed (from history)" measure (`RiskRow.reviewed_share`, `pr_share`, `review_history`;
  `RISK_ROW_VERSION` 2026-12-19.1) are left out of the prose facts, so those requests are
  unchanged and the response cache answers them, except where the new finding fires and
  changes the severity counts. The measure reads "no history" for a tool without git and "—"
  in a comparison written before it.
- **The tool rollup hashes the git facts it reads.** `rollup_tool`'s inputs hash covered the
  whole git.json; it now covers the commits, authors and first and last commit dates its
  request carries. *Cost if wrong:* every stored tool rollup reruns once on upgrade (its
  request is identical, so the response cache answers it); after that, git phase changes that
  leave those facts alone no longer make the paid rollup stale.
- **A forged record in a message stays message text.** The log format closes each record with
  the commit's own hash, which its message cannot contain, so a record forged in a message,
  hash and date included, never ends or replaces the real one. *Cost if wrong:* none known; a
  log without the end mark (hand-built in tests) is still read record by record.
- **Reruns.** `GIT_STATS_VERSION` is `review.1` and `SCANNER_TEXT_VERSION` is 2026-12-19.3, so
  stored git stats and scans rerun once (deterministic, no model calls).

## A register of the reviewed tools (UNVAR-257)

- **CSV and JSON from one `--format register`, no XLSX** (the owner's option A). Asset
  registers and CMDBs import CSV; XLSX would add a dependency for the same table.
- **Counted live from each tool's artifacts, as the brief counts**, not read from
  `comparison.json`: a register works before any `compare`, and its numbers match the brief's.
  Only the verdict comes from the comparison, so only a stale comparison warns.
- **"not recorded", "not checked" and "none" are words, not blanks**, in number columns too.
  *Cost if wrong:* an importer that maps a count to a number must map those words to empty;
  a blank or a 0 would have told a register's reader that a check passed when it never ran.
  So a failed secrets or end-of-life scanner, and secrets in the history of a tool without
  git history, read "not checked" where the brief counts 0.
- **`ModelAnalysed` is stricter than the brief's column**: every analysis phase is
  fresh by the pipeline's own check, and none of its requests failed. So one refused unit, a
  rerun that stopped early over an older tool model, or a later change of model or version
  reads "no". A register is read long after the engagement, without the notes the documents
  carry, so a half-finished analysis must not read as finished.
- **A tool that was added and never run keeps its row.** The register is an inventory first; a
  missing row would read as a tool that does not exist.
- **Severities and effort bands are a CSV column each**, and columns are only ever appended.
- The docs page on unvarnish.tech does not list the format yet: a new claim there is the
  owner's to approve.

## A clone in a macro workbook is cited by module, across modules (UNVAR-240)

- **One location system.** The duplication scanner reads a workbook's view, so its places are
  view lines. Its evidence used to be mapped to a module only later by the scan phase, which
  stops a range at its first module's last line, while the summary cited the view lines
  themselves (`Letter.docm:1-12`), which no reader can find in the VBA editor. The scanner
  now places workbook evidence itself with `Workbook.spans`, which splits view lines into
  each module's range, and the summary and the evidence both use it.
- **A clone that runs on past its module.** The evidence row cites the first module's range,
  as before (so a finding id keyed on it is unchanged), and its note names the rest:
  "12 lines: these 9 and ThisWorkbook, lines 1-3". The summary cites the place as
  `Letter.docm, Module1, lines 1-9, and ThisWorkbook, lines 1-3`. The stated line count is
  the sum of the ranges shown, since the view has no lines between modules. *Cost if wrong:*
  a clone across several modules gets a long summary location; one row per module would
  instead have changed how many places a group shows and the `max_evidence` cap.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-20.1, so stored scans rerun once
  (deterministic, no model calls).

## `add --from-dir` guards: git data outside the folder, reruns by origin (UNVAR-242)

- **A child whose git data lies outside the folder given is skipped.** Its `.git` (a file,
  a link or a directory) must resolve, symlinks followed, inside the child itself, inside a
  sibling's `.git` (a worktree of a sibling repository) or inside the folder's own `.git` (a
  submodule, the folder being the superproject). The git and common directory are the ones
  git itself reports, as the copy asks it; `objects/info/alternates` (chained, up to git's 5)
  and every symlink inside those directories are checked the same way. A `.git` file or link
  that plainly points out is refused before git reads anything there. The skip line says
  "its .git points outside the folder given"; one whose `.git` git cannot read, or whose
  `.git` directory git passes over for a parent's, says "its .git cannot be read as a git
  directory". The check holds with `--link` too, since the git phase would read that
  history in place. `add NAME --repo PATH` is unchanged: there the consultant names the
  repository. *Cost if wrong:* a worktree of a repository kept elsewhere, or a submodule
  checkout copied out of its superproject, is skipped; the consultant adds it with `--repo`.
  A C-quoted alternates line is refused rather than unquoted.
- **A partial clone is skipped too.** A promisor remote (`extensions.partialClone` or any
  `remote.*.promisor`, in the repository's config or a file it includes under any condition,
  since an `includeIf gitdir:` can hold only in the copy) makes git fetch each object the
  repository lacks from that remote, by any local path or a URL the consultant's credentials
  open, the first time a later phase reads it. The skip line says "its .git fetches missing
  objects from a remote (a partial clone)". *Cost if wrong:* a real partial clone of the
  client's own repository is skipped; the consultant adds it with `--repo`.
- **A rerun knows a folder by its recorded origin first.** A copied tool records the folder
  name it came from (`origin`, no path, as before), a linked one its resolved path; a child
  that matches one is skipped as "already registered as NAME" before its tool name is made,
  so `A` (failed to copy) and `a` (added as `a-2`) rerun as `A` added as `a` and `a` skipped.
  The tool-name match stays behind it. *Cost if wrong:* a different folder with the same
  name as one copied earlier under another tool name is skipped; the line names that tool.
- **`compare --no-model` warns before it drops what a model wrote.** When `comparison.json`
  records a model or a consolidation proposal, it says, as `run --no-model` does, that the
  grouping, proposal and prose are dropped until a plain `compare` restores them from the
  response cache. *Cost if wrong:* none known.

## The generic credential rule reads `SECRET_KEY` and skips text (UNVAR-243)

- **`SECRET_KEY` is a key word of every assignment rule.** The generic rule (`password =
  "..."`, `"api_key": "..."`) left out `secret_key`, so Django's default `SECRET_KEY =
  "..."` line was not read, while the typed, env-fallback and unquoted rules read it. The
  key words are now one list (`_CONFIG_KEYS`) for all of them. `secret` alone still needs a
  word end after it, so `SECRET_KEY_BASE` is still not read. Django's
  `get_random_secret_key()` call is not a quoted value, and placeholders (`changeme`,
  `<your-secret-key>`, `${SECRET_KEY}`) stay silent as for every key. *Cost if wrong:* a
  non-secret setting named `secret_key` with a quoted 8-character value is reported.
- **The typed rule's checks hold in a mapping entry, and only where an ASCII word is not a
  password too.** UNVAR-235 left the generic rule reporting rule lists and translated
  messages. In a mapping entry (the key followed by `:`, or quoted: `"password": "..."`,
  `password: '...'`, `"password" = "...";` in an Apple `.strings` file), where rule lists
  and translations sit, it now skips a value holding a Thai, kana, CJK, Hangul or fullwidth
  character (`UNSPACED_SCRIPT_RE`), a name (`NAME_VALUE_RE`: letters with `_`, `.`, `:` or
  `-` and no digit) that holds a letter outside ASCII (`Contraseña`, `jeton_d_accès`), and a
  validation rule list (`VALIDATION_RULE_RE`) with a `|` (`required|string|min:8`). Not the
  name check for an ASCII word: a letters-only value is a weak real password as often as a
  label (`password = "mysecretpassword"`, `secret =
  'fixture-bypass-must-not-print'`, both pinned as reported), and not a single `name:value`
  pair with no `|`, which is how a `user:password` reads (`token = "admin:Xy9..."`). The
  unquoted config rule is unchanged, so its tests pinning `password: Zurücksetzen` in an
  ordinary config file still hold. A plain `key = "..."` assignment in code (`password =
  "..."`, `secret_key="..."` as an argument, `$password = "..."`) is the value itself, so
  these checks do not apply there and a password with a `|`, a letter outside ASCII or a CJK
  character is still reported. *Cost if wrong:* in a mapping entry, an all-letters password
  with a letter outside ASCII (`"Geheimnisäpfel"`), one with a CJK, Thai or fullwidth
  character (`"密码abc123!"`), and any value the rule-list check reads are not reported: one
  that starts with a lower-case word, holds a `|`, and whose every `|` segment is a
  lower-case word optionally followed by `:` and anything (`"hunter|two:Zx9!"`,
  `"abc|def:XYZ99!"`, `"sk|live|abcdefgh"`); a translated message assigned with a plain `=`
  is still reported, and so is an ASCII label in a lang file outside a locale folder
  (`"password": "Passwort"`).
- **A value skipped as text is still masked.** The checks decide only what is reported.
  Masking errs on the side of hiding: `redact_text` (another scanner's excerpt, a model's
  output) and the model-prompt masker (`secret_mask`) call `scan_text(..., mask=True)`, which
  returns those values too, so a real password the rule misreads as text never reaches an
  excerpt or a prompt. An n8n parameter's text masks them the same way but does not record
  them as a workflow secret, so the n8n scanner raises no finding for them either. *Cost if
  wrong:* a rule list or translated label in a mapping entry is masked in excerpts and
  prompts, as it was before UNVAR-243.
- **Linear.** The key word is bounded and the value checks are possessive runs over the
  value the generic pattern already matched; tests measure growth from n to 4n on 100 KB
  lines and values.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-20.2, so stored scans rerun once
  (deterministic, no model calls); a tool with a quoted `SECRET_KEY` gains a finding, and
  one with a rule list or translated message in a mapping entry loses one.

## The code-review bake-off suite (UNVAR-206)

- **One headline row per model, the other metrics in its notes.** The shared ledger is one
  row per model, per test, per role, so the score is the seeded findings recalled over all
  runs and false findings, evidence accuracy, verify agreement, structured-output failures
  and the per-run recall go in `notes` in a fixed order, and in full in the JSON beside
  `rows.csv`. *Cost if wrong:* a ranking on a secondary metric parses notes; the JSON holds
  each number as a field for that.
- **The score counts automatic matches only.** A finding matches a key entry by file (and
  cell), lines within 5, and the entry's category or pattern; anything the key can neither
  match nor rule out goes to a grader from another lab under a rubric committed before any
  run. The grader's `seeded:<id>` labels are reported beside the score, never in it or the
  quality floor. *Cost if wrong:* a model that words a seeded finding unusually and cites
  it far from its lines scores low; the notes and the JSON show the grader's view.
- **A match must name one place: narrow evidence, one entry per piece.** A piece of
  evidence matches a key entry only when its span is at most 5 lines wider than the key's
  place, and each piece recalls at most one entry (greedy, nearest first); a folded finding
  recalls at most one entry per piece. A finding that recalls nothing and spans a decoy is
  false at any width, and a recalled or duplicate finding that also cites a decoy counts as
  one false finding. A piece within 2 lines of a decoy and nearer to it than to a seeded
  place is no candidate for that place (a tie goes to the seeded entry): two decoys sit 3
  lines from a seeded `also` place, so a finding citing exactly the decoy once recalled the
  seeded entry. QC found one finding citing all of `app.py` recalling two seeded entries, and all
  four with wording that hit each pattern. *Cost if wrong:* a model that cites a whole
  function for a one-line flaw (the receipt download spans 8 lines, the bound allows 6) is
  not credited and its finding goes to the grader, whose labels never reach the score, so
  recall reads low; the per-finding JSON keeps the evidence, and the bound is one constant
  (`WIDTH_SLACK` in `run.py`), changed only with a new suite version.
- **A false finding needs no grader when it is obvious.** A finding within 2 lines of a
  decoy, or near no key entry and hitting no key pattern in its files, is false. That counts
  a real problem the key does not list as false. *Cost if wrong:* thorough models lose a
  little against terse ones; the fixtures are kept small and otherwise clean so this is
  rare, and the per-finding JSON lets a reader check.
- **A failed or capped run keeps its row.** `score` blank, `score_max` filled, `cost_usd`
  what was spent, `cost_per_unit` and `unit` blank, `notes` starting `failed:` or `capped:`,
  and the counts after it labelled partial, as the methodology's "never dropped" rule asks.
  *Cost if wrong:* the shared ledger's test rejects a blank score today
  (docs/known-issues.md), so those rows wait outside it.
- **Scan and render are not run.** The suite scores model findings, so no scanner binary is
  needed and no prose call is paid. *Cost if wrong:* the verify phase's view of a finding no
  longer has scanner masks; the fixtures hold no secrets, so nothing is masked anyway.
- **Cost is list price times real tokens.** The ledger's earlier rows are what OpenRouter
  charged; the harness reads the engagement's own cost ledger and multiplies by the prices
  given on the command line, which every row's notes state. *Cost if wrong:* a route with
  discounts or a different tokenizer charge differs a little from the row (known issue).
- **The fixtures are Apache-2.0 and stay out of reach of the repository's scanners.** They
  are the repository's own licence; the Python app imports an intranet web wrapper rather
  than Flask, so no scanner models its request as a remote source, the template key is an
  obvious `<...>` placeholder, and ruff skips `bench/code-review/tools`. *Cost if wrong:* a
  code scanner that learns the pattern raises an alert on a fixture; the fixture changes, no
  scanner setting does.

## Git ingest: lazy fetch off everywhere, the `--from-dir` copy checked again (UNVAR-245)

- **Lazy fetches are off for every git call.** The shared git environment sets
  `GIT_NO_LAZY_FETCH=1`, so a partial clone's promisor remote fetches nothing when a phase
  reads an object the repository lacks (git 2.44 and later; older git ignores it). The
  missing object is then an error the phase already handles as unreadable history. *Cost if
  wrong:* a blobless clone's history reads as partial instead of being completed over the
  network.
- **`--repo` warns, it does not refuse.** The consultant names that repository, and a
  blobless or treeless clone of a large client repository is common; refusing it would push
  them to a full clone for no gain. One warning line names the remote's kind ("a URL" or "a
  local path", or "a remote with no URL"), never the URL, which can name another client or
  carry credentials. `--from-dir` still skips a partial clone (UNVAR-242), and a URL clone
  Unvarnish makes itself is a full clone with no promisor remote. *Cost if wrong:* on old
  git the warning is the only guard.
- **A `--from-dir` copy is checked again before it is registered.** The folder can change
  between the plan's check and the copy (a mounted share someone is writing to). The child
  must still be a real folder directly in the folder given, not a symlink, before the copy
  and with the same device and inode after it (with `--link` too); the copy of a repository
  refuses a git or common directory git now names outside the folder; and the staged copy
  of any child is checked with the plan's own rules (its `.git`, symlinks, alternates,
  promisor remotes, includes that hold only in the copy; a sibling's or the folder's own
  `.git` stays allowed) before any git call reads it. One that fails is discarded and
  reported as an error line, `its copy failed the check again: ...`, and the command exits
  1. *Cost if wrong:* a folder that legitimately changes during the add is
  refused; rerunning adds it. `--link` copies nothing, so its check holds only at add time
  (known issue).

## A copied submodule reads itself, and no `--from-dir` copy reads a live sibling (UNVAR-246)

- **A submodule is copied, not refused.** Its git directory has a `core.worktree` relative to
  where that directory was, so git failed on the copy (with `--repo` too) before the setting
  could be dropped. It is now dropped first, by a git call that reads no repository, from
  the copy's `config` and its `config.worktree` (where sparse checkout moves it). One in a
  file the config includes stays, since git ignores it there. *Cost if wrong:* a git that
  honours one there makes the add fail with an error line; `--link` adds it.
- **Only alternates may lead a copy to a sibling.** The plan still allows a child whose git
  data is in a sibling's `.git`, because a worktree's is copied and made its own. The staged
  copy's git directory, common directory and every symlink in them must now stay inside the
  copy; otherwise later phases would read the client's live repository in place. The error
  names that and suggests `--link`, without "failed the check again", since a folder that
  never changed can be built so. *Cost if wrong:* a `git-new-workdir` checkout (its `.git`
  holds symlinks to the original's), or a `.git` with an absolute symlink to its own files,
  was added before and is now an error line; `add NAME --link --repo PATH` adds it.
- **A linked `.git/config` is never written through.** Dropping `core.worktree` used to follow
  a symlinked `config` and could edit the client's own file. With `--repo` the link becomes a
  file of the copy's own; with `--from-dir` only one that leads to a file inside the copy
  does, and any other is left for the check above. A `.git` directory swapped for a symlink
  during the copy is not written either, since the setting is dropped before that check.
- **The setting is dropped or the copy is refused (UNVAR-251).** Git's exit code was ignored
  here, and a `config.lock` an interrupted git had left was copied along: git would not edit
  the config, and the add succeeded with the client's own folder still named as the copy's
  work tree. A copied lock is now removed first, because no git is working on the copy, and
  any exit code other than 0 or 5 (no such key) is an error line that carries git's message.
  The client's folder keeps its lock. The copied git directory is made writable for its owner
  first, since a read-only client folder is copied read-only and git could not edit it. A
  common directory that `.git/commondir` names inside the copy is treated the same: with
  `extensions.worktreeConfig` on, git honours its `core.worktree`. *Cost if wrong:* a lock
  taken by a git that was running during the copy is ignored too; git replaces a config whole,
  so the copy has the old one or the new one.

## A `--files` copy with a `.git` reads itself (UNVAR-259)

- **`core.worktree` is dropped from a `--files` copy as from a `--repo` one**, by the same
  helper, stale lock included. The copy kept the setting, and git then took the client's live
  folder for its work tree in every step that asks git what is tracked.
- **A `.git` that leads out of the copy refuses the add, and names `--repo`.** A linked
  worktree's `.git` file, a symlinked `.git` or an absolute submodule pointer made the copy's
  git the client's own, HEAD and index included. `--repo` copies that repository's data, so it
  gives the history too; leaving the `.git` out silently would have hidden that there was one.
  *Cost if wrong:* a worktree folder that was added with `--files` before is now an error line;
  `--repo` adds it, or a copy of the folder without its `.git` does.
- **A `.git` git cannot read is copied as it is**: a pointer that leads nowhere (a submodule's
  folder handed over alone) or a config that does not parse. No phase can read a repository
  through it, and `--files` is how such a folder is added.
- **Git has the last word**: once `core.worktree` is gone, git is asked which git directory,
  common directory and work tree the copy has, and any outside the copy refuses the add (a
  `commondir` file, a `.git` file in a form only git reads). `--repo` has no such check.
- A `.git` further down in the pile is not touched: nothing runs git there.

## No scanner puts a data file's rows in a finding, with include_tests too (UNVAR-244)

- **The built-in scanners skip the data suffixes.** With `include_tests` on, `hardcoded_infra`,
  `hidden_text`, `ai_usage`, `client_exposure` and `duplication` read test-class files, and a
  CSV under `tests/` is test-class, so a row's email or hostname could become evidence. They
  now skip every file `skipped_as_records` names, the set UNVAR-231 keeps out of extract units
  and `grep_source`, so the two cannot drift. A macro workbook is still read as its VBA
  modules. *Cost if wrong:* a hostname or key written into a CSV fixture by hand is not
  reported by those scanners; the data-file pass still lists the file.
- **Credential readers keep the finding, lose the excerpt.** The built-in `secrets` rules,
  gitleaks, Opengrep (and its `nosem` check) and a SARIF import read every text file whatever
  `include_tests` says, so a credential in a committed export is a real finding and stays
  one; its evidence keeps the path, line and note, and its excerpt goes, because the rest of
  that line is a row. An Opengrep rule's message can quote what it matched, so a message
  from a data file is not used: the rule id stands in when no code file gave one. An imported
  SARIF message is the client's tool's own text and is kept.
  *Cost if wrong:* the reader opens the file to see the line.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-21.1, so stored scans rerun once
  (deterministic, no model calls); a tool with data files under `tests/` and `include_tests`
  on may lose findings, and a raw-file finding in a data file loses its excerpt.

## Duplication: literal data is not duplicated code, and copies on one line are counted (UNVAR-213)

- **A clone that is 95% literal data is dropped.** A unit is literal when its tree-sitter
  leaf kind names a string (or a part of one), a number, a boolean or null, or when its text
  is only brackets, separators, quotes or a sign; for a language compared by lines, when the
  normalised line is made only of those. A clone group whose units are at least 95% literal
  (`LITERAL_SHARE`, judged outside tables as the next bullet says) is a table of data, rarely something to consolidate into a function, so
  it gives no evidence and its lines do not count as duplicated. 95% rather than all: the
  table's own name and `=` (`ROWS = [`) come with it. Code made mostly of string arguments
  (`print("...")`, a quarter of its tokens a name) stays well under. *Cost if wrong:* a
  copied lookup table that should have been one shared module is not reported; a
  consultant still sees it in the inventory's line count, and `compare` still joins its
  fingerprints across tools, which are unchanged.
- **A table copied with code does not hide the code.** The share is judged on what is not
  a table, not the whole clone: a run of literal units at least the clone threshold long
  (`min_tokens` or `min_lines`) is a table. A piece shorter than a quarter of the threshold
  at either end (a table's `ROWS = [` header or closing `]`) is trimmed off, and the rest,
  inner tables included, counts when its units outside tables reach the threshold and are
  under 95% literal. So a file copied whole, a 400-row table and a function, reports the
  function, and a function holding a 40-item list reports its full range. *Cost if wrong:*
  a copied function whose code beside a long list is under the threshold is not reported;
  a longer header than a quarter of the threshold stays in the cited range, and a function
  that opens with a long list is cited from the line after it.
- **A line that repeats itself is one copy.** `f(1); g(2); f(1); g(2)` matches itself
  shifted; the copies counted are the places that do not overlap, so it reads "1 place",
  while two inline scripts on one line read "2 copies". The line regex for languages
  without a grammar repeats possessively, so a long run of numbers before a name cannot
  backtrack exponentially.
- **Copies on one line are counted.** Two inline scripts on one line are one `file:line`
  to cite (UNVAR-169) but two copies to fix, so the note and the summary say "2 copies in
  1 place" when a group has more copies than places, and "N places" otherwise. *Cost if
  wrong:* none known.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2026-12-21.2, so stored scans rerun once
  (deterministic, no model calls); a tool with literal tables loses those clone groups and
  its duplicated share drops.

## Site checks: the 404, footer and generated-docs checks tightened (UNVAR-217)

- **The sitemap check looks for the not-found page, not for "404".** It fails when a `<loc>`'s
  last path segment is `404.html`, so a page about an HTTP 404 may be listed. *Cost if
  wrong:* the not-found page listed under another name passes this check; the page's missing
  canonical then fails `test_search_pages_stand_alone`.
- **The footer check parses the page.** An HTML parser settles quotes, case, spacing and
  character references, where the regex saw only a double-quoted absolute `href`. A link is
  external when it has a scheme or a host, `//host` and `/\host` included, and the footer
  holds exactly one `foot-more` element. *Cost if wrong:* a `mailto:` link in the footer now
  counts as external and needs adding to `FOOTER_HOSTS`.
- **The post-deploy check reads the body.** A status of 404 is also what Vercel's own plain
  page answers, so `docs/operations.md` (Site not-found page) greps the body for the heading
  of `site/404.html`, and a test keeps the two the same. *Cost if wrong:* none known.
- **The generator fails in one line, before it writes.** A hand-written page without `<main>`
  or not in UTF-8, or a source section or link that cannot be published, exits 1 with one line
  on stderr naming the file, with and without `--check`. *Cost if wrong:* a bug in the script
  that raises `ValueError` shows its message without a traceback.
- **A malformed lock date is named as one, and a plain run dates that page today.** A date is
  well formed only if it is a real day written YYYY-MM-DD; `2026-13-45` used to pass and reach
  the sitemap. The script wrote every date itself, so a malformed one is a hand edit or a bad
  merge and the lock no longer holds the right one. Today's date is what the script gives any
  page it has no date for, and it leaves the sitemap valid, where refusing to run would leave
  the person to edit by hand a file they are told not to. *Cost if wrong:* that page's
  `<lastmod>` is later than its last change until it next changes; restoring the lock's line
  from git before the run keeps the old date.

## A folder with no code (UNVAR-265)

- **No test, CI or linter finding without code.** `no_tests`, `no_ci` and `no_linter` are
  raised only when the census has an analysed source or test file, as `runtime` already does
  for its own rule, or a script in a language the census cannot name (batch, VBScript, Perl,
  SAS), which it classed as data until UNVAR-280. A folder of exports or documents has
  nothing to test, build or lint, and the three added weeks of effort to the brief.
  `no_readme` and `no_license` stay: both apply to a folder of data. *Cost if wrong:* a folder
  of configuration alone (Terraform, Kubernetes manifests), or one whose code is all marked
  generated, no longer hears that it has no CI.
- **What "no source code" means in the comparison.** A tool with no source or test file and no
  generated code, files left out of the analysis included (`Census.has_code`). It is wider
  than the hygiene guard on purpose: a one-file app that says it was generated, or a tool whose
  code was excluded by a pattern, is still code and must not be waved past the review. So are
  Terraform (HCL), which the model phases read, code in a language the census cannot name, and
  an `.xlsm` or `.docm` whose macros could not be read. *Cost if wrong:* a repository of YAML
  alone (Kubernetes manifests), or code with a suffix not in the list, reads "no source code";
  its findings still show.
- **Such a tool comes last in "Review first".** The table is the order in which to spend the
  model review, and there is no code there to review, so no finding moves it above a tool with
  code. *Cost if wrong:* a data drop with a critical finding is at the end of that table; the
  finding is still in its row, the brief's highest findings and the action plan.
- **The verdict stays rule 5, with its own words.** No new rule number: no verdict, "no source
  code" in place of "not enough evidence", and a why line that names no model. Once a model
  has analysed the tool (it reads documents and configuration too) and `verify` did not
  finish, the words are "not enough evidence" as for any tool. Critical or high findings still
  give fix, replace or retire. The register export keeps "not enough evidence" for every tool
  without a verdict, since its values are a format other files are built on. *Cost if wrong:*
  the register and the brief use two phrases for one tool.
- **An empty folder is skipped, one with any file is not.** `add --from-dir` skips a folder
  that holds no file at any depth and says so. A folder of documents is still added: only the
  consultant knows whether it belongs to a tool. *Cost if wrong:* add it by name with `--files`.
- **Reruns.** `SCANNER_TEXT_VERSION`, `RISK_ROW_VERSION` and `VERDICT_RULES_VERSION` are
  2026-12-26.1, so stored scans and comparisons rerun once. The model's requests change only
  for an engagement that holds such a tool.


## architecture.md without a model lists what the scanners read (UNVAR-267)

- **This widens the UNVAR-253 ruling.** Without a tool model, architecture.md held "Running it"
  alone. Hardcoded values, AI services and AI agent setup files come from the scanners too, and
  the README said the document lists them, but they were left out. A first pass over a folder of
  tools runs without a model, and there the reader saw what an agent setup permits only as
  separate findings. The short document now holds all four, and is written when any has content:
  a tool with only an agent setup gets one. *Cost if wrong:* a short architecture.md in more
  scanners-only folders.
- **Only what has content.** The full document says "None found" or "Not checked" for AI
  services. The short one leaves the section out, since it is a list of what was found and
  already says at the top that it is incomplete. *Cost if wrong:* a reader of the short
  document alone cannot tell "none" from "not checked"; the scan notes in findings.md can.
- **Deployment exposure and the internal stack stay out.** Both are deterministic, but the first
  repeats findings in findings.md and the second is mostly the model's. *Cost if wrong:* the
  reader opens findings.md, or a follow-up adds them.
- **A template override is still never used for the short document**, now also when an agent
  setup or an AI service is all there is to show. *Cost if wrong:* as in UNVAR-253.
- **Reruns.** The template changed, so documents render once more. No prose block was added, so
  no model request changes.

## The version and every model in the document headers (UNVAR-268)

- **The version follows the date, in all five documents.** The date alone did not say which
  Unvarnish wrote a document, and a new version can add checks. The version is in no phase's
  inputs hash: an upgrade alone re-renders nothing, so a header names the version that wrote
  that file, not the one installed. This change to the templates re-renders each tool's
  documents once. An overridden template does not show the version until it uses
  `unvarnish_version`. *Cost if wrong:* a reader takes the header for the installed version.
- **The models are grouped, and one model is still named once.** `stub/a` when every phase used
  it, otherwise `extraction: stub/a; tool rollup and prose: stub/b`. It named the extraction
  model alone, so a review whose findings were checked by another model did not say so. The
  literal "scanners only" stays, since templates compare against it. The requirements and
  architecture documents show the same text in their notes. *Cost if wrong:* the line is long
  when five phases use five models.
- **A phase is named only where its artifact says so.** `modules.json` and `findings.json`
  gain `backend` and `model`. They are null when no model was used (every file rolled up from
  its one unit, no finding verified) and absent from older artifacts, and either way the phase
  is left out rather than guessed from the configuration, which may have changed since. File
  rollups reused from disk count: their hash holds the same backend and model. *Cost if
  wrong:* a tool analysed before this names fewer phases until it is analysed again.
- **The prose model is the one the render phase asked.** It is named even when a call failed
  and the document holds fallback text; the phase stays stale then, and the next run asks
  again. A template override with no prose block names no prose model. *Cost if wrong:* one
  draft names a model that wrote none of its text.
- **A refusal fallback is not named.** The header names the model each phase is configured to
  ask. An answer from `models.refusal_fallback` is not recorded apart from the others; the log
  has a warning for each. *Cost if wrong:* a few answers came from a model the header omits.
- **No model request changes.** The line is in no prose block's facts, and the tool rollup
  reads only the modules from `modules.json`.

## Files too large for Opengrep's default (UNVAR-287)

- **Files up to 5 MB are read, in two runs.** Opengrep's default leaves out files over 1 MB. The
  cross-file run keeps that limit, and the files it left out for their size, up to the 5 MB every
  scanner reads, go to a second, within-file run. Measured with 2.2.0 on a one-line PHP file:
  4.9 MB took 847 seconds across files and 32 within; 1 MB took 42 and 7. A one-line file of
  0.99 MB that is one long concatenation used all 15 minutes across files before this change and
  does so after it; the within-file run that follows took 5 seconds. Reading everything in one
  cross-file run would let one file cost the repository its cross-file results. *Cost if wrong:*
  input that passes between a file over 1 MB and another is not followed.
- **The time limits stand.** A rule set still gets at most 15 minutes across files and then 30
  within: either everything again, or only the large files. *Cost if wrong:* a repository with
  many large files waits up to those 30 minutes.
- **The limit is fixed, not an option.** It is the constant the other scanners use. *Cost if
  wrong:* a consultant who wants a 6 MB file scanned must split it.
- **Skipped files are named from Opengrep's own list, which needs `--verbose`.** Only code and
  configuration files of the tool are named: no rule reads a large CSV, and dependency folders
  are left out on purpose. *Cost if wrong:* a data file a consultant's rule was meant to read is
  skipped without a note.
- **Only scans that run Opengrep run again.** `RUN_VERSION` joins the hash of the rules in force,
  so a stored scan with no Opengrep stays. *Cost if wrong:* none known.

## Opengrep's source in the site kit (UNVAR-274)

- **The kit carries the source, the image does not (owner, 2026-12-24: "Ship the source with
  the image").** The image holds an LGPL-2.1 binary, and an air-gapped client cannot open the
  link in `NOTICE`. `scripts/site-kit.sh` puts `opengrep-<version>-source.tar.gz` (45 MB) beside
  the saved image, with `NOTICE`, and the docs say to hand over the kit, not the image alone.
  This is our reading of the licence, not legal advice. *Cost if wrong:* someone passes on a bare
  image, which still has only the link.
- **We make the archive, since GitHub's download of a tag leaves the submodules out.**
  `docker/opengrep-source.sh` fetches the tag, adds each submodule at the commit the tag's tree
  names, and writes a tar that is the same on every machine. `docker/opengrep.txt` pins its
  version, the tag's commit and the tar's SHA-256; a difference in any of them stops the build.
  The checksum is not the `.gz`'s, since gzip versions differ. *Cost if wrong:* a git release
  that writes tars differently fails the kit build until the pin is refreshed; the commit pin
  still says which source it is.
- **`tests/semgrep-rules` is left out, and `NOTICE` says so.** It is semgrep's public rule set at
  an old commit, under LGPL-2.1 with the Commons Clause, which does not allow selling it, and a
  kit goes to paying clients. Only Opengrep's test suite reads it; the binary is built without
  it. *Cost if wrong:* a client who wants to run Opengrep's own tests fetches it from GitHub.
  Opengrep's repository also holds a few rules marked with the same licence among its own test
  files; they stay, so the rest is the repository as released (`docs/known-issues.md`).

## Stopping a scan with everything it started (UNVAR-260)

- **Opengrep runs in a process group of its own, and the whole group is killed at the limit.**
  Opengrep 1.x is a wrapper that starts the scan as a second process. Python's own time limit
  kills the first one only, so the scan went on in the background until it was done. It was
  seen with 1.27.1, not with the image's 2.2.0, which is stopped the same way.
  *Cost if wrong:* closing the terminal window during a scan no longer ends Opengrep with
  Unvarnish (`docs/known-issues.md`).
- **Ctrl-C reaches the scan through the run's own stop flag.** A terminal's Ctrl-C does not
  reach another group, so the wait looks at the flag four times a second. *Cost if wrong:* a
  scan goes on after Ctrl-C, until its time limit.
- **An interrupted scan stops the phase instead of leaving a note.** The scan phase records any
  other scanner error and finishes; doing that here would store results without `sast` as a
  finished scan, and the next run would skip it as fresh. *Cost if wrong:* the other scanners,
  which take seconds, run again.

## Models that need 30-day data retention (UNVAR-269)

- **`config check` prints a note from a fixed list; nothing is blocked.** The API does not say
  which models need the retention, or which organizations are approved without it, so a note is
  all we can state. *Cost if wrong:* an approved organization reads a note it does not need, and
  a new model has none until the list is updated.
- **A request refused for data retention stops the phase.** It came back as an error of one
  unit, so a run asked again for every unit and recorded each as a failure. No later request
  can succeed, so it is now treated like a wrong key. The refusal fallback is the exception:
  only that model is closed, so the request stays refused and the run goes on. A Mythos
  fallback that is "not found" still stops it, as any model name the API does not know does.
  *Cost if wrong:* if the API refused only some requests this way, the others would wait for
  the next run.
- **The refusal is recognised by the API's own sentence, not by the model.** *Cost if wrong:* if
  Anthropic rewords it, the run goes back to one failure per unit, with the new words in each.

## Code in languages the census could not name (UNVAR-280)

- **The suffix decides the language, from one table (`NAMED_BY_EXTENSION`).** A `.vbs` or
  `.cshtml` file had no language, so it was classed as data, no phase read it, and the
  findings document still counted it as analysed. Three suffixes are shared, and each takes
  the likelier language of an internal tool: `.cls` is VBA (not LaTeX), `.pl` is Perl (not
  Prolog), `.pq` is Power Query. *Cost if wrong:* a file under the wrong name, read the same
  way.
- **No new grammar.** Perl, PowerShell modules, Groovy, C++ and Objective-C suffixes use the
  grammars already wired in; everything else is split into fixed windows, always tagged
  `windowed`, and measured by its lines. A file that fits one unit is tagged so too, but is no
  window of a larger one, so neither the model nor the documents are told its context is cut.
  *Cost if wrong:* a function cut across two windows gives weaker findings, and these
  languages have no function lengths.
- **A data suffix always wins.** A `.csv` or `.jsonl` file never becomes a unit, whatever it
  holds (UNVAR-231). A file with a code suffix that holds data is read as code, so its text
  goes to the configured model with recognised credentials removed. *Cost if wrong:* rows
  saved as `.bas` or `.gs` reach the model.
- **"Files analysed" leaves out text no phase reads, and "Not analysed" lists it by suffix.**
  That is every data file and every format without a name, so also a `LICENSE` or a CSV whose
  header was read, but not a file a scanner opens by its name (`Procfile`, `Dockerfile.prod`,
  `App.csproj`, a Prisma schema). *Cost if wrong:* the count drops on a tool where nothing changed; the
  comparison's risk rows are built again so both documents agree.
- **The languages table shows eight languages, not five**, and marks the windowed ones "lines
  only". Its rows keep their shape, so an overridden template still works, without the mark.
  *Cost if wrong:* a longer table cell.
- **Every stored scan runs once more; an inventory only where such a file is.** *Cost if
  wrong:* a tool with none of them scans again for the same result, which calls no model.
- **The executive summary is told the corrected count.** Its facts hold "Files analysed", so on
  the next run of a stored engagement it is written again, one model call for each tool that
  holds a text file nothing analyses, even one with no new language. The alternative, leaving
  the old count in the facts, would let the summary contradict the table under it. *Cost if
  wrong:* that one call.
- **A template that starts with a shebang is the script it names** (`deploy.sh.j2`), as before.
- **Excerpts hide a password given by its place.** Windows scripts are now quoted as evidence,
  and `net use Z: \\host\share <password>` marks its password with no flag or name. The forms
  are a list (`positional_mask.py`), applied to the scanners' excerpts and to a model's quotes.
  A line whose commands take too long to read is hidden from there on. *Cost if wrong:* a form
  not on the list is shown (`docs/known-issues.md`), and a harmless third argument of a call
  named `open` or `connect` is hidden.
- **Each named language's own comment marks are known**, so a documentation link after `REM`,
  `'` or `@*` is no hardcoded endpoint. *Cost if wrong:* an endpoint in a commented-out line
  is not reported, as in every other language.

## Firebase Security Rules in client_exposure (UNVAR-281)

- **Only conditions written out are judged.** `true`, no condition, a signed-in check and a
  date are read through `&&`, `||` and brackets; anything else counts as a real check. *Cost if
  wrong:* a helper function that always returns true is missed, which every such finding's
  text and the docs say.
- **What is high.** Any access on a Firestore recursive wildcard, on the root of the Realtime
  Database or on a whole Storage bucket, and any open write, update or delete anywhere. A
  public read, or a public `create`, on a single path is medium: feeds and contact forms are
  often meant to be public. Storage differs from Firestore on purpose: `/public/{file=**}`
  open for reading is how sites serve their images. *Cost if wrong:* a public Firestore
  subtree meant to be read is reported high.
- **A signed-in check alone is one low review finding per file, on any wildcard**, `{id}`
  included. *Cost if wrong:* an app whose members may all read a collection gets one low
  finding to dismiss.
- **A date is compared with the day of the scan.** Before it the rule is as serious as one
  with no condition, because the data is open now; after it the rule is low, because it
  refuses everyone. *Cost if wrong:* a
  stored scan says "until" a date that has since passed, and still names the date.
- **Open rules count in "Client-exposed credentials / open tables"**, one per path. The medium
  and low ones do not, as `policy_readable` does not. *Cost if wrong:* the row understates a
  tool whose only open data is a public read.
- **The scanner has a rule table and `ignore_rules`**, for its older rules too. *Cost if
  wrong:* a switched-off rule hides a real finding, by the engagement's own choice.
- **No rules file is a note, not a finding.** The rules may exist in the project alone. It is
  raised when a file sets up a Firebase client, wherever its key comes from.

## Passwords in keyword connection strings (UNVAR-286)

- **Three rules, no new tag.** A password named by key (`Server=...;Password=...;`, a JDBC URL,
  `host=... password=...`) is reported as the URL form is, critical, tag `connection_string`; an
  `<add key="SmtpPassword" value="...">` as an unquoted configuration value is, tag
  `config_assignment`, and so is a `<machineKey>`'s `validationKey` or `decryptionKey` of 32 or
  more hex digits, which signs and encrypts ASP.NET's cookies. That one is read by its attribute's
  name in any file, since the tag is often on another line. *Cost if wrong:* a reader cannot tell
  the two forms apart by tag, only by the cited line.
- **The rules run last and give way.** A password inside a value an earlier rule already reported
  (`secret = "Server=...;Password=...;"`, a `.env` line) is not a second finding, so stored
  findings keep their rule and fingerprint. Before a model call it is masked either way. *Cost if
  wrong:* such a finding is titled by its variable, not as a connection string.
- **Outside quotes in source code, how the pairs are written decides.** A commented-out
  `Server=db1;Uid=sa;Pwd=...` or `host=db1 user=app password=...`, or a line of a longer string,
  is read when no blank stands beside the password's `=` and the value is no dotted name, `row[1]`,
  call or value under 4 characters, as in `host=t;password=t.p;`. With a key that holds a blank
  (`User Id=`) or a database URL, only a call, and a name with a blank before it, is left out.
  Text in backticks is held to the same, as it is as often code in a comment as a string.
  After a blank, `PASSWORD=` in capitals is an environment variable (`HOST=db1 PASSWORD=...`).
  Configuration, documentation, Dockerfiles and batch files are read more freely; there,
  `connect(host=h, password=pw)` in a README is a call, not a string, so a blank parts two pairs
  only where no comma or prose comes before it. Text that is only masked (`redact_text`) has no
  such limit. Over 100,000 files of installed packages this gave no finding. *Cost if wrong:*
  `host=a;password=name;` on one line of code is reported as a connection string.
- **What a program fills in is no password**: format and template fields, `%NAME%`, `${...}`,
  `__NAME__`, `[name]`, `DB_PASSWORD`, `yourPassword`, `@Password`, `redacted`, `required`, `...`,
  part of a regular expression (`Password=([^;]+)`, `[a-z]+`), and a field in brackets or with a
  message's own punctuation or words after it (`[{}]`, `password=%s\n`, `{password}, db=...`).
  *Cost if wrong:* a real password of one of those shapes is missed.
- **A string that is one pair and its `;` needs no database key** (`"PWD=...;"` on a line of its
  own, `";PWD=..."`): pyodbc and VBA code is often laid out so, and the `;` says what is being
  put together. *Cost if wrong:* a cookie written as `"password=...;"` is titled a connection
  string.
- **A `.config` file is XML configuration only when its first character is `<`**, so Erlang's
  `rebar.config` and the like stay as they were. Scanners that read configuration now see
  `web.config` and `App.config`, and so does the model, which was sent neither before. Masked in
  what it gets are connection string passwords, `<add>` settings whose key names a secret,
  `<machineKey>` keys, and what every other rule finds. A secret no rule knows, such as one in
  `<setting><value>`, is sent as written. *Cost if wrong:* a few more files to extract, and such
  a secret reaches the model.
- **A line with thousands of secrets is not quoted.** Hiding each value reads the line once, so
  past 50 million characters of work the excerpt is `[line redacted]`, and each line is redacted
  once for all its findings. *Cost if wrong:* an excerpt of a line nobody could read anyway.
- **Reruns.** `SCANNER_TEXT_VERSION` is 2027-01-01.1, so stored scans rerun once.
  `SECRETS_MASKED` is secrets-masked-3, so extract runs again and a unit whose masked text
  changed is asked again. A tool with a `.config` file is inventoried again, and the units of an
  XML one call the model for the first time. *Cost if wrong:* those calls.

## bun.lock and npm-shrinkwrap.json as lockfiles (UNVAR-288)

- **`bun.lock` is read as JSON once its trailing commas are dropped.** Bun writes no comments, so
  a file with one was edited by hand and becomes a "not analysed" note. *Cost if wrong:* the
  tool's dependencies show the manifest's ranges, and the note says why.
- **Only an entry that names its registry has a version.** In a `bun.lock` tuple that is a string,
  empty for the default one. A git or tarball URL is kept as a masked constraint; a folder, link,
  workspace or local tarball is the tool's own code and is left out. *Cost if wrong:* a package
  from a source Bun adds later is missing from the SBOM.
- **`npm-shrinkwrap.json` comes before `package-lock.json`, `bun.lock` after every other npm
  lockfile.** npm ignores the package-lock when both exist. Nothing says whether Bun or another
  manager built a tool that holds both files, so a tool that already had versions keeps them.
  *Cost if wrong:* the SBOM shows the other manager's version of a package.
- **A vendored package's lockfile does not lock the tool.** npm publishes `npm-shrinkwrap.json`
  inside packages, so a committed `node_modules` would have hidden the unpinned finding. This now
  holds for every lockfile name. *Cost if wrong:* a tool kept whole under a folder named `vendor`
  gains an unpinned finding.
- **Reruns.** Only a tool with one of the two files is inventoried again. `SCANNER_TEXT_VERSION`
  stays, so a stored scan gains the vendored rule when something else reruns it. *Cost if wrong:*
  an old report keeps its missing finding until the next change.

## NuGet packages read from .NET project files (UNVAR-289)

- **MSBuild is not run; its files are read as XML.** Running it would execute the client's code.
  Conditions are not evaluated, so each conditional item is listed, and a central version that
  differs by condition gives one record per version. *Cost if wrong:* a package only another
  platform or framework uses is in the count and the SBOM.
- **A shared file is found among the census's own files, never on the disk**, from the project's
  folder up to the tool's root, and the next one up is used only where the nearer one imports a
  file of the same name, 20 files at most. No `Import` path is opened. *Cost if wrong:* a version
  kept in another imported file is missing, and "Not analysed" names that file.
- **A file with a document type is refused, and the text that is searched is the text that is
  parsed.** No project file needs one, so no entity is ever declared. Given bytes, the parser
  would follow a UTF-16 mark that the search had not seen. *Cost if wrong:* a project file with
  one is a note.
- **A property is filled in only with one literal value**, from the nearest file that sets it.
  *Cost if wrong:* the constraint shows `$(Name)`, which counts as pinned unless a `*` ends it
  (`$(Major).*` floats whatever the property holds).
- **A bare NuGet version is exact.** NuGet reads `1.2.3` as "1.2.3 or later" and installs the
  lowest version the feeds hold, so the same one each time. The lockfile's version wins where the two
  differ; `[1.2.3]` takes that version or none. Floating versions (`1.*`) and ranges are not
  pinned, and a package without a version is not reported, as its version is kept somewhere this
  reader does not look. *Cost if wrong:* an unpinned package is missed, or the SBOM names a
  version one release below the installed one.
- **One `packages.lock.json` stands for the tool**, as one lockfile does for every ecosystem,
  though NuGet writes one per project. *Cost if wrong:* a floating version in a project without
  one is not reported.
- **A package one lockfile holds in more than 100 versions is not matched to its declaration**, in
  any ecosystem: comparing many with many takes hours, and no real lockfile comes near. *Cost if
  wrong:* that package keeps its declared range, and the lockfile's versions are listed beside it.
- **deps.dev is not asked about NuGet packages.** An internal feed is set in `nuget.config`, which
  is not read, so an internal package would be reported as missing from the registry. *Cost if
  wrong:* an invented package name is not caught.
- **Forms left out are named, not guessed.** Paket, script directives and other MSBuild files give
  one "Not analysed" line, so a short package list is never taken for a full one. *Cost if wrong:*
  a line about a file that matters little.
- **Reruns.** Only a tool with a file that may name NuGet packages is inventoried again.
  `SCANNER_TEXT_VERSION` stays: the inventory's new records rerun its scan. *Cost if wrong:* an
  old report lacks the packages until the next change.
