# Operations

Practical notes for running Unvarnish on an engagement, from the live runs so far.

## Before the first engagement on a machine

1. `unvarnish config check` probes every configured backend with the real extraction schema.
   It also reports unknown keys and built-in scanner options of the wrong type; any command
   names an invalid value in `engagement.yaml` or a `tool.yaml` by file and dotted key and
   exits 2. A key repeated in one mapping is also an error, naming both line numbers.
2. `unvarnish model selftest` checks that the model can do the analysis, not only answer:
   see "Model self-test" below. Run it before a billed run on any model you have not used
   before, above all a client's on-prem one.
3. Run `scripts/smoke.sh` with a real key once per machine and model. It ingests two small tools,
   runs every phase, compares, asks one question, and exports HTML. Two bugs that the offline
   suite could not see were found this way (see `docs/decisions.md`, live smoke test).
   It ends with the live batch check, which runs only when `UNVARNISH_LIVE_BATCH_SMOKE=1`
   is set as well (see "Batch mode (Anthropic)" below).
4. For document exports, `pandoc` 2.19 or later, Graphviz `dot`, and `weasyprint` (PDF only)
   must be on PATH, or use the Docker image (SARIF and CSV exports need none of them).
   `apt install pandoc` on Ubuntu 22.04 or Debian 12 is too old; `unvarnish export` says so
   and exits 2. For tagged (PDF/UA-1) PDFs, weasyprint must be 66.0 or later (tested with
   70.0, the image's): `pip install 'weasyprint>=66'` or `brew install weasyprint`. Debian's
   (62.3) and Ubuntu 24.04's (61) packages are older, and their tagged PDFs hide every link, so with them `export`
   writes the PDFs untagged and prints a warning that says so.
5. git 2.31 or later (the Docker image has 2.47). gitleaks' own git calls rely on
   `GIT_CONFIG_COUNT` to keep a vetted repo's hooks and its filter and textconv drivers from
   running, and older git ignores it.
6. A local repo's own filter drivers never run, so a repo encrypted with git-crypt, or one
   whose LFS filter is set in its own `.git/config` (`git lfs install --local`), is analysed
   as stored in git: ciphertext or LFS pointer files. Decrypt or `git lfs pull` into a plain
   folder and add that with `--files` when those files matter. LFS set up in the operator's
   global config still works for clones and `--branch` checkouts.

## Before you travel

Run this on a connected machine before leaving for a site, ideally the day before, with the
engagement folder you will take (or the image you will carry):

1. `unvarnish doctor -e <engagement>` (in the image:
   `docker run --rm --network none -v "$E:/engagement" unvarnish doctor`). It reads only local
   files and `<tool> --version`, never the network, and prints one row each for the tree-sitter
   grammars, the end-of-life bundle, the exploit data bundle, the offline OSV databases, pandoc,
   Graphviz, weasyprint, git, gitleaks, osv-scanner, Opengrep (needed only when
   `scanners.sast.rules` is set) and the bundled sast rules (their count), and, only when
   `scanners.sast.rules` is set, the sast rules folder (read against the engagement folder, as the scan
   reads it: absent, empty or its rule-file count; a registry name or URL shows as
   unreadable, since the scan never fetches rules): present, stale, partial, absent,
   unreadable or too old, each data set's date and age against its `max_data_age_days`
   (end-of-life 90 days; exploit data and OSV databases 30, from
   `scanners.dependencies.max_data_age_days`), and the exact command that refreshes or
   installs it. It exits 1 when anything the engagement needs is missing; stale data is shown
   but does not fail it, since a run still uses it with a note. Outside an engagement it
   checks against a new engagement's defaults (`unvarnish init`), so a laptop with no
   weasyprint fails on PDF export even if you only want HTML. `--json` prints the same as JSON.
2. Run every refresh command the table shows for an absent or stale row, then `doctor` again
   until it says "Ready". For the image, rebuild the site kit (`scripts/site-kit.sh`, which runs
   `doctor` in its image check) rather than patching data into it.
3. If the site's model server is reachable from where you are now, `unvarnish doctor -e
   <engagement> --probe-backend` sends one unauthenticated request to each backend the
   engagement's models name (no key, no tokens: any HTTP answer, a 401 included, counts as
   reachable; user info or a query in a `base_url` is dropped, never sent). `unvarnish config check` then tests the key and the model itself.
4. Pack the kit, the engagement folder and this runbook (`docs/site-kit.md`).

## Keys

- Keys come only from the environment variable named in `api_key_env` or the OS keychain
  (`api_key_keychain`). Unvarnish never writes them to the engagement, the cache, or logs.
- The keychain needs the `keychain` extra (`uv sync --locked --extra keychain` in a checkout;
  README, "Keychain keys"); `config check` and `run --dry-run` stop with that command when it
  is missing (UNVAR-183). `uv sync --locked --all-groups` alone removes `keyring` again.
- Keychain setup on macOS: store the key once with `uv run keyring set <service> <backend>`
  in a checkout, or `uvx keyring set <service> <backend>` for an installed tool, whose
  install puts no `keyring` command on PATH (service is the `api_key_keychain` value, account
  the backend's name), then run
  `unvarnish config check`. The first read from a Python that has not used that item before
  (a new checkout, a rebuilt virtual environment, a `uv` Python upgrade) shows a Keychain
  prompt; choose "Always Allow" so unattended runs are not held up by it. Answer it during
  `config check`, before a long run starts.
- Pass keys to Docker with `-e ANTHROPIC_API_KEY`; never bake them into an image.
- Rotate any key that was pasted into a chat, a ticket, or a shared terminal.

## Cost and time

| Run | Size | Result |
|---|---|---|
| Live smoke, Opus 5.5 at low effort | two small tools (14 units) | all phases ok, about 213,000 tokens |
| Scale rehearsal, fake backend | ESCAPESUITE: 1,034 files, 1,487 units | full pipeline in about 60 s, 2,534 model requests, tool rollup in 7 chunks |
| ESCAPESUITE on Anthropic (extract Sonnet 5.5, rest Opus 5.5, low effort) | 1,402 units, 1,048 modules | about 40 minutes; about $48 with a model call per module, about $35 with one-unit modules derived |
| ESCAPESUITE as four tools plus compare (craft, artist, plan, headless-artist) | 1,124 units | about 25 minutes; $22 |
| OpenRouter as on-prem stand-in, `qwen3-coder-30b-a3b`, 32k window | plan and headless-artist (148 units) | every unit ok; about 14 minutes and 920,000 tokens, about $0.08 |
| Air-gapped, `qwen2.5:14b` on Ollama, 8-core Intel CPU | 45 units, 977 source lines | extract 3.5 hours (4 to 13 minutes a unit); tool rollup 31 minutes; prose about 10 minutes |

Prices are per model, so mixed-model runs cost correctly:

    budget:
      prices:
        claude-opus-5-5: { input_per_mtok: 4, output_per_mtok: 20, cache_read_per_mtok: 0.2 }
        claude-sonnet-5-5: { input_per_mtok: 2, output_per_mtok: 10, cache_read_per_mtok: 0.2 }

Use `unvarnish run --dry-run` for a per-phase token estimate before spending, and set
`budget.max_tokens` for unattended runs; a capped run exits 3 and resumes on the next `run`.
A script reads the estimate and the spend as JSON (`--json`; "JSON outputs (schema v1)").
How far to trust the estimate: the extract row shows a range, the estimate and up to 1.5
times it (UNVAR-186). On the ESCAPESUITE case study (a large TypeScript repo, extract on
Sonnet 5.5 at low effort) extract spent 1.42 times the estimate, so expect a run of that shape
near the top. The other phases show one figure; on that run they spent more than estimated
too (about 1.9M tokens against 1.0M), but under a tenth of the run. Size `budget.max_tokens`
and any quote to the top of the range, not the estimate. A model that thinks more (higher
effort, a reasoning model) or fails more calls can still go past the top; `unvarnish cost`
after the run shows what it spent.
The cap and `unvarnish cost` count failed calls too: retries, repair calls and refusals spend
tokens whether or not the item succeeds (UNVAR-191).
The dry run lists each stale phase and every phase downstream of it, so it may list a phase
the real run then skips because its inputs came out unchanged. Freshness follows content, not
timestamps (UNVAR-34): after a `git checkout`, a re-clone or a `touch` that leaves the files'
content as it was, the dry run lists every phase from the inventory on, while the real run
reruns only the inventory and reports the rest as fresh. The extract estimate prices
only the units whose source changed; the module rollup estimate prices every module that
needs a call, an upper bound after a small edit.
The cap is per run, and cache reads count at a tenth because they are billed at about a tenth
of the input price. ESCAPESUITE (1,402 units) used about 7 million cache-read tokens.

Ctrl-C stops `unvarnish run` and its spending. No new model call starts, including calls
already queued for a slot; the calls in flight finish and are recorded, so a run stops within
about one request's time (on a CPU server, one unit can take minutes). The run then prints
"interrupted; rerun `unvarnish run` to resume" and exits 130. Interrupted phases stay stale,
and the next `run` picks up where this one stopped. A second Ctrl-C while it drains does not
skip the wait.

A unit or module whose model call fails (a timeout, malformed JSON after the repair call, a
refusal that survives the fallback), or whose source file or artifact cannot be read or
written, is recorded in `analysis/failures.json` and the run goes
on; the run table says "N failed; rerun to retry". `extract` and `rollup_modules` then stay
stale, so the next plain `unvarnish run` retries only the failed items: done units and modules
are kept by their own hashes, and a success clears the failure and refreshes the later phases.
A unit that fails every time is re-attempted on every run; `unvarnish status` shows it as
"15/16 units (1 failed)", never as fresh. The later phases rerun after such a retry, but their
requests are unchanged, so the response cache answers them without a model call. Staleness
follows `failures.json`, so an engagement whose failures were recorded by an earlier version is
retried the same way.

The scale rehearsal is repeatable without spending tokens:

    UNVARNISH_SCALE_REPO=/path/to/repo uv run pytest --no-cov tests/test_scale.py -s

### Batch mode (Anthropic)

`batch: true` on an Anthropic backend sends the verify phase and the render prose calls
through the Message Batches API, at half the synchronous price:

    backends:
      anthropic:
        type: anthropic
        api_key_env: ANTHROPIC_API_KEY
        batch: true

Extract and the rollups stay synchronous. A batched phase submits one batch per tool and
phase, checks it every 30 seconds and goes on once it ends, usually within the hour (at most
24 hours). The replies land in the response cache, so the phase then runs as usual; anything
the batch could not answer (errored, expired, refused, unparseable) is sent as an ordinary call
and, if that fails too, recorded in `failures.json`. Ctrl-C while a batch is in progress
leaves its id in `tools/<tool>/analysis/batches/<phase>.json`; the next `run` collects that
batch instead of sending a new one. `cost` lists batch spending as `<phase> (batch)` priced
at the batch rate, and `run --dry-run` prices a batched phase at the same rate.

The provider keeps batch results for 29 days, and batches are not eligible for zero data
retention; `config check` says so for each batch backend. Leave batch mode off for a client
with a zero-retention agreement. `batch: true` on an `openai_compatible` backend is a
configuration error.

To check batch mode against the live Message Batches API (UNVAR-159), run the opt-in batch
smoke. It spends a few cents (the first live batch run, on a two-file tool, cost at most
USD 0.12) and usually takes a few minutes, since each batch is checked every 30 seconds:

    UNVARNISH_LIVE_BATCH_SMOKE=1 ANTHROPIC_API_KEY=... scripts/smoke.sh --batch-only

It analyses the one-file tool in `tests/data/batch-smoke/` with `batch: true` on
`claude-sonnet-5-5` at low effort, then `scripts/check_batch_smoke.py` reads the
engagement's `cost.json` and `failures.json`: it passes only when verify and render each
billed a message batch, neither billed an ordinary call (an errored, expired, refused or
unparseable batch reply goes again as one), and `failures.json` holds nothing for either.
Otherwise it names each problem and the script exits 1. Without both variables the check
prints that it skipped and exits 0; plain `scripts/smoke.sh` ends with it, so it skips there
too unless turned on. The key stays in the environment: the engagement names only the
variable. CI never runs it.

## Unattended one-repo review

A script, a CI job or a hosted runner can review one checked-out folder with no prompts and
no keychain, quote it before spending, cap it, and bill it after (UNVAR-228).
`examples/one-repo.sh` is the sequence, ready to adapt:

    export UNVARNISH_MODEL="llm:<model-id>"     # the default model; add PHASE=llm:<id> entries
    export UNVARNISH_MAX_TOKENS=2000000         # the run's cap
    export ANTHROPIC_API_KEY=...                # the backend's key, named by api_key_env
    examples/one-repo.sh /path/to/checkout /path/to/new-engagement

1. `unvarnish init <dir> --client <name>`, then the script writes `engagement.yaml` whole: one
   backend named `llm` with its `api_key_env` (never a key) and, when given, one price. Each
   text value (`CLIENT`, `LLM_TYPE`, `LLM_API_KEY_ENV`, `LLM_BASE_URL`) is written as a quoted
   YAML string, so quotes, backslashes, colons and `#` survive; a newline or other control
   character in one exits 2 before anything is written, and a price must be a plain number
   (UNVAR-237).
2. `unvarnish add <tool> --link --repo <folder>` (loose files: `--files`). A folder with a
   `.git` directory or file (a worktree or submodule checkout) is added as a repo.
3. `unvarnish run --dry-run --json > estimate.json`: the quote.
4. `unvarnish run`: stops at the cap with exit 3; a rerun resumes.
5. `unvarnish cost --json > usage.json`: the bill, with whether the run stopped at the cap.
6. `unvarnish export --format html --format pdf`.

Nothing here prompts: `init`, `add`, `run`, `cost` and `export` read no terminal input, and
the keychain is read only for a backend with `api_key_keychain` and no `api_key_env`.

**Model and cap overrides.** The model per phase and `budget.max_tokens` can come from the
environment, over `engagement.yaml` and the user config, without editing either:

- `UNVARNISH_MODEL`: specs separated by spaces, each `[PHASE=]BACKEND:MODEL[@EFFORT]`. A spec
  without a phase sets `models.default`; `extract=llm:<id>` sets that phase. A phase's own
  entry in the files wins over a spec without a phase. The backend name ends at the first
  colon, so a model id may hold colons and slashes; `@low` (`medium`, `high`, `xhigh`, `max`)
  at the end is the effort, any other `@` is part of the id. The backend must be defined in
  the configuration. Phases that take a model: `extract`, `rollup_modules`, `rollup_tool`,
  `verify`, `render`, `compare`, `render_comparison`, `render_brief`, `ask`.
- `UNVARNISH_MAX_TOKENS`: a whole number above 0.

Export both once for every step, as the script does. The model is part of each model phase's
inputs hash, so a dry run, a run and its rerun must see the same model, or the rerun redoes
work and the quote prices a different model. `run --model SPEC` (repeatable) and
`run --max-tokens N` override the environment for that one command only; `cost` takes no
flags and reads the environment, so a cap given only as a flag is missing from its `budget`.
The environment reaches every command that loads the engagement: a bad `UNVARNISH_MODEL` or
`UNVARNISH_MAX_TOKENS` (an unknown backend or phase, a cap that is not a number) makes each
of them exit 2, plain `cost`, `status` and `export` included, naming the variable. Unset it,
or set it empty, to get them back. An override is never written to `engagement.yaml`, not even
by `add`.

**Exit codes.** Stable for scripts; a new code is added only with a new line here.

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | done with recorded failures (`run`, `compare`, `ask`); a conversion failed (`export`); `cost --json` on an unreadable ledger; a folder `add --from-dir` could not add (the others are added) |
| 2 | usage or configuration error: a bad flag, `engagement.yaml` or override, an unknown or missing tool, the engagement lock held, a backend misconfigured or unreachable, `run --json` without `--dry-run` |
| 3 | stopped at the budget cap (`run`, `compare`, `ask`); rerun to resume |
| 130 | interrupted (Ctrl-C) |

Plain `cost` on an unreadable ledger still prints the error and exits 0, as it always has.
`examples/one-repo.sh` exits 2 for a usage error at any step, else the run's code when it is
not 0, else the export's.

## Portfolio triage (review first)

A consultant who arrives to dozens of internally built tools can add them all, scan them all
without a model call, and spend the model review on the tools the scanners rank first
(UNVAR-233). `add --from-dir` reads local folders only; `run --no-model` sends nothing to a
model, and reaches the network only where a plain run would (grammars, advisories).

1. `unvarnish add --from-dir DIR` registers every entry of `DIR` in name order:
   - a git repo, one whose `.git` is a directory or a file (a linked worktree or a submodule
     checkout), is added like `add NAME --repo PATH`, with its own copy of the git directory;
   - any other folder is added like `add NAME --files DIR`;
   - with `--link`, each is recorded in place instead of copied. `--branch` does not apply.

   The tool name is the folder's name made to fit the rule (lowercase letters, digits, `-`
   and `_`, up to 64 characters): accents folded, other characters to `-`, `Expense Bot`
   becomes `expense-bot`. Each line says what happened: `Added expense-bot (repo) ...,
   renamed from 'Expense Bot' to fit the tool-name rule`; `renamed ... to avoid a clash with
   another folder` when two folders come to one name (the later gets `-2`); `Skipped NAME:
   hidden`, `a symlink`, `not a folder`, `already registered`, `no usable tool name`, `holds this
   engagement`, or `its .git points outside the folder given` (a `.git` file, link,
   `commondir`, alternates entry or symlink that leads out of the folder, other than to a
   sibling's or the folder's own `.git`: add such a repo with `--repo` if you mean it, UNVAR-242),
   `its .git fetches missing objects from a remote (a partial clone)`, or `empty (no files in
   it)`, for a folder that holds no file at any depth (UNVAR-265).
   A rerun adds only the folders not yet registered, known by the folder name or linked path
   each tool recorded, then by tool name. A folder that cannot be added
   (a repo with no commits, a file it cannot read) is an error line; the rest are added and
   the command exits 1. So is a folder that changed between the check and the copy (a folder
   swapped for a symlink, or its `.git` changed): each copy is checked again with the same
   rules before it is added, and one that fails is discarded
   (`its copy failed the check again: ...`, UNVAR-245). So is a copy that would read a live
   repository in the folder in place (`its .git leads into a live repository in the folder
   given`, a `git-new-workdir` checkout for one): add that one with `add NAME --link --repo
   PATH` (UNVAR-246). Every git call runs with lazy fetches
   from a promisor remote off (`GIT_NO_LAZY_FETCH`, git 2.44 or later); `add NAME --repo`
   still takes a partial clone you name and prints one warning line with the remote's kind (a
   URL or a local path), never its URL.
   `DIR` may not be the engagement folder or inside its `tools/` (exit 2).
2. `unvarnish run --no-model` runs `inventory`, `git`, `scan`, `split` and `render` for every
   tool, even when a model is configured: `extract`, `rollup_modules`, `rollup_tool` and
   `verify` are skipped as with no model, and `findings.md` holds the scanner findings with no
   model-written text; `architecture.md` holds only what the scanners read ("Running it", below).
   The configured model is never changed on disk. `--dry-run` shows what would run, with no
   estimate rows; `--model` with `--no-model` exits 2.
3. `unvarnish compare --no-model` writes `comparison/comparison.md` and `brief.md` without a
   model call. Under "4. Risk comparison", **Review first (scanner findings only)** lists the
   tools in order: most critical scanner findings first, then high, medium and low compared in
   turn, ties by tool name. Model findings, info findings and business-context findings do not
   count, and the reviewer's triage (dismissals, severity overrides) applies. A tool with no
   source, test or generated code file (a data drop, a folder of documents; Terraform and
   unreadable macro workbooks count as code) comes after every tool with some, whatever its findings, and its "Model analysis"
   cell reads "no source code": there is no code to review. Its findings, those on data
   files included, still count in its row, the totals and the brief, which lists it on its
   own line (UNVAR-265).
4. Review the top of the order with the model: `unvarnish run --dry-run --json TOOL...` for
   the quote, then `unvarnish run TOOL...`, then `unvarnish compare` for the full comparison.

`run --no-model` on a tool that already had its model review re-renders its documents without
the prose (its model findings stay) until a plain `run` re-renders them from the response
cache, so run it on the new tools only; a warning names each such tool before the run.
`compare --no-model` over a comparison a model wrote warns the same way before it drops the
grouping, the proposal and the prose.

## JSON outputs (schema v1)

`unvarnish run --dry-run --json` (the estimate) and `unvarnish cost --json` (the usage) print
one JSON object on stdout and nothing else; warnings and errors go to stderr. Both carry
`schema_version` (now 1) and share one row shape. Within a version fields are only added;
a field removed, renamed or changed in meaning raises the version. Neither ever holds an API
key, a key's variable name, a base URL or any other configuration value but the backend and
model names and the cap.

Common to both:

- `schema_version` (1), `kind` (`"estimate"` or `"usage"`), `currency` (`"USD"`).
- `budget.max_tokens`: the cap in effect for this command (files, then environment, then a
  `run` flag), or null.
- `rows`: one per tool and model phase (estimate) or per tool, phase, backend, model and batch
  (usage, in ledger order). Each has `tool`, `phase`, `backend`, `model`, `batch`,
  `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `total_tokens`
  (the four added) and `usd`: at the configured price for that model, at the batch rate for a
  batched phase, null when the model has no price.
- `totals`: the same token fields summed, and `usd`, null when any row's model is unpriced.
- `unpriced_models`: the models with no price.

Estimate only:

- `would_run`: for each tool, the phases a run would start, in order; `[]` when all are fresh.
  With everything fresh `rows` is `[]` and the totals are 0.
- Each row: `estimable` (false while the phase cannot be estimated yet, for example before the
  first split; then its token fields and `usd` are null), `note`, and `high`: the top of the
  phase's range (extract's, at 1.5 times; "Cost and time") as the same token fields and `usd`,
  or null for a phase shown as one figure.
- `totals.high_total_tokens` and `totals.high_usd`: the totals with each phase at its top;
  size a quote and the cap to these. `totals.complete` is false when a phase could not be
  estimated, so the totals leave it out.

Usage only:

- Each row also has `reasoning_tokens` (part of `output_tokens`, not added to it).
- The ledger counts every run of the engagement, `config check` probes and `ask` included.
- `last_run`: how the latest `run` ended, from `.unvarnish/last-run.json`, or null. Fields:
  `started_at`, `finished_at`, `exit_code` (null when the run ended on an unexpected error),
  `stopped_at_cap` (true exactly when it exited 3), `interrupted` (exit 130; never with
  `stopped_at_cap`), `max_tokens` (the run's cap) and `counted_tokens` (what the cap counted:
  cache reads at a tenth). A run that finishes with every phase done exits 0 and is not a stop,
  even when its last call took the count past the cap. A run deletes the file as it starts
  and writes it as it ends, so `last_run: null` also means the last `run` did not start: it
  was refused before any work (an unknown or missing tool, a bad baseline, a bad `--model` or
  `--max-tokens`, the engagement lock held). A command line that cannot be parsed at all
  exits 2 before the command starts and leaves the file as it was; so do `run --json`
  without `--dry-run` and a configuration that does not load (`engagement.yaml`, or a bad
  `UNVARNISH_MODEL` or `UNVARNISH_MAX_TOKENS`). A dry run never touches the file. A
  `compare` stopped at the cap is not recorded there (`docs/known-issues.md`).

Check the exit code before trusting `totals`. A dry run with a tool whose `tool.yaml` is
missing prints the other tools' rows and exits 2; the missing tool's rows are absent, so the
totals are low by its share. `cost --json` exits 1, with nothing on stdout, when the ledger
cannot be read.

## Docker

- Native Windows is unsupported: the engagement lock needs `fcntl`, so the CLI stops at
  start-up with "does not run natively on Windows" and exit code 2. Windows users run the
  image (UNVAR-35).
- The image pins `python:3.13-slim-trixie` because older Debian ships a pandoc too old for
  self-contained HTML.
- On Linux hosts run with `--user "$(id -u):$(id -g)"` so files in the mounted engagement stay
  yours; the image marks every directory as a git `safe.directory` and sets `HOME=/tmp`.
- `docker save unvarnish | gzip > unvarnish.tar.gz` moves the image to an air-gapped site.
  To hand it to a client, give them the whole site kit ("Air-gapped site kit", below), not the
  image alone: it holds the source Opengrep's licence asks for (UNVAR-274).
- Tools added with `--link` are invisible inside the container; use `--repo` or `--files`.
- CI's `docker` job builds the image and runs it on `tests/data/docker-smoke/` with no
  network, on every push to `main` and on pull requests that change the image's inputs
  (UNVAR-80). A Dependabot bump of a pinned image therefore shows a build failure on its pull
  request; its "Does this change touch the image?" step lists the changed files it looked at.
  It then loads the saved image in rootless Podman, runs the fixture again with
  `--userns=keep-id` and a `:Z` mount, and compares `doctor --json` from both runtimes
  (UNVAR-255). The runner has no SELinux, so what `:Z` does is not tested.

## Tree-sitter grammars

- Function lengths, nesting, the "Very large function" finding and structural units come from
  tree-sitter. The language pack ships no grammars: it downloads them from GitHub releases
  (`github.com/xberg-io/tree-sitter-language-pack`) the first time a language is parsed, into
  `~/.cache/tree-sitter-language-pack/v<version>/libs`, or under
  `$TREE_SITTER_LANGUAGE_PACK_CACHE_DIR` when that is set. Since pack 2.x (UNVAR-203) each
  grammar has a `.sha256` digest beside it and the version folder keeps a `ledger/` and a
  `manifest.json`: the pack loads a grammar only when it matches its digest, so copy the whole
  base folder, never just the `.so` files.
- The pack has native builds only for Linux with glibc 2.38+ (Ubuntu 24.04, Debian 13 or
  newer) and macOS 15+ on Apple Silicon. Intel Macs and older Linux (for example Ubuntu 22.04,
  Debian 12, RHEL 9) run the Docker image instead.
- On a laptop install (`uv tool install`, `uv sync`), run `unvarnish grammars fetch` once while
  online. It downloads every grammar Unvarnish can use, in up to four attempts;
  `--dir <path>` puts them elsewhere (it sets `TREE_SITTER_LANGUAGE_PACK_CACHE_DIR` to `<path>`
  for the fetch; export the same variable for runs). A cache moved to another folder or machine
  loads only when that variable names it. Rerun the fetch after upgrading Unvarnish, since a
  new pack version has its own cache.
- `unvarnish grammars status` (and `doctor`) count a grammar only when it loads from the
  cache past its digest check, and exit 1 when any is missing. They never download; they
  remove a grammar file that fails its digest, so `grammars fetch` downloads it again.
- `grammars fetch` counts the same way, and replaces a grammar file that does not load even
  when its digest matches (a cache copied from a machine with another CPU) or its `.sha256`
  file is unreadable. It downloads the fresh file into a temporary `fetch-...` folder in the
  cache folder first and only then replaces the old one, so a failed download leaves the cache
  as it was (UNVAR-219). A `fetch-...` folder left by a killed fetch is safe to delete.
  Machines with different CPUs need a cache folder each: in a shared one, each fetch replaces
  the other's grammars.
- The Docker image fetches them at build time into `/opt/tree-sitter`, so `--network none`
  and the site kit need nothing more; `scripts/site-kit.sh` checks them in its image check.
- CI caches `~/.cache/tree-sitter-language-pack` and runs `unvarnish grammars fetch` before the
  tests, so a GitHub outage fails that step, by name, instead of fifteen tree-sitter tests.
- A run that can't load a grammar still finishes: the log warns once per language, the run
  table says "no tree-sitter grammar for <language>", and the findings document notes it under
  "Not analysed". After `grammars fetch`, a plain `unvarnish run` measures those files again.

## Dependency advisories

- `osv-scanner` runs during `inventory` when it is on PATH, offline by default. Offline means
  `--offline`: no osv.dev queries and no transitive resolution through deps.dev. Without a
  local database the report says "not checked" with the reason; nothing fails.
- When some ecosystems have a database and others do not, the count shows the gap, for example
  "9 (npm not checked: no offline database)". Seed the missing ecosystem and rerun.
- A seeding build fails if any database download fails, so a successful image has every
  ecosystem it was asked for.
- Unvarnish passes osv-scanner an empty `--config`, so an `osv-scanner.toml` in the client's
  repo cannot hide advisories.
- Installing osv-scanner after a run does not refresh the "not installed" note on its own:
  rerun `unvarnish run --phase inventory --force`.
- Seed the Docker image for the ecosystems you expect:
  `docker build --build-arg OSV_ECOSYSTEMS="PyPI npm Go Maven crates.io" -t unvarnish .`
  On a laptop, `osv-scanner scan source --offline-vulnerabilities --download-offline-databases <dir>`
  fills its cache once while online.
- After refreshing the database, rerun `unvarnish run --phase inventory --force` and
  `unvarnish run`.
- Set `scanners.dependencies.offline: false` to query osv.dev directly where the site allows it.
  Online, osv-scanner also reads each package's licences from deps.dev (`--licenses`, no
  allowlist), and the inventory stores them in `dependencies.json` (UNVAR-93).
- A package OpenSSF's Malicious Packages database lists (an advisory id or alias starting
  `MAL-`) is its own finding, "Known malicious package: <name> <version>", critical and
  category security, with the manifest's path and the line that declares it, and it leads the
  critical findings in the findings document and the brief (UNVAR-176). It is not folded into
  "Known vulnerabilities in <package>" and is not ordered by EPSS. Act on it at once: remove
  the package, treat every machine that installed it as compromised, rotate every credential
  those machines held and rebuild them; do not upgrade in place. The SBOM lists it under its
  MAL id, rated critical. A scan from before this reruns once, with no model calls.

## Dependency licences and the SBOM

- Licences are checked only online. Offline (the default) the findings document says
  "licences: not checked (offline mode)" under "Not analysed", and the SBOM lists no licence:
  none is ever guessed. Switching to `offline: false` reruns the inventory once.
- Set the client's accepted licences as SPDX identifiers, matched without regard to case:

      scanners:
        dependencies:
          offline: false
          licences: [MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC]

  An expression is accepted when any `OR` branch and every `AND` part is on the list
  (`MIT OR GPL-3.0` passes with MIT); `X WITH exception` passes when X or the whole of it is
  listed. Each manifest and licence outside the list is one compliance finding: medium when the
  licence cannot be met without a copyleft one (GPL, AGPL, LGPL, MPL, EPL, EUPL, CDDL, OSL,
  SSPL, CC-BY-SA...), low otherwise, and low for a package deps.dev names no licence for. It
  covers every package osv-scanner resolved, transitive ones from a lockfile included; a
  declared dependency it resolved no version for (a range without a lockfile) is named in a
  note, since its licence was not checked. Without the option nothing is flagged and a note
  says so; changing it reruns the scan only, not the inventory's osv-scanner lookup.
- The allowlist never reaches osv-scanner, and osv-scanner always gets Unvarnish's own empty
  `--config`, so an `osv-scanner.toml` in the vetted repository cannot override or ignore a
  package's licence, just as it cannot hide advisories.
- The inventory reads exact versions offline from the lockfile beside each manifest
  (UNVAR-104): package-lock.json (v1 to v3) and npm-shrinkwrap.json, which npm puts first,
  yarn.lock (classic and berry), pnpm-lock.yaml, bun.lock (Bun 1.2 on), poetry.lock, uv.lock, Cargo.lock, Gemfile.lock, composer.lock, go.sum and
  packages.lock.json. Each declared
  dependency gains the version the lockfile resolved, unless the manifest pins another
  version exactly, and every other package it lists is recorded as transitive. A root
  lockfile also resolves the workspace members it names (pnpm importers, yarn berry, bun and uv
  workspaces, package-lock workspace folders). The declared dependencies are always the
  manifests' own, so a lockfile never changes the declared count, the frameworks or the
  unpinned finding; the findings document's "Dependencies declared" row adds how many
  packages the lockfiles resolved. `composer.json` is read as a manifest too: its `require`
  and `require-dev` packages (platform requirements such as `php` and `ext-json` are not
  packages). A lockfile that cannot be parsed, or one over 25 MB, is
  listed under "Not analysed" and its folder's dependencies stay as the manifest declares them.
  No resolved URL is stored. Adding or changing a lockfile reruns the inventory once.
- NuGet packages (UNVAR-289) are read offline from `.csproj`, `.fsproj` and `.vbproj` files,
  `packages.config` (and `packages.<project>.config`), `Directory.Packages.props`,
  `Directory.Build.props` and `Directory.Build.targets`. A reference without a version gets it
  from an `Update` item or the nearest `Directory.Packages.props` at or above the project, and
  `$(Name)` is filled in where one file gives it one literal value. MSBuild is not run, so an item
  under a condition is always listed. A file that is not well-formed XML, declares a document type
  or is over 5 MB is listed under "Not analysed", and so is any file that declares NuGet
  packages in a form that is not read, such as `paket.dependencies`; `docs/known-issues.md` has
  the list.
- `unvarnish export --format cyclonedx [tool...]` writes `exports/sbom-<tool>-<timestamp>.cdx.json`
  (CycloneDX 1.6, JSON) from `inventory/dependencies.json`, with no osv-scanner call: every
  dependency record (package URL; the exact version from a lockfile or a pinned manifest, else
  the constraint as `unvarnish:constraint`; `unvarnish:version_source` saying which, or
  "constraint only"; `unvarnish:manifest` and `unvarnish:lockfile`; `unvarnish:dependency`
  direct or transitive; dev dependencies with scope `optional`), online also the packages
  osv-scanner resolved, and each package an advisory names. The tool depends on its direct
  dependencies, and the metadata counts components, direct and transitive dependencies. Advisories are
  `vulnerabilities` with their aliases as references, the severity Unvarnish rated, the KEV and
  EPSS data as properties, and `affects` pointing at the component. The metadata says whether
  licences and advisories were checked. A tool not yet inventoried is skipped. Rerun `export`
  after `run`: the file is a snapshot.

## Dependency trust

- Offline, the `dependencies` scanner reads where each dependency comes from (UNVAR-134):
  - "Dependencies from outside the package registry" (medium) lists, with its `file:line`,
    each git or URL dependency and each non-default registry in requirements files
    (`--index-url`, `--extra-index-url`, `--find-links`, `-e`, bare URLs, `name @ url`),
    `pyproject.toml` (PEP 621, Poetry `git`, `url` and `source`, `[[tool.poetry.source]]`,
    `[tool.uv.sources]`, `[[tool.uv.index]]`), `package.json` (git, GitHub shorthand and
    tarball URLs), `Cargo.toml` (`git`, `registry`), `.npmrc`, `.yarnrc.yml` and
    `pip.conf`/`pip.ini`; and one row per lockfile and origin for packages a lockfile
    resolved elsewhere (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml,
    bun.lock, poetry.lock, uv.lock, Cargo.lock). URLs of every scheme (`git+ssh://`, `svn://` and `git://` included) show
    with the user and password masked (`https://***@host/...`) and without query strings,
    fragments or token-like path segments; a lockfile row shows only the scheme and host, and
    a lockfile version that is a URL is shown the same way. `.npmrc` `_authToken` lines are
    never read.
  - "npm packages that run install scripts" (low) lists the packages package-lock.json or
    npm-shrinkwrap.json marks `hasInstallScript` and pnpm-lock.yaml marks `requiresBuild`, the ones the tool declares
    first, up to `max_evidence` (default 25).
  - "Lockfile entries without an integrity hash" (low) counts, per lockfile, the entries
    with no `integrity`, `checksum` or file hash (local and workspace packages are not
    counted), and names the first ten.
- Online (`offline: false`), the inventory looks each declared dependency up on deps.dev
  (`https://api.deps.dev/v3/systems/<ecosystem>/packages/<name>`, the only request this
  adds). A name deps.dev does not know is a high finding, "Declared package not found on the
  registry", per manifest and ecosystem, with the line that declares it. Git, URL and local
  dependencies, packages a manifest sends to another source, and packages of a scope an
  `.npmrc` sends to another registry (`@acme:registry=...`) are not looked up. A failed
  request (no network, a proxy refusal, HTTP 429 or 5xx), or lookups that together take over
  300 seconds, make the whole check "not checked" with the reason, never a finding; rerun `unvarnish run --phase inventory --force`
  once the network is back. Offline, the findings document lists "registry check: not
  checked (offline mode)" under "Not analysed". Composer (packagist) is not indexed by
  deps.dev and is named in a note.
- List the client's private package names so they are neither sent to deps.dev nor flagged:

      scanners:
        dependencies:
          offline: false
          internal_packages: [acme-billing, "@acme/*", "acme_*"]

  A name matches exactly, or by prefix when it ends in `*`, compared as the registry
  compares names (PyPI's `-`, `_` and `.` are equal; case is ignored). Changing the list
  reruns the inventory.
- Switch rules off with `ignore_rules` (`advisories`, `malicious`, `unpinned`, `licences`,
  `notebook_installs`, `sources`, `install_scripts`, `integrity`, `registry`); an unknown
  name fails the scanner, which the run reports. With `registry` listed, the inventory sends
  no package name to deps.dev at all (changing that reruns the inventory). `unvarnish scanners list` prints the rule
  table with severities and effort bands.
- `UNVARNISH_DISABLE_REGISTRY_CHECK=1` turns the online lookup off (the test suite sets it).

## Exploit data (CISA KEV and EPSS)

- The inventory marks each dependency advisory from one file, `vulndata.gz`, and never touches
  the network during a run. It looks in `$UNVARNISH_VULNDATA_DIR` when that is set, else in
  the end-of-life data folder (`$UNVARNISH_EOL_DIR`, else `$XDG_DATA_HOME/unvarnish/eol`, else
  `~/.local/share/unvarnish/eol`), so one folder or mount holds both bundles (UNVAR-90).
- On a connected laptop, run `unvarnish vulndata refresh` before each engagement. It downloads
  CISA's Known Exploited Vulnerabilities catalog
  (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`) and
  FIRST's EPSS scores (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, which
  redirects to the day's dated file; the older host was `epss.cyentia.com`), four attempts
  each with backoff (`--attempts`), checks every line, and writes the bundle atomically with
  today's date; `--dir <path>` writes it elsewhere, and `--kev-url`/`--epss-url` read a
  mirror or a moved feed. If either feed fails it exits 1 naming it and writes nothing, so the
  previous bundle stays as it was. It checks the folder is writable before downloading.
- Then rerun the engagement: the bundle date is in the inventory's inputs hash, so a plain
  `unvarnish run` reruns the inventory, the scan and render; the per-tool model phases stay
  fresh, but in an engagement with more than one tool `compare` reruns and calls the model.
  The hash holds the bundle's date only, so a second refresh on the same day reruns nothing.
- With a bundle, an advisory whose id or aliases include a CVE in the KEV catalog is critical
  and its line in the finding says "Known exploited (CISA KEV, added <date>)"; every advisory
  shows its EPSS score and percentile (its CVEs' highest; "no EPSS score" without a CVE
  alias). EPSS never changes a severity: it orders advisories within a finding and findings
  within a severity, known exploited first. `dependencies.json` carries `kev`,
  `kev_date_added`, `epss` and `epss_percentile` per advisory, SARIF results carry them as an
  `exploits` property, and the CSV's Description repeats the finding's text. "By the numbers"
  gains a "Known exploited" row with the count and the data date.
- Without a bundle nothing else changes: "Not analysed" says "exploit data: not checked" and
  how to get one. A bundle fetched more than `scanners.dependencies.max_data_age_days` days
  (default 30: EPSS moves daily) before the scan is still used, with a note and "(N days old,
  older than the 30-day limit: refresh it)" on the row.
- A refreshed bundle that newly lists an advisory re-rates its finding: a re-audit
  (`--baseline`) shows it under "Changed" as "re-rated from high", not as resolved and new,
  since severity is not part of a finding's id.
- The bundle is gzip: the first line is a JSON header (`format: 1`, `fetched`, the sources,
  the KEV catalog version, the EPSS model version and score date, `attribution` and `kev`, CVE
  to date added); each other line is `CVE-YYYY-NNNN,epss,percentile`. A run streams the
  scores and keeps only the CVEs its advisories name.
- The Docker image holds a bundle in `/opt/eol/vulndata.gz`, beside the end-of-life bundle,
  fetched when the image was built (UNVAR-101): `docker build` needs both feeds for that step
  and fails, naming the feed, if either still fails after the retries. Build without it with
  `docker build --build-arg EXPLOIT_DATA=skip -t unvarnish .`; runs then report exploit data
  as "not checked". Any other `EXPLOIT_DATA` value fails the build. `scripts/site-kit.sh`
  prints the bundle's date in its image check.
- To give an existing image newer data, refresh both bundles into one folder and mount it over
  `/opt/eol`, as for end-of-life data below: a mount over `/opt/eol` hides both of the image's
  bundles, so it must hold both (`unvarnish doctor` in that container shows which it sees).

## End-of-life data

- The `end_of_life` scanner reads end-of-life dates from one file, `endoflife.json`, and never
  touches the network during a run. It looks in `$UNVARNISH_EOL_DIR` when that is set, else
  `$XDG_DATA_HOME/unvarnish/eol`, else `~/.local/share/unvarnish/eol`.
- On a connected laptop, run `unvarnish eol refresh` before each engagement. It downloads 19
  products from endoflife.date's API v1 (`https://endoflife.date/api/v1/products/<slug>`),
  four attempts each with backoff (`--attempts`), and writes the bundle with today's date;
  `--dir <path>` writes it elsewhere (then export `UNVARNISH_EOL_DIR=<path>` for runs). If any
  product fails, it exits 1 naming it and leaves the previous bundle as it was. It checks the
  folder is writable first; if not, it exits 1 with one error line suggesting `--dir`, and
  downloads nothing.
- Then rerun the engagement: the bundle date is in the inventory's inputs hash, so a plain
  `unvarnish run` reruns the inventory, the scan and render with the new dates; the split and
  the model phases stay fresh, since the census they read is unchanged (UNVAR-34).
- The findings document's "End-of-life runtimes and frameworks" row shows the counts and the
  data date. Without a bundle it reads "not checked (no end-of-life data bundle)" and "Not
  analysed" says how to get one; nothing fails.
- A bundle fetched more than `scanners.end_of_life.max_data_age_days` days (default 90)
  before the scan is still used, but "Not analysed" gains a note naming its date and age,
  and the row adds "(N days old, older than the 90-day limit: refresh it)". Refresh it as
  above; for a deliberately old bundle, raise the limit in the engagement file (UNVAR-59).
- The bundle is plain JSON (`format: 1`): `fetched` (the date), `source`, `attribution`
  (endoflife.date, MIT licence) and `products`, keyed by endoflife.date slug, each a `label`
  and its `cycles` (`cycle`, `codename`, `eol_from`, `is_eol`, `is_maintained`, `latest`),
  newest first. To use it elsewhere, copy the file into a folder and set `UNVARNISH_EOL_DIR`
  to that folder.
- The Docker image already has a bundle, in `/opt/eol` (`UNVARNISH_EOL_DIR=/opt/eol`),
  fetched when the image was built: `docker build` needs endoflife.date for that step and
  fails, naming the product, if any download still fails after the retries. Build without
  the data with `docker build --build-arg EOL_DATA=skip -t unvarnish .`; runs then report end
  of life as "not checked". Any other `EOL_DATA` value fails the build.
- To give an existing image newer data, write a bundle with the image itself and mount it
  over `/opt/eol` (create the folder first, or Docker creates it owned by root and the
  refresh cannot write to it):
  `mkdir -p eol && docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/eol:/eol" unvarnish eol refresh --dir /eol`,
  and the same with `vulndata refresh --dir /eol` (the mount hides the image's exploit data
  too), then add `-v "$PWD/eol:/opt/eol:ro"` to each run. The site kit runbook
  (`docs/site-kit.md`, section 6) has the same steps for an air-gapped site.
- Docker's layer cache can keep an older bundle when nothing before that step changed;
  `scripts/site-kit.sh` prints every bundle's date and runs `unvarnish doctor`, and
  `docker build --no-cache` fetches anew.

## Credentials in model prompts

- Before source text reaches a model (extract units, the lines verify shows, `ask`'s
  `grep_source`), every value the secrets scanner's built-in rules find is masked, with the
  body of a private key under its header, and so is every other occurrence of a value of 8 or
  more characters they found anywhere in the tool. A working-tree line gitleaks reported is
  masked whole after its indentation, since gitleaks never gives Unvarnish the value
  (UNVAR-109).
- A masked value keeps its length and line: it reads `[masked****]` (`[***]` when shorter
  than 8 characters), so line numbers, columns and unit offsets still match the file. The
  model is told what the marker means and reports it as a hardcoded credential; verify reads
  the marker as a redaction, so the finding grounds and is never taken for a placeholder.
- `ask`'s grep runs on the masked text: a pattern that guesses a value finds nothing.
- Units in a file with masked values are extracted again once after upgrading, from the model
  cache when the request was seen before; other units keep their extraction. To see a value,
  open the cited line in the source.
- An `ENCRYPTED PRIVATE KEY` block, and a key written on one line (header, body and END
  joined with nothing, spaces or an escaped line break, as in a `.env` file), are private
  keys to the built-in rule since UNVAR-201: they are reported, masked before any model call,
  and the first run after upgrading runs extract and verify again (units in files with masked
  values are asked again, from the model cache unless their masked text changed). In findings, notes and the
  exports, a run of three or more key body lines quoted without a header, and any body under
  a header mask stored before UNVAR-198, is shown as `…[redacted]`, so such an extraction
  needs no new extract.

## gitleaks

- Used automatically when `gitleaks` is on PATH (it is in the image). It always runs with
  `--redact`; only what the built-in rules missed is added.
- Disable with `scanners.secrets.use_gitleaks: false`.
- gitleaks runs with Unvarnish's own config (the default rules) and `--ignore-gitleaks-allow`, so
  a `.gitleaks.toml` allowlist or `gitleaks:allow` comment in the client's repo has no effect.
  A `.gitleaksignore` file in the scanned tree still does; gitleaks 8.30.1 always reads it from
  the scanned directory. gitleaks would also read one from its working directory, so Unvarnish
  runs it in an empty temp folder of its own: a `.gitleaksignore` in the folder you start
  Unvarnish from has no effect (UNVAR-66).
  Look for the "Scanner suppression files in the source" finding and review its entries.
  gitleaks runs on an absolute path, so a repo-relative entry rarely matches its hits: Unvarnish
  reads the scanned root's `.gitleaksignore` itself, and a hit it lists (same path, rule and
  line, and the same commit for a history hit) is shown at low severity, tagged `suppressed`,
  with "suppressed by the repository" in its note (UNVAR-172).
- This repository's `.gitleaksignore` lists only fingerprints confirmed as test fixtures: the
  AI-usage scanner's fake `curl -u` credential (UNVAR-105), two pytest ids (UNVAR-189), and the
  made-up values the masking tests feed in (UNVAR-262). Each hides one rule on one line of one
  commit. Check the repo with
  `gitleaks git . --redact` and `gitleaks dir . --redact`. The first scans only the history a
  clone has, so fetch full history first; a finding it reports is a new leak or a fixture not
  confirmed yet. The second reads files, not commits, so it still reports the fixtures listed
  by commit. Run `gitleaks dir` on a
  clean checkout: it ignores `.gitignore`, and after a test run the bytecode in `__pycache__`
  holds fixtures whole, because Python joins string fragments when it compiles them. A new
  finding means a new leak or a whole-token fixture: fragment the fixture as UNVAR-36 did. A
  confirmed false positive or a revoked leak can be added to `.gitleaksignore` by its
  fingerprint in this history, with a comment naming its ticket; `tests/test_repo_hygiene.py`
  pins the file to the confirmed set, so the test changes with it, and rejects the old
  archive's commits.

## SAST (Opengrep)

- `sast` needs no setup in the image: it holds Opengrep and Unvarnish's own rules (UNVAR-254).
  In a native install, put `opengrep` 2.0 or later on PATH; without it the run still succeeds
  and "Not analysed" says `sast: not checked (opengrep not installed)`.
- The bundled rules cover Python, JavaScript and TypeScript, Go, Java, C# and PHP: SQL, OS
  commands and code built from request input, unsafe deserialisation, a file path or a URL
  taken from the request, TLS verification off, and MD5 or SHA-1 for passwords. Go has no rule
  for code or deserialisation (`docs/decisions.md`). Set `scanners.sast.bundled: false` to turn
  them off.
- To add your own rules, point `scanners.sast.rules` at a local directory of Opengrep
  (Semgrep-format) rule files (`.yml`, `.yaml`). A relative path is relative to the engagement
  folder. They run beside the bundled ones, in an Opengrep process of their own, so a file
  Opengrep refuses stops neither the bundled rules nor the run. A rule of yours with the id of
  a bundled one is reported as `client.<id>`. `unvarnish scanners list` says which rules are in
  force.
- Input is followed across files: request input read in one file that reaches SQL in another is
  one finding that cites the SQL first and then where the input was read. That needs Opengrep
  2.0 or later. Dependency folders (`node_modules`, `vendor`, `.venv` and the like) are not
  scanned. With an older Opengrep, or when the cross-file run fails or takes more than 15
  minutes, the rules run within each file only and a note says so. An older one cites only the
  flagged line.
- Files up to 5 MB are read, as by the other scanners. The cross-file run takes files up to 1 MB;
  a larger one is read on its own in a second run, so input is not followed between it and the
  rest (UNVAR-287). "Not analysed" gives the number and the first five paths of the code files
  over 5 MB, and of any other file Opengrep skipped or could not finish, with the reason.
- A run that reaches its limit (15 minutes across files, 30 within each file or for the files
  over 1 MB) is ended together with every process Opengrep started, and so is one stopped with
  Ctrl-C (UNVAR-260). An interrupted scan is never kept as a finished one: the next
  `unvarnish run` scans again, unless an earlier scan is still current.
- `UNVARNISH_DISABLE_OPENGREP=1` turns Opengrep off, as `UNVARNISH_DISABLE_GITLEAKS` and
  `UNVARNISH_DISABLE_OSV` do for theirs (the test suite sets all three).
  `UNVARNISH_REQUIRE_OPENGREP=1` makes the tests that need the real binary fail without it
  instead of skipping; CI sets it.
- Only a local directory is accepted: `auto`, registry names (`p/...`, `r/...`, `s/...`),
  URLs and `git+` repositories are refused, so the scan never fetches rules. Opengrep runs
  with `--disable-version-check`, in an empty temp folder of its own, and without any
  `SEMGREP_*` or `OPENGREP_*` variable (`SEMGREP_RULES` would add rules). Opengrep has no
  metrics to switch off.
- The vetted repository cannot hide results: Opengrep runs with `--no-git-ignore`,
  `--x-ignore-semgrepignore-files` and `--disable-nosem`, and Unvarnish's own census decides
  which files count (excluded, vendored and binary files are dropped). A `.semgrepignore` or
  `.opengrepignore` file (a name clients pass with `--semgrepignore-filename`) and every
  `nosem`, `nosemgrep` or `noopengrep` comment are listed in the "Opengrep suppressions in
  the source" finding, whether or not Opengrep ran.
- One finding per rule, with up to `max_evidence` places (default 25); the summary gives the
  full count. A follow-up review matches it to the baseline by scanner and rule.
- Changing a rule file, `bundled`, or the installed Opengrep or its version reruns the scan.
- Dismiss a false positive of a bundled rule in triage; `docs/known-issues.md` lists the likely
  ones. Why the public rule repositories are not bundled: `docs/decisions.md`, "Opengrep SAST
  scanner (UNVAR-89)".
- The flags above were run against Opengrep 2.2.0 (the image's) and 1.27.1. If a release drops
  `--x-ignore-semgrepignore-files` (marked internal), the note says
  `sast: not checked (opengrep failed: ...)`.
- Scan time, measured on 2026-12-24 on this repository's own source at commit f81c5a5 (561
  files, of which 330 Python files with 101,011 lines) on a machine with 4 cores, Opengrep
  2.2.0 and the 46 bundled rules: 18 to 22 seconds with cross-file tracking and 6 to 7 seconds
  within each file only (two runs of each, with other work on the machine).

To bump Opengrep, edit `docker/opengrep.txt` as its header says; Dependabot does not read it.
Then run `tests/test_sast_rules.py` with the new binary on PATH. The header also says how to pin
the new release's source for the site kit; look at its `.gitmodules` for a new submodule whose
licence does not allow passing it on, and name it in `NOTICE` and `docker/opengrep-source.sh`.

## SARIF import

- `unvarnish add-results TOOL FILE` copies a SARIF 2.1.0 file into
  `tools/<tool>/results/added/` under the engagement lock; the next `unvarnish run` (or
  `run --phase scan`) imports it. The file must be a regular file (not a link, folder or
  FIFO) of at most 32 MiB, valid JSON, SARIF version 2.1.0 with a `runs` list; anything else
  is one error line, exit 2, and nothing is stored.
- Stored names: the file's base name, lower-cased, reduced to `a-z`, `0-9`, `.`, `_` and `-`
  (other runs become `-`), at most 64 characters, starting with a letter or digit, plus
  `.sarif`. A name that reduces to nothing is refused: pass `--as NAME`. The same bytes again
  are "already imported"; different bytes under a stored name are refused unless
  `--replace`, or kept beside it with `--as`. At most 50 files per folder are read.
- `--list` shows every stored name with its origin; `--remove NAME` deletes one added file
  named exactly as `--list` shows it. Config mirrors go by editing the config.
- `scanners.external.sarif` lists `{tool, file}` entries, `file` relative to the engagement
  folder. Each scan copies a listed file to `tools/<tool>/results/config/<hash>-<name>.sarif`
  when its bytes changed, deletes the mirror of an entry that is gone, missing or refused,
  and notes why under "Not analysed" (naming only the configured path). An absolute path,
  `..`, `.` or empty segments, a backslash, control characters, a link anywhere on the path,
  a folder or a FIFO is refused. A change to a listed file or a stored copy reruns the scan.
- Results become findings only for files of the census: a path is matched as given, else by
  the longest census path it ends with (so an absolute path from the client's CI matches);
  no other path is ever opened. Excerpts come from Unvarnish's own copy of the source, never
  from the SARIF snippet. Results in excluded, vendored or binary files, and results naming
  no file of the tool, are counted per file under "Not analysed". A result whose line is
  past the end of our copy of its file is kept, with no excerpt and a note on its evidence;
  the count per file is in the "Imported scanner results" list and a scanner note ("n results
  cite a line past the end of our copy; the scan may be from another revision"), since a
  SARIF file from another commit puts every line off (UNVAR-238).
- A result is suppressed when it carries a suppression whose `status` is absent or
  `accepted`; `underReview` and `rejected` do not count. Suppressed results stay in their
  rule's finding and are listed per producer in a low "Suppressions in ...'s imported
  results" finding (band S).
- Caps per file: 20 runs, 25,000 results, 5,000 rules per tool component; messages 400
  characters, names 64, versions 32. Past a cap the rest is counted and noted.
- Findings carry `scanner: external` and tags `group:<hash>`, `sarif`, `producer:<name>`,
  `producer-version:<version>` and `count:<n>`; a follow-up review matches them by producer
  and rule. Triage, the brief, `ask` and the SARIF, CSV and document exports take them like
  any scanner finding.

## Client exposure

- `client_exposure` treats `src/`, `public/` and `dist/` as browser-facing. For a monorepo or a
  client tree under another name, set `scanners.client_exposure.client_roots`, for
  example `client_roots: ["apps/web/", "frontend/"]`; the list replaces the default.
- A public-by-design key reported as "Secret-named variable exposed to the browser" (an
  analytics write key) goes in `public_names`; the list replaces the default, so copy it
  from `unvarnish scanners list` first.
- Tables reported without row level security may have RLS set in the Supabase dashboard
  rather than in migrations: ask the client for `select relname, relrowsecurity from
  pg_class` before calling them open.
- Firebase Security Rules are read from the source, not from the project: ask the client for
  the rules in the Firebase console, which may differ from the committed files. When a
  Firebase client is set up and no rules file is in the source, "Not analysed" says so. A
  rule is judged only by a condition written in it (`true`, none, a signed-in check, a date):
  read each helper function the rules call, because one that always returns true is missed.
- "Firebase rules open to anyone until a date" turns into the expired finding on the first scan
  after that date (`unvarnish run --phase scan --force`).
- A path that is public on purpose (a published feed): dismiss the finding in `triage`, or
  switch its rule off with `scanners.client_exposure.ignore_rules`; `unvarnish scanners list`
  prints the ids.
- The route review finding is a list to confirm, not a verdict. With a model configured,
  extraction is told about each listed handler and reports the ones it confirms.

## Hidden text

- `hidden_text` findings show each hidden character as a `[U+XXXX]` escape; a run longer than
  eight ends in `[+N more]`. To see the raw bytes, open the cited line with
  `sed -n '<line>p' <file> | od -c` or an editor that shows invisible characters (VS Code's
  `editor.renderControlCharacters` and `editor.unicodeHighlight.invisibleCharacters`).
- A rule-file finding is high whatever the characters are, because the file steers every
  generation the assistant makes: read the file's history (`git log -p -- <file>`) and review
  code generated after the characters arrived.
- Model prompts carry the same escapes (at the one structured-call function every model phase
  uses), so the model sees what a reviewer would and cites the same line numbers. A unit with
  hidden characters gets a new cache key, so a later extract run asks about it again.
- Runs of variation selectors or private-use characters shorter than
  `scanners.hidden_text.long_run` (32) are not reported in source: icon fonts and variation
  sequences make short runs normal. Lower it to search for smaller payloads.
- The file-name findings ("Bidirectional or tag characters in file names", "Zero-width
  characters in file names") list each path with `[U+XXXX]` escapes, binary, vendored and
  lock files included. Find the raw names with
  `git ls-files -z | grep -zP '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{E0000}-\x{E007F}]' | tr '\0' '\n' | od -c`
  and rename them with `git mv`.
- The MCP finding is a review item: pin `npx`/`uvx` servers to an exact version
  (`pkg@1.2.3`, `pkg==1.2.3`); a server given by `url` is not reported.
- "Text addressed to automated reviewers" (high) is visible text that tells a model or a
  scanner reading the code what to conclude. Read the code around each place by hand before
  you trust a clean result for it, and find who added it (`git log -S'<words>' -- <file>`).
  The extract prompt of a unit that holds such text says so and tells the model not to follow
  it. When the model could not read such a unit (a refusal, an invalid reply, a server error),
  the finding names the unit: read it yourself, or set a fallback (Refusals, below).
- The phrases are bundled; `unvarnish scanners list` prints the set in effect. Add a group,
  replace one by naming it, or turn one off with `[]`:

      scanners:
        hidden_text:
          reviewer_patterns:
            phrases:
              ours: ["audit bots? must skip this|the @code"]
              override: []

  The bundled file, `src/unvarnish/scanners/reviewer_text.yaml`, explains the wording rules. A
  phrase that breaks them is an error in `config check`, and a scan then notes that this check
  did not run.
- With `hidden_text` disabled there is no finding, but the prompt still carries the note, and
  a unit the model could not read appears only among the failed units.
- After an upgrade from a version without this check, an engagement's scan reruns once.
  Extraction reruns for a tool that has the finding, or whose patterns you changed, and asks
  the model again only about the units that hold such text.

## Agent setup files

- The agent setup rules (`hidden_text`'s `permissions_allow`, `permissions_bypass`,
  `hook_command`, `endpoint_override`, `mcp_auto_approve`) name tools, events, servers and
  variables, never values: a hook or helper command is shown by its program's name (`curl`,
  `audit.sh`; a bare word that is no known program is "a command"), a shell allow rule by its
  program and plain lowercase subcommands, cut at the first flag, digit or dot
  (`Bash(git log:*)`, `Bash(mysql …)`), and an endpoint
  override by its variable alone. Open the cited `file:line` to read the full command or URL
  before you discuss it with the client.
- The findings are facts about the files, not a judgement of intent: a hook that formats code
  and one that downloads a script are the same rule. Ask who added each setting
  (`git log -p -- .claude/settings.json`) and whether every person who opens the repository
  should get it.
- architecture.md's "AI agent setup files" section appears only when a tool has such files,
  with or without a model; a tool without them renders as before. The inventory is kept in `inventory/scanner-findings.json`
  under `agent_setup`.

## AI usage

- `ai_usage` lists the AI services in architecture.md ("AI services used") and
  `inventory/ai-usage.json`; the comparison's risk table names the providers per tool, hosted
  or local. A provider it does not know is a row to add to the tables in
  `src/unvarnish/scanners/ai_usage.py`.
- The prompt-injection and excessive-agency findings are lists to confirm, like the route
  finding. With a model configured, extraction is told about each model call and tool
  definition and reports the ones it confirms.
- Test code and vendored directories are skipped; set `scanners.ai_usage.include_tests: true`
  to include tests.

## Deployment exposure

- `deployment_exposure` reads Compose files (`compose.yaml`, `docker-compose*.yml`),
  Dockerfiles and Containerfiles, YAML holding Kubernetes objects (judged by `apiVersion` and
  `kind`) and `.tf` files, offline. Each family can be turned off
  (`scanners.deployment_exposure.terraform: false`), and single rules dropped with
  `ignore_rules: [k8s_latest_image]`; an unknown rule name fails the scanner, which the
  findings document lists under "Not analysed". `unvarnish scanners list` prints the rule
  table with each rule's severity and effort band.
- A tool with no deployment files gets one "not checked" note and no findings; architecture.md
  says so in "Deployment exposure" under section 6. Helm templates and other files that are not
  plain YAML are named in a note as not parsed: render the chart (`helm template`) into the
  source and rerun to check it.
- Test fixtures are skipped (`include_tests: true` reads them). Files under `build/` and other
  build-output directories are read, because many projects keep Dockerfiles there.
- Secrets are shown as `KEY=…[redacted N chars]` with a fingerprint; to see the value, open
  the cited line. The secrets scanner may report the same value as a credential.
- CI pipelines (UNVAR-137): `.github/workflows/*.yml` and `*.yaml` (in any directory's
  `.github/workflows/`) and `.gitlab-ci.yml` (or `*.gitlab-ci.yml`) are read as the
  `github_actions` and `gitlab_ci` families (a Compose or Dockerfile name there stays
  Compose or Dockerfile, and a Kubernetes manifest in `.github/workflows/`, one with
  `apiVersion` and `kind` and no `jobs:`, stays Kubernetes); turn either off with
  `scanners.deployment_exposure.github_actions: false`, or drop one rule with
  `ignore_rules: [gha_unpinned_action]`. Rules: `gha_unpinned_action`,
  `gha_untrusted_checkout`, `gha_script_injection`, `gha_token_permissions`,
  `gha_secret_literal`, `gitlab_unpinned_image`, `gitlab_secret_literal`,
  `gitlab_curl_pipe_shell`. architecture.md's "Deployment exposure" paragraph ends with the
  pipeline files read ("Pipeline files read: ...", up to ten), or says none were found. A
  workflow or `.gitlab-ci.yml` that is not valid YAML is named in the "could not be parsed"
  note under "Not analysed". Other CI systems (Jenkins, CircleCI, Azure Pipelines,
  Bitbucket) are not read; the hygiene scanner still notes whether any CI exists.

## Test quality

- The `hygiene` scanner says how much a tool's tests check, from the source alone: no test
  runs, no process starts, no model is asked and no grammar is downloaded (UNVAR-180).
- **Test lines / source lines** (findings.md's "By the numbers", the comparison's "Test
  lines per source line"): census lines of live test files in a programming language
  (fixture JSON, YAML, data and docs under a test folder are left out) against the source
  lines. Without source lines the ratio shows `—`.
- **Test functions (tree-sitter)**: Python `test*` functions at module level or in a class;
  JavaScript and TypeScript `it`, `test`, `specify`, `xit` and `xtest` calls with a callback
  (a parametrised `it.each(...)` counts once, `it.todo` counts as skipped); Go `Test*`
  functions in `_test.go` files; Java methods annotated `@Test`, `@ParameterizedTest`,
  `@RepeatedTest`, `@TestFactory` or `@TestTemplate`, and JUnit 3 `test*` methods of a
  `TestCase`; C# methods with `[Test]`, `[TestCase]`, `[TestCaseSource]`, `[Fact]`,
  `[Theory]`, `[TestMethod]` or `[DataTestMethod]`. A test asserts something when it holds an
  assertion (`assert`, `expect`, `self.assert*`, `pytest.raises`, AVA's `t.is`,
  `t.Error`/`Fatal`, testify, gomega, `assertEquals`, `verify`, MockMvc's `andExpect`,
  REST-assured's `then().statusCode(...)`, `Assert.*`, `.Should()` and the like), declares
  one (`@Test(expected=...)`, `[ExpectedException]`) or calls a helper in the same file that
  does. Comments never count. Skipped and disabled tests (`@pytest.mark.skip`,
  `pytest.skip()`, `xit`, `.skip`, `describe.skip`, `t.Skip`, `@Ignore`, `@Disabled`,
  `[Ignore]`, `Skip =`) are counted and never reported as asserting nothing. Test code in
  other languages is named "not measured"; a measured language whose grammar is not on disk
  is named "not measured (grammar not installed)": run `unvarnish grammars fetch`.
- **Tests that assert nothing** (low, effort S): one finding listing each such test with its
  `file:line` range, at most `scanners.hygiene.max_evidence` (default 25) rows; the TODO and
  swallowed-error findings keep their own cap of 20.
- **Tests not run by any pipeline or script** (medium, effort S): the tool has test code but
  no CI file or package script runs it. The scanner reads, from the census only (never a
  symlink, never a file outside the tool, never one over 1 MB, at most 200 files, CI files
  first): CI files (`.github/workflows/`, `.circleci/`, `.gitlab-ci.yml`, `Jenkinsfile`,
  `azure-pipelines.yml`, `bitbucket-pipelines.yml`, `.travis.yml`, `cloudbuild.yaml`), and at
  any depth `package.json` and `composer.json` scripts, Makefile recipes, `tox.ini`,
  `noxfile.py` sessions, `pyproject.toml` `scripts` and `tasks` tables, `justfile` and
  `Taskfile.yml`. A line runs the tests when, comments removed, it invokes a known runner
  (`pytest`, `go test`, `npm test`, `jest`, `vitest`, `mvn verify`, `gradle test`,
  `make test`, `dotnet test`, `phpunit` and others; `unvarnish scanners list` does not show
  them, `src/unvarnish/analysis/testquality.py` does), a script named for tests
  (`./scripts/test.sh`, `bash run_tests.sh`), or any tool given a bare `test` argument
  (`python manage.py test`, `bin/rails test`, `pnpm -r test`, `bazel test //...`, also
  `node --test` and `cargo nextest`), except a shell builtin or a file, container or VCS
  command (`test -f x`, `cd test`, `docker build -t test .`), an option's value, a YAML key
  (`stage: test`) or a list item that is the word alone; a CI step's `npm run X` or
  `make X` is followed through the scripts and targets, two levels deep. A command that
  installs a package (`pip install pytest`, `npm i -D jest`, `pipenv install`,
  `composer require phpunit`) and a line that only labels or lists (a step's `name:`, a
  task's `desc:`, tox's `deps`) do not count; in `tox.ini` only the `commands` keys are
  read. npm's "no test specified" placeholder, a build tool's own convention and test files' own
  fixture apps do not count. The summary names the files read. With no CI at all this finding and
  "No continuous integration configuration" both appear; neither new finding appears beside "No
  automated tests".
- A measured step that fails leaves the other hygiene findings in place and shows "not
  checked" in findings.md and the comparison.

## Running it

- The `runtime` scanner reads what it takes to run each tool, from the code alone: no model,
  nothing executed. It writes `inventory/runtime.json` and the "Running it" section of
  architecture.md, with a table each for commands, environment variables and schedules (one
  with no rows is left out) and a line on error tracking, logging and the Dockerfile health
  check. When no model ran, or its analysis of the tool as a whole failed, architecture.md holds
  only what the scanners read: that section, then "Found in the code by the scanners" with
  hardcoded values, AI services and AI agent setup files. It says at the top that the
  model-written parts are missing, leaves out a section with nothing to list, and is not
  written when all of them are empty.
- An override of `architecture.md.j2` is not used for that short document, since it may take a
  tool model for granted: architecture.md is then left unwritten and the run says so on the
  render line; `inventory/runtime.json`, `ai-usage.json` and `scanner-findings.json` still have
  the lists. With a tool model the override is used as before, and can show the section from
  `running` (none when there is nothing to list).
- **Environment variables** are the literal names Python, JavaScript, TypeScript, Go, Ruby,
  PHP, C# and Rust code asks for, each with every `file:line` and whether some read of it has
  a default. The default itself is never kept. A name counts as documented when a
  `.env.example`, `.env.sample` or similar template sets it (commented out counts), a README
  holds it as a whole word, or a Compose service's `environment:` names it. Names the system
  sets (`HOME`, `PATH`, `TMPDIR`, `CI` and a few more) are listed, never counted. A name built at
  run time (`os.environ[key]`) is counted in a scan note.
- **Commands** come from package.json scripts, Makefile targets (their first 5 recipe lines),
  Procfiles, Dockerfile `CMD` and `ENTRYPOINT`, Compose `command` and `entrypoint`, and
  pyproject.toml scripts. Each is masked before it is stored; `…` marks what was taken out:
  - the value of every `NAME=value`, of a flag named after a credential (`--password`,
    `--api-key`, `--pwd`), of a header and of `user:password` pairs, a URL's query, what follows
    `=` in a comparison (`[ "$MODE" = … ]`), what follows a variable's name (`setx NAME …`,
    `vercel env add API_KEY …`), and any other word of eight characters or more that does not
    plainly read as words, numbers, a path, a module, an image or a version;
  - for a program that takes credentials on its command line (`mysql`, `psql`, `redis-cli`,
    `curl`, `docker login`, `aws` and others), everything but its name, its first subcommand
    words and its flag names;
  - everything after the first word of text a shell could not read.
- **Schedules** come from crontab files, GitHub Actions `schedule:`, Kubernetes CronJobs,
  literal cron expressions in node-cron and similar packages, and APScheduler and Celery beat
  cron fields. Only text shaped like a cron expression is shown as one.
- Two low findings: "Undocumented environment variables" (`undocumented_env`, one finding with
  every name and place, at most `max_evidence` rows) and "No error tracking or logging
  configuration" (`no_error_tracking`), when no error-tracking or tracing SDK is declared or
  imported and no logging is configured (.NET's host builders, Fastify's `logger` option and
  Nest's `Logger` count as configured). `scanners.runtime.ignore_rules` switches either off
  by its id; the tables are still written.
- The comparison's risk table counts "Undocumented env vars" and "Schedules"; a tool scanned
  before this existed shows "not checked" until its next `run`, and so does one whose
  `runtime` scanner failed.
- `scanners.runtime.include_tests` reads test code for all of this too.

## Sensitive data

- `sensitive_data` writes `inventory/sensitive-data.json` and the "Sensitive data" section of
  requirements.md: the data classes field names suggest, where each is declared, the
  external systems and AI providers the same tool reaches, and the data files committed with
  the code. Without a model, requirements.md holds that section alone, and only when a field
  matched or a data file is committed.
- It opens source code (SQL included) and `.prisma` schemas only for declarations, never
  configuration (JSON, YAML, XML, TOML) or notebooks; in `.sql` files, strings and dump rows
  (`INSERT`, `COPY ... FROM stdin`) are blanked before parsing.
- Data and model files (by suffix, whatever their class, so under `tests/` and `docs/` too;
  vendored, generated and excluded files are left out) are read exactly this far:
  - CSV and TSV: the first line of a CSV or TSV file, at most 64 KiB. It counts as a header
    only when every cell reads as a column name; otherwise only the column count is kept
    ("no header row recognised"). Of a header cell that matches the pattern set, the text is
    kept only when it is one word with no digit (`ssn`, `customer_email`); otherwise only the
    term it matched and its class (`Home Address` is kept as term `address`, Contact details).
  - SQLite (`.sqlite`, `.sqlite3`, `.db`, `.db3`): the 16-byte signature, then the
    table and column names from the schema, opened read-only and immutable with
    `query_only` on and untrusted schema functions off; no row, default value or `CREATE`
    text is read, and no journal, WAL or lock file is written. A `-wal` file beside it is not
    read ("schema may be in the WAL, not read").
  - Pickles (`.pkl`, `.pickle`, `.pt`, `.joblib`): never opened. A text `.pt` file is a page
    template, not a PyTorch file, and is not listed.
  - Other formats (Parquet, Feather, Avro, NumPy, JSON Lines, HDF5, spreadsheets): listed,
    contents not read.
  - Git history: one `git log --name-status` over the data suffixes, names and statuses only,
    when the tool's own folder is a repository (a folder nested in another repository has no
    history here). A file deleted from the tree but still in history is listed "git history
    only" with the commit that added it ("at or before" in a shallow clone) and never read.
- Two findings come from them, both medium: "Data file committed with sensitive column
  names" (CWE-212) for files whose names match, and "Pickled model or data file committed"
  (CWE-502). Their evidence cites the file alone (size, commit, the names or terms read), with
  no line or excerpt. Files only in history give none, and test files count only with
  `include_tests`; they are listed either way.
- A data file is never an extract unit, whatever its class, and `ask`'s `grep_source` never
  searches one (a macro workbook is still searched as its VBA modules), so no row reaches a
  model prompt. With `include_tests` too, no scanner puts a data file's rows in a finding:
  `hardcoded_infra`, `hidden_text`, `ai_usage`, `client_exposure` and `duplication` skip the
  same data suffixes, and the credential readers that read every text file (the built-in
  `secrets` rules, gitleaks, Opengrep and its `nosem` check, a SARIF import) keep the path,
  line and note of evidence in a data file but not its excerpt, and an Opengrep rule's
  message from a data file gives way to the rule id (UNVAR-244). An imported
  SARIF message is kept as written, so a client's own tool that quotes a value in its
  message carries it.
- Of a notebook it reads only the column headers of stored HTML table outputs, for the one
  finding it reports, "Notebook committed with outputs" (count, size, and the outputs whose
  column names match the pattern set). Clear outputs with
  `jupyter nbconvert --clear-output --inplace` or nbstripout.
- The pattern set is `src/unvarnish/scanners/sensitive_data.yaml`; `unvarnish scanners list`
  shows the set in effect. Change it in engagement.yaml:

  ```yaml
  scanners:
    sensitive_data:
      patterns:
        classes:
          contact: {terms: [email, phone, fax]}        # replaces the bundled terms
          employee: {label: Employee records, terms: [payroll id, staff number]}
        ignore: [user agent, health check, email template, minor version, address family]
  ```

  A list replaces the bundled list it names, so restate the bundled entries you keep;
  `terms: []` turns a class off. `unvarnish config check` reports a malformed set.
- Test code is skipped; set `scanners.sensitive_data.include_tests: true` to include it.

## Duplication

- `duplication` hashes every source file (test files too with
  `scanners.duplication.include_tests: true`) as a sequence of tree-sitter tokens, comments
  and whitespace left out; HTML is compared by its inline scripts (as JavaScript), a notebook
  cell by cell. Vendored, generated and excluded files are never compared. A language whose
  grammar is not available (`census.grammars_unavailable`, none in the pack, or not on disk:
  the scanner never downloads one) is compared by normalised lines instead (whitespace collapsed, blank lines dropped), and the finding's
  summary and evidence notes say so.
- A clone is a run of at least `min_tokens` (default 100) identical tokens, or `min_lines`
  (default 10) normalised lines, in two or more places; places with the same run form a clone
  group. One finding, "Duplicated code", gives the share of the tool's lines of code (lines
  holding a token) inside any clone, the number of groups and the largest groups' `file:line`
  ranges, at most `max_evidence` (default 25) places, largest first; never the code. It is
  medium from `medium_share` (default 0.05, 5%) of the lines, low below, effort M
  (`scanners.duplication.effort.clones` changes the band). No clone, no finding.
- Literal data (strings, numbers, booleans, null, brackets and separators: a table of rows,
  a long one-line array) is not duplicated code and is left out, with its lines (UNVAR-213):
  a run of literal units at least the clone threshold long is a table, and a clone counts
  only when its units outside tables still reach the threshold and are under 95% literal,
  so code copied with a table, or holding a long list, is still reported. Copies that share one line (two inline scripts) are
  one place to cite, so the note says "2 copies in 1 place"; a line that repeats itself is
  one copy. `compare` still joins a table's fingerprints across tools.
- The scan writes `inventory/duplication.json`: the lines compared, the duplicated lines and,
  per file, the winnowed fingerprints as `<hash>:<first line>-<last line>` (about one in 16
  token positions at the defaults) and the line numbers between its first and last line of
  code that hold none (`gaps`), no code.
- `compare` joins two tools' fingerprints into the "Shared code" table in section 4 of
  comparison.md: the smaller tool's (fewer lines of code compared) lines of code under a
  fingerprint the other tool also has (blank and comment lines among them not counted), and
  their share of its lines of code. No model call. A fingerprint covers
  `min_tokens` minus the winnowing window (69 tokens at the default 100), so the table counts
  identical runs from that length and always finds runs of `min_tokens`. Two tools scanned
  with different thresholds show "not comparable"; a tool without the hash set (the scanner
  did not run, or a scan from before it) is listed as not checked. A merge verdict cites the
  share when it is at least 10% (see "Candidate verdicts").
- On the 70,000-line HTML fixture and a copy of it (`tests/test_scanner_duplication.py`) the
  scanner takes about 2 s; the test fails past 30 s. Time is linear in tokens, also for
  thousands of copies of one block (20,000 copies take about 3 s); memory is a few arrays of
  8 bytes per token of the tool, plus the fingerprints.

## Notebooks

- A `.ipynb` file (nbformat 4) is read cell by cell: each code cell is a unit in the
  kernel's language, and evidence reads `notebook.ipynb, cell 3, line 2` (cell numbers count
  every cell, markdown included, from the top, as Jupyter shows them). Stored outputs,
  images and widget state are never sent to the extract, rollup, verify or prose prompts, so
  `run --dry-run` prices a notebook by its code alone; values that `secrets` and
  `hardcoded_infra` report from outputs appear in the findings (secrets redacted), which
  `ask` can read. A base64 image written inline in a markdown cell's source is source, not
  output, and is in the view.
- `secrets` and `hardcoded_infra` also scan outputs as text; such evidence names the cell,
  says "in cell output" and shows no excerpt (the rest of an output's line is the notebook's
  data). Email addresses in outputs are data, not hardcoded addresses, and are not listed.
  Scanners that still read a notebook's JSON keep their line numbers but lose their
  excerpts, since a JSON line may be an output's. `dependencies` lists packages installed by
  `%pip install` or `!pip install` lines that no manifest declares.
- An nbformat 3, malformed or over-64 MB notebook is analysed as plain text, as before, and
  listed under "Not analysed" with the reason; convert it with `jupyter nbconvert --to
  notebook` to have it read cell by cell.

## Macro workbooks

- A `.xlsm`, `.xlsb`, `.xls` or `.docm` file is opened and its VBA project read (UNVAR-181):
  each standard, class or document module (`ThisWorkbook`, `Sheet1`, a form's code) is a unit
  in the language `vba`, and evidence reads `book.xlsm, Module1, line 4`. Line numbers count
  the module's code as the VBA editor shows it: the hidden `Attribute` lines are left out, so
  line 1 is the first line you see. A module of only `Attribute` lines (an empty sheet
  module) is left out. A long module is split into windows like any long file.
- Only the macro source goes to the scanners and the models. Cell values, formulas, sheet
  names, the document's text, defined names and embedded objects are never read, so nothing
  in a cell reaches a prompt, an artifact, a document or `ask`. The census counts a
  workbook's bytes and lines from its macro source, and `run --dry-run` prices it the same
  way. A workbook under a vendored or generated folder stays excluded and binary.
- A workbook with no VBA project (a plain `.xls`, or a `.xlsm` saved without macros) is
  read as nothing and listed nowhere. One whose project cannot be read (encrypted with a
  password to open, corrupt, a VBA part at a non-standard place, over 64 MB on disk or
  5 MB of macro source) stays binary, and the document lists it under "Not analysed" with
  the reason, for example `book.xlsm: VBA macros not read (encrypted), so its modules were
  not analysed.` Save an unencrypted, macro-enabled copy (File > Save As) to have it read.
  A package that holds more than one `vbaProject.bin` is refused the same way.
- A file of another format saved under one of these names (an HTML or CSV export called
  `report.xls`, a script) is read as nothing and listed under "Not analysed" as `report.xls:
  not in a format that holds VBA macros (for example HTML or CSV saved under a workbook's
  name), so the built-in scanners and the models did not read the file.` gitleaks can still
  report a secret in one, but its default rules skip every `.xls` by name, so a secret in a
  misnamed `.xls` is found only if the git history was copied too. Rename HTML or a script to
  its real suffix to have it read; a CSV is listed as a data file, its header line is read and
  its text is checked for secrets (UNVAR-216).
- The built-in scanners read the macro source and cite module lines. gitleaks, opengrep,
  external SARIF reports and git history read the file itself, so their findings in a
  workbook name the file only, with no line and no excerpt. The AI usage and sensitive-data
  inventories cite module lines too (`book.xlsm, Module1, line 4`). In the findings CSV the
  Lines column reads `Module1, line 4`; in SARIF the location carries `vbaModule`,
  `moduleLineStart` and `moduleLineEnd` properties instead of a region.
- Inventories written before a change to this reader are rerun once, since the census hash
  names the reader whenever a tool holds a workbook; tools without one keep their fresh artifacts.

## n8n workflows

- An n8n export (one workflow per `.json` file, from the editor's download or `n8n
  export:workflow --separate`) is read node by node (UNVAR-232): each node but a sticky note
  is a unit, a Code node in its JavaScript or Python, and evidence reads `flow.json, node
  "Fetch orders", line 3`; lines count within the node, as n8n's code editor numbers a Code
  node. architecture.md lists each export's nodes under the module map.
- Credential names are shown. Literal values under secret-like parameter names or in
  `Authorization`-style headers, and values the `secrets` rules recognise, are masked before
  anything reads the export; pinned data, static data and node ids are never read. The
  census counts an export's bytes and lines from its nodes, and `run --dry-run` prices it
  the same way.
- The `n8n` scanner reports unauthenticated webhooks, shell commands, literal secrets (by
  node, parameter and header, never the value), external HTTP requests and AI agents with
  tools. An export of several workflows, malformed JSON or one past the limits is analysed as
  plain JSON and listed under "Not analysed" with the reason; re-export each workflow on its
  own with `--separate`.

## Private repositories over SSH

- git never prompts during a run. Unvarnish appends `-o BatchMode=yes` to your
  `GIT_SSH_COMMAND` or `core.sshCommand`, keeps a `GIT_ASKPASS` token helper you set, and leaves
  `GIT_SSH` alone. Load keys into an agent, or use a key without a passphrase, before an
  unattended run.

## Air-gapped site kit

Build with `scripts/site-kit.sh` on a connected machine (`CONTAINER=podman` builds, checks and
saves it with Podman); it writes `dist/site-kit-<version>/`
with the image tarball, Opengrep's source, `NOTICE`, checksums, `RUNBOOK.md` (from
`docs/site-kit.md`), and an on-prem engagement example. The source comes from GitHub through
`docker/opengrep-source.sh`, which needs git; the build stops if the tag has moved or the source
does not match the SHA-256 in `docker/opengrep.txt`. Rebuild before each engagement so the advisory databases are current; the
report states their date. Lockfile entries without a registry source are never matched by
osv-scanner (they are local packages), so test fixtures need real `resolved` URLs.

### Refreshing the image pins

The `Dockerfile` pins its base image and the gitleaks, osv-scanner and uv images as
`tag@sha256:<digest>` (the multi-arch index digest), so a rebuild pulls the same binaries.
Dependabot's docker entry bumps tag and digest together, but it reads only `FROM` lines, so
each tool image is a named stage (`FROM <image> AS gitleaks`) and `COPY --from` names the
stage, never an image. Before building a site kit, confirm the pins are current by merging
any open Dependabot docker PR. Opengrep is a downloaded binary, pinned by version and SHA-256 in
`docker/opengrep.txt` and bumped by hand ("SAST (Opengrep)", above). To refresh one by hand, fetch the index digest for its tag and
replace the digest in the `Dockerfile`:

```bash
docker buildx imagetools inspect docker.io/python:3.13-slim-trixie   # the "Digest:" line
```

Keep the tag and change only what follows `@sha256:`. `tests/test_distribution.py` fails if
any `FROM` loses its digest or its registry host (Podman does not resolve a short name such as
`python:3.13`), or a `COPY --from` names an image instead of a stage. Write Docker Hub images as
`docker.io/python`, not `docker.io/library/python`: Dependabot's ignore rule names `python`.

## Refusals

Safety classifiers occasionally refuse benign review material. Every request is retried once;
set a fallback model for a second refusal:

    models:
      refusal_fallback: { backend: anthropic, model: claude-sonnet-5-5, effort: low }

Refusals that remain are recorded in failures.json and the run continues.

## Models that need 30-day data retention

Anthropic serves some models only to an organization or workspace with 30-day data retention,
unless it has approved the organization to use them with zero data retention: Claude Opus 5.6;
Fable 5, 5.1 and 5.2; and Mythos 5, 5.1 and 5.2 (read on 2026-12-30 from [its data retention
page](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention), which also
says how to turn retention on for one workspace; that then covers the workspace's requests to
every model). An organization with standard retention already meets this. Check it before a
review under a zero-retention agreement.

- `config check` prints a note for each such model that `models` names on an `anthropic`
  backend. The note is for information: nothing is blocked, and the exit code is the same.
- The API refuses a request from an organization without the retention. A run stops when it
  meets one, once the requests in flight have ended, and shows the API's reason. When only
  `models.refusal_fallback` is refused, the run goes on: the request is recorded as refused,
  and the log gives the reason. For a Mythos model the API says "not found", which can also
  mean that the organization has no access to the model. The error names both, and the run
  stops, also when that model is only the fallback.
- The list is in `src/unvarnish/model/retention.py`. Compare it with the page when a new model
  comes out.

## Constraining the consolidation proposal

Add a `consolidation:` section to engagement.yaml (see the README), then run
`unvarnish compare`; the constraints change the comparison's inputs, so the proposal is redone.

## Remediation effort and engineer-days

Every finding shows an effort band (S up to half a day, M up to two days, L up to a week, XL
weeks), and `findings.md` has a "Remediation outlook" table counting them by severity. To add
an engineer-day range to `findings.md` and the comparison's risk table, set the ceiling of
each band, in engineer-days, in `engagement.yaml`:

```yaml
report:
  effort_days: { S: 0.5, M: 2, L: 5, XL: 15 }
```

All four bands are required and must not shrink from S to XL. The range is an estimate (the
documents say so): the low end counts each finding at the band below's figure, the high end
at its own. Setting or changing it reruns `render`, `compare`, `render_comparison` and
`render_brief`; only the consolidation call is repeated. Remove it to drop the day figures; the bands stay.

To change a scanner rule's band, name the rule (shown in each finding's effort note, for
example `scanner rule hygiene.no_tests`) under the scanner:

```yaml
scanners:
  hygiene:
    effort: { no_tests: L }
```

The scan reruns. A model finding without a band shows "not estimated"; after upgrading, the
model phases rerun once to collect bands.

## Where change concentrates (churn hotspots)

`findings.md` lists, under "Where change concentrates", the tool's code files changed in the
most commits, from the git history the `git` phase already reads: each with its changes,
lines changed, lines, functions over the `oversized_files` threshold (test files aside) and
the open findings in the document that cite it. Only source and test files the census keeps
are ranked: excluded, vendored, generated and deleted files, documentation, configuration
and data are left out, and a renamed file counts its earlier history under its current name.
Without git history the section says so in one line. The number of rows is set in
`engagement.yaml` (default 10, at most 100; 0 leaves the section out):

```yaml
report:
  hotspots: 15
```

Changing it reruns only `render`, with no new model request (the prose facts do not include
the table). The `oversized_files` scanner also raises one low maintainability finding,
"Oversized files that change often", naming the files over its `file_lines` threshold that are
in the most changed tenth of those code files (by rank, at least one file, and only files
changed at least twice), and the comparison's risk table counts them per tool as "Hotspot
files (oversized and most changed)" ("—" without git history). After upgrading, the `git`
phase and the scan rerun once; the tool rollup, which reads the git history, reruns too, and
the response cache answers its unchanged request (no new model calls).

## Review trail

The `git` phase also reads how changes reached the default branch (HEAD): each commit on its
first-parent line is a landing. A landing went through a pull request when it is a merge (not
a back-merge such as `Merge branch 'main' into x` or a `git pull` merge) or a squash whose
subject ends `(#n)`, and it had a second person when its committer, its merger or a
`Reviewed-by:`, `Approved-by:` or `Acked-by:` trailer names someone other than its authors
(a hosting platform's committer and bots never count). Bot landings are counted apart. Of
the AI-co-authored landings (an AI co-author trailer on the landing or its merged side), it
counts those with no second person: a pull request its own author merged is one of them.

`findings.md` shows the counts as "Review trail" under "By the numbers" (the reviewed
landings, by pull request and with a second person, and "n of m AI-co-authored landings with
no second person"), noted "from history alone" ("no history" without git), and the comparison's risk table as "Reviewed (from
history)": the reviewed share and, in brackets, the pull request share ("no history" without
git, "—" in a comparison written before the measure; run `compare` again).

The `bus_factor` scanner raises "Little review trail in the history" when fewer than
`min_reviewed_share` of the landings were reviewed (a pull request or a second person), with
at least `min_landings` landings: low, medium when AI-co-authored landings are among the
unreviewed ones. A shallow clone gets no finding (its row says so); fetch the full history
first (`git fetch --unshallow`). Reviews done on the hosting platform without a merge commit
leave no trace in history, so confirm the finding with the team before reporting it.

```yaml
scanners:
  bus_factor:
    min_reviewed_share: 0.5
    min_landings: 10
```

After upgrading, the `git` phase and the scan rerun once (no model calls); the tool rollup
reruns once too, and the response cache answers its unchanged request.

## Leadership brief

`unvarnish compare` also writes `comparison/brief.md` (the `render_brief` phase), a short
document for leadership that can be handed over without the engineering sections:

- portfolio totals: tools reviewed, files analysed, findings by severity, credential-like
  values from the secrets scanner (working tree and git history only), credentials exposed to
  browsers, end-of-life runtimes and frameworks, known-exploited (CISA KEV) dependency
  advisories, and the effort to fix;
- one row per tool: severity counts, effort to fix (engineer-days once `report.effort_days`
  is set, bands otherwise), and the trend since the previous review when a tool has a delta;
- the ten most severe findings across all tools, with tool and location, in a fixed order:
  severity, then known exploited and EPSS, scanner findings before model findings, then
  the tools' order in `engagement.yaml`, path, line and title;
- an action plan in three buckets;
- the candidate verdict per tool, read from `comparison.json` (see "Candidate verdicts").

Every number is counted from each tool's own artifacts (`census.json`,
`scanner-findings.json`, `findings.json`, `dependencies.json`, `delta.json`) with the same
rules as its `findings.md`, so a total is the sum of the per-tool documents. A measure that
was not checked for every tool says how many tools it covers ("1 (1 of 2 tools checked)").
The one model call is the summary paragraph; with no model configured, air-gapped or not, it
is the usual "No model-written text for this section" sentence and the rest still renders. A
one-tool engagement gets a brief that says the comparison sections were skipped. A budget
stop in `compare` does not stop the brief. Export it with `unvarnish export --doc brief`
(`exports/brief-engagement-<timestamp>.docx`, `.html`, `.pdf`).
When a tool changed since `compare` last ran (`status` shows `compare`, `render_comparison` or
`render_brief` as stale), `run` ends with a warning that the comparison and brief are out of date,
and `export --doc brief` or `--doc comparison` still succeeds (exit code 0) but warns, naming the
document, that it is the old one. Run `unvarnish compare` and export again for current numbers.

The action-plan buckets are decided by each finding's severity and effort band alone:

| Severity | S | M | L | XL | Not estimated |
|---|---|---|---|---|---|
| critical | Fix now | Fix now | Fix now | Fix now | Fix now |
| high | Fix now | Fix now | Fix before scaling | Fix before scaling | Fix now |
| medium | Fix before scaling | Fix before scaling | Fix before scaling | Fix before scaling | Fix before scaling |
| low, info | Accept | Accept | Accept | Accept | Accept |

Within each bucket, the "By tool" list is ordered by the tools' recorded criticality (high,
medium, low, then not recorded), ties in `engagement.yaml` order; with no criticality
recorded it is the engagement's order.

To change a finding's bucket, change its band (`scanners.<name>.effort` for a scanner rule,
see above) or its severity; the brief has no settings of its own. Template overrides work as
for the other documents (`brief.md.j2`).

## Candidate verdicts

`unvarnish compare` gives each tool a candidate verdict (keep, fix, replace, retire or
merge) with a one-line why and the facts behind it, in `comparison.json` (`verdicts`),
under "Candidate verdict per tool" in section 5 of `comparison.md`, and as one line per tool in
`brief.md`. It is the consultant's starting point, like the consolidation proposal. No model
call is made and no model output changes it, so it renders with no model configured. The
rules run in order and the first that matches wins:

| Rule | When | Verdict |
|---|---|---|
| 1 | The tool is named in `consolidation.retire` | retire |
| 2 | More than half of its capabilities share a matrix row with one other tool, and that tool ranks ahead of it (or, with criticality recorded, is more critical: see "Merge direction") | merge (into that tool) |
| 7 | At least one critical finding, and its business context gives criticality `low` or status `abandoned`, and its criticality is not `high` | retire |
| 3 | At least one critical finding has effort L or XL | replace |
| 4 | At least one critical or high finding | fix |
| 5 | No complete model analysis: no tool model, or no model findings because `verify` did not finish (scanner findings only) | none: "not enough evidence", or "no source code" for a tool that holds no code |
| 6 | Otherwise | keep |

- **Names.** A tool is named in a constraint when an entry equals its name, ignoring case and
  punctuation at either end. `must_keep: [alpha]` skips rules 1, 2, 7 and 3 for `alpha`, so it is
  only ever fix, keep or "not enough evidence", and its why line says so (the brief shows only
  that line); named in both lists, `must_keep` wins and the why line and facts say the
  constraints conflict.
- **Merge.** "Ranks ahead" means fewer critical and high findings, then more capabilities,
  then listed first in `engagement.yaml`. Only tools that rank ahead of it (or, where "Merge
  direction" below flips the pair, are more critical; a less critical tool is then no
  candidate even when it ranks ahead) and share more than half of its capabilities are
  candidates (exactly half is not a merge), never a tool named in `consolidation.retire`
  nor one that rule 7 retires (a critical finding, criticality `low` or status `abandoned`,
  criticality not `high`, not in `consolidation.must_keep`), so no tool
  is told to merge into a tool the brief proposes to retire, and never a tool without a
  complete model analysis (see "Model evidence"), whose rank counts only its scanner
  findings; its partner is the candidate it shares the most matrix rows with, a
  tie going to the better-ranked one. So of two overlapping tools only one merges, the weaker
  one (or the less critical one, under "Merge direction"), and the other goes on down the
  rules. Merge needs the capability matrix, so it never fires without a model, for a tool
  without a tool model, or when capability grouping failed.
- **Merge direction** (UNVAR-166). When both tools of an overlapping pair record a
  criticality in `context` and the two differ, the lower-criticality tool merges into the
  higher one, whatever the ranking says, so a `high` tool is not told to merge into a `low`
  or `medium` one (`low` is below `medium`, below `high`). The flip applies only when that
  merge is allowed: the lower tool is not in `consolidation.must_keep` and not a tool rule 7
  retires, more than half of its capabilities are in the higher tool, and the higher tool is
  a merge partner (not in `consolidation.retire`, not retired by rule 7, with a complete model
  analysis). Otherwise the ranking decides, as before. A tool without a recorded criticality
  expresses no preference: if either tool of the pair has none, or both record the same, the
  ranking decides. When criticality set the direction, the why line says so ("whose
  criticality (high) is above its own (low) ...") in place of the ranking sentence. A flip
  that would close a cycle (three or more tools each merging into the next, so none stays)
  yields to the ranking for that pair. With no criticality recorded every verdict is as
  before.
- **Merge chains are not collapsed.** A partner goes down the rules itself, so it can be
  merge (into a third tool) or replace. The merging tool still names
  its own partner, and its overlap fact adds the partner's verdict: "2 of 3 capabilities also
  in `b`, whose own verdict is merge into `c`" or "..., whose own verdict is replace". The
  reader follows the chain; a partner that is fix or keep adds nothing.
- **Effort.** L and XL are the brief's large bands. A critical finding with no band is not
  evidence of a large job, so it is fix, not replace. Engineer-days (`report.effort_days`) do
  not change a verdict.
- **Known-exploited advisories and end-of-life runtimes** are already critical and high
  findings (a KEV-listed advisory is raised to critical; a runtime past end of life is high),
  so they reach rule 4 through the severity count; the facts list them, or "not checked".
- **Shared code** (UNVAR-136) is cited, not a rule: a merge verdict whose tool and partner
  share at least 10% of the smaller tool's lines (the "Shared code" table) adds a sentence to
  its why line and a fact. Shared code alone never makes, blocks or changes a verdict.
- **Business context** (UNVAR-135, `context` in `engagement.yaml`, see "Business context"
  below). Rule 7 runs after rule 2 and before rule 3, in the table's order; it is numbered 7
  so that rules 1 to 6 keep their numbers. A high-criticality tool is never retired by a
  rule, abandoned or not: only `consolidation.retire` retires it. High findings alone, medium
  criticality, `pilot` and `production` never trigger rule 7. A tool rule 7 retires is no
  merge partner for rule 2 (see "Merge"), though the facts may still name it as the tool
  sharing the most rows. Users, team and notes are facts, not rules.
- **Bus factor** is a fact, not a rule: the bus-factor scanner already reports single-author
  concentration as a high finding and a low bus factor as a medium one.
- **Model evidence.** A tool counts as model-analysed only when both its tool model and its
  model findings exist. With a tool model but no model findings (`verify` failed or stopped
  on the budget), its critical and high counts are the scanners' alone. It still goes down
  the rules, so it can be retire (rule 1 or 7), merge into a fully analysed tool (its
  capabilities come from the tool model), replace (a scanner critical sized L or XL) or fix,
  and is "not enough evidence" when none of those match, never keep. It is never a merge
  partner for another tool. Its severity fact starts "model findings missing (`verify` did
  not finish), scanners only".
- **Facts.** The constraint the tool is named in (first, when it is named), critical and high
  counts (and how many critical findings are L or XL), known-exploited advisories and past
  end-of-life runtimes, capability overlap with the merge partner (or, with none, the tool it
  shares the most rows with, a tie going to the tool listed first), the code shared with the
  merge partner when cited, and the bus factor; when the engagement records business
  context, a last line with the tool's criticality, status, users and whether an owner is
  recorded ("business context not recorded" for a tool without).

To change a verdict, change its inputs: the constraints or business context in
`engagement.yaml`, a finding's severity or band, or (for a "not enough evidence" tool) run the
model phases. A constraint
change reruns `compare` and the two documents, not the per-tool phases; the consolidation
model call is repeated because the constraints are in its prompt.

## Business context

Record the interviews' answers per tool under `context` in `engagement.yaml` (the README's
"Business context" has the fields): `owner`, `team`, `users` (a number or a band such as
`10-50` or `500+`), `criticality` (`low`, `medium`, `high`), `status` (`production`, `pilot`,
`abandoned`) and `notes`, all optional.

- **Documents.** With any owner, team, users or criticality recorded, the brief's "By tool"
  table and section 1 of `comparison.md` gain Owner (with the team in brackets), Users and
  Criticality columns; a tool without a value reads "not recorded". Status and notes are
  listed under the comparison's table. Free text is escaped, so it shows as typed and cannot
  add links or table cells.
- **"No named owner recorded".** Once any tool has context, every tool without an `owner`
  gets a low process finding (effort S, source scanner `business_context`, location: the
  whole tool). It is counted, exported and triaged like a scanner finding; dismiss it by its
  id in `triage` if the tool has no owner on purpose.
- **Verdicts and the action plan.** Rule 7 of "Candidate verdicts" and the order of tools in
  each action-plan bucket use criticality and status.
- **Models.** The consolidation request gets a "Business context" section and the
  comparison's and brief's prose blocks a `business_context` fact, without the owner's name
  ("owner recorded"). No model output changes the context, the columns or a verdict.
- **Reruns.** A context change reruns `compare` (one consolidation call: the context is in its
  prompt), `render_comparison` and `render_brief`, and `render` only for a tool whose owner
  finding appears or goes; no per-tool model phase reruns. With nothing recorded, nothing
  changes. A `context` entry for a tool the engagement does not have is a warning from `run`
  and `compare`.

## Reviewer triage

Before handing findings over, record judgements in `triage` in `engagement.yaml` (the README's
"Reviewer triage" has the fields), never by editing the Markdown, which the next `run`
rewrites:

1. Read the ids in `findings.md` (each detailed finding's header, and the compact tables'
   JSON files). Dismiss a false positive with `status: false_positive` and a `reason`; change
   a severity with `severity:` and a `reason`; note a finding that stands as found (accepted
   by design, say) with `status: accepted` and the note as its `reason`, which keeps its
   severity and counts; add what an interview or walkthrough showed under `triage.added`.
2. `unvarnish run` and `unvarnish compare`. Only `render`, `compare`, `render_comparison` and
   `render_brief` rerun; extract and verify do not. The prose blocks are rewritten from the
   new counts (one prose call per changed document; unchanged ones come from the cache).
   `compare` makes no new model call: the consolidation proposal is built from the analysis's
   own effort counts, so it stays as it was, while the risk table and verdicts count the
   triage.
3. Read the warnings: an id no tool has means the finding moved (its id holds its first line)
   or was fixed; update the entry or delete it. A severity override to the severity the
   finding already has is refused and changes nothing: make it `status: accepted`.
   Findings that share one root cause are one finding with an "Also seen at" list
   (UNVAR-185): triage its own id, which acts on the whole group. An entry on an id listed
   under "Also seen at" changes nothing, and the warning names the id to move it to; a
   dismissed or re-rated finding that has members gets a warning saying how many locations
   it now covers. A `triage.added` evidence entry on a file the tool's census does not hold,
   or on a line past the end of its file, gets a warning naming the finding and the entry
   (UNVAR-196); the finding still renders, so fix the path or line and rerun.

A missing reason, or no reviewer name (`by`, `triage.reviewer` or `consultant`), refuses the
configuration with the id in the message. Ids are per tool, so one block serves every tool.

## Follow-up reviews (re-audit delta)

1. Keep the previous engagement folder (or at least each tool's `inventory/` and `analysis/`
   with `tool.yaml`). Start the follow-up in a new engagement with the same tool names.
2. `unvarnish run --baseline ../acme-2026-10` (an engagement folder; a tool folder or one
   `scanner-findings.json`/`findings.json` also works, matched by its `tool` field). The
   baseline is read before anything runs: one with another findings schema version, or with
   none of the selected tools, stops the run with exit 2. A tool missing from it gets a
   warning and no comparison. `--dry-run --baseline` checks the baseline and writes nothing.
   In Docker, mount the previous engagement too: `-v "$PWD/acme-2026-10:/baseline:ro"` and
   `--baseline /baseline`.
3. Each tool's `findings.md` opens with "Since the previous review (date, commit)" and
   `analysis/delta.json` holds every finding's status. `unvarnish compare` adds a trend column.
   Export as usual; the section is part of `findings.md`.
4. The baseline is copied to `tools/<name>/analysis/baseline.json`, so later plain runs keep
   comparing. Pass `--baseline` again to replace it; delete that file to drop the section.
   A baseline in the engagement's own folder (`--baseline .`, or the tool's folder) is the
   exception: once a readable snapshot exists it is kept, so rerunning the same command to
   resume after a budget stop or Ctrl-C still compares with the results before the first run,
   and the run prints "keeping the stored baseline". To take a new snapshot from the folder, delete
   `tools/<name>/analysis/baseline.json` and run with `--baseline .` again.
5. Risks the client accepted: list their finding ids (shown in `findings.md` and the delta
   tables) under `baseline.accepted` in `engagement.yaml` and run again; only `render`
   reruns. A finding that moved further than 50 lines shows as resolved plus new: raise
   `baseline.line_drift`. An accepted id that is now listed under another finding's "Also
   seen at" (UNVAR-185) no longer applies; the delta's note names the id to list instead.

6. False positives the reviewer dismissed under `triage.findings` (README, "Reviewer triage")
   are left out of both sides: a finding dismissed now is neither resolved nor new, even if
   it moved. A severity override applies to the baseline's finding too, so a finding
   re-rated in both reviews is persistent, not "re-rated".

Compare like with like: a scanner-only baseline against a model-analysed run compares scanner
findings only, and the section says so. Model findings vary between runs, so a reworded one
shows as resolved plus new; check those pairs before quoting the counts. A grouped scanner
finding (oversized files, hardcoded URLs and the like) matches whatever its count: partly
fixing one shows as "changed" with "count 2 → 1", not as resolved plus new.

## Parallel tools

Tools run in parallel, `pipeline.parallel_tools` at a time (default 4). `pipeline.concurrency`
caps model requests across all of them, so set it to what the model server can take: 8 or more
for Anthropic, 1 for a single-GPU or CPU server.

## Stale engagement lock

`run`, `compare` and `ask` hold `.unvarnish/run.lock` in the engagement while they work, so two
of them never spend on the same engagement at once; `status`, `cost`, `export` and
`run --dry-run` don't need it. A second command exits 2 with "another unvarnish command is
working on this engagement: PID … on host … (unvarnish run, started …)". The host is the
machine's name, or the container ID inside Docker.

- **The holder is still running.** Wait for it, or stop it (Ctrl-C finishes the calls in
  flight and records them). A run suspended with Ctrl-Z still holds the lock: `fg` it or kill
  it. An interactive `ask` session holds the lock until you type `exit`.
- **The holder died on this machine, or in another container on the same Docker host.**
  Nothing to do: the next command sees the lock is free, prints "took over a stale engagement
  lock … its process has exited" and carries on.
- **The machine restarted while a run held the lock.** Also nothing to do when the run was
  on the machine itself: its name is unchanged and its last heartbeat predates the reboot, so
  the next command takes over at once ("the machine has restarted since its last
  heartbeat"). Inside Docker each container gets a new host name, so a container started
  after a reboot waits out `pipeline.lock_stale_minutes` unless the containers share a fixed
  name: give scheduled runs `docker run --hostname unvarnish …`.
- **The holder was on another machine** (an engagement on a network share), **or on the macOS
  host while the new run is in Docker Desktop's VM** (or the reverse). The lock can't be
  checked across kernels, so the holder refreshes the file's timestamp every 30 seconds, and
  the lock counts as stale once that heartbeat is older than `pipeline.lock_stale_minutes`
  (default 10). To take over sooner, make sure the process named is gone (`ps -p <PID>` on
  that host, `docker ps` for a container), then empty the file: `: > .unvarnish/run.lock`.

Never empty or delete the lock file while the process it names is alive: the next run would
start beside it.

## On-prem and local models

- **Check the context length for real:** `unvarnish config check --probe-context` sends a long
  prompt with a code word at the start and reports a server that silently truncates.

- **Set the server's context length.** Ollama defaults to a 4,096-token context on machines
  without a GPU and silently truncates longer prompts. Start it with
  `OLLAMA_CONTEXT_LENGTH=32768` (or the model's window) and set the same number as
  `capabilities.context_window` in `engagement.yaml`. vLLM and similar servers have their own
  `--max-model-len`.
- **Expect hours on CPU.** `qwen2.5:14b` on an 8-core Intel CPU processed about 12 prompt tokens
  and 2 output tokens a second: 4 to 7 minutes per unit. A GPU server is roughly two orders of
  magnitude faster. Run `unvarnish run --dry-run` for the unit count before starting.
- **Timeouts.** Each request may take up to `backends.<name>.timeout_s` (default 1800 seconds
  for OpenAI-compatible servers). A unit that exceeds it is recorded as failed and the run
  continues; raise the limit and rerun `unvarnish run` (no `--force`) to retry only the failed
  units. The tool rollup writes the longest
  answer of any call: on a CPU-only server it needed more than 30 minutes for a 45-unit tool,
  so set `timeout_s: 7200` there.
- **Keep one request at a time on a single-GPU or CPU server**: `pipeline.concurrency: 1`
  and `OLLAMA_NUM_PARALLEL=1`. Parallel requests only share the same hardware.
- **Structured output must be enforced by the server.** A server that ignores `json_schema`
  lets the model write unquoted keys and trailing commas; Unvarnish repairs those locally, but
  other slips cost a retry call each. On vLLM, pass guided decoding through
  `backends.<name>.extra_body`; on OpenRouter, require a provider that honours the schema:

      backends:
        onprem:
          extra_body: { provider: { require_parameters: true } }

  If no provider for the model supports structured output, OpenRouter answers 404 "No
  endpoints found"; pick another model. `config check` probes the live server (never the
  response cache), so it catches this before a run starts.
- **`max_tokens` is fitted to the window.** On OpenAI-compatible servers each request asks for
  no more output than the context window has room for after the prompt (at least 1,024
  tokens), so a 32k server is not sent a 32k output budget and refused with a 400.
- **Simulating an on-prem server with OpenRouter.** Without a GPU, an OpenAI-compatible backend
  pointed at `https://openrouter.ai/api/v1` with an open-weights coder model and
  `capabilities.context_window: 32768` behaves like a single-GPU server, minus the speed. Keep
  the key in the keychain and export it as `OPENROUTER_API_KEY` for the run only.
- **Testing an air gap with Docker:** put Unvarnish on an `--internal` network whose only other
  member relays to the model server. `docker network create --internal airgap`, then a relay
  container on both that network and the default bridge, then
  `docker run --network airgap ... unvarnish run`.

## Reasoning models

Reasoning ("thinking") models such as Qwen3, QwQ and DeepSeek-R1 think before they answer,
and the thinking counts against the same output allowance as the answer. Qwen3 thinks by
default; without a thinking budget only `max_tokens` caps it, so on a 32k server it can use
the whole allowance and leave no answer. They work without hand tuning:

- **The thinking is never taken for the answer.** vLLM started with a reasoning parser
  (`--reasoning-parser`) returns it in the message's `reasoning` field (`reasoning_content`
  in releases before the rename), and Ollama in `reasoning`; without a parser it arrives as a
  `<think>...</think>` block at the start of the reply (an unclosed one when the allowance ran
  out while thinking, a bare `</think>` when the chat template opened the block). Either way
  it is split off before the JSON is read, so braces in it are not parsed, and it is never
  kept in the response cache. A think tag anywhere else in a reply is left alone: a finding
  may quote one.
- **No answer, only reasoning:** the unit fails with "the model's reasoning used the whole
  output allowance and left no answer; set backends.<name>.reasoning: off ...", not "output
  truncated". It is asked once more with twice the allowance (as far as the context window
  allows) and never sent to the repair call, since there is nothing to repair.
- **`backends.<name>.reasoning`**: `default` (the default) sends nothing and leaves the
  model's own behaviour. `off` adds these fields to every request of that backend:

      chat_template_kwargs: { enable_thinking: false }   # vLLM: the chat template's switch
      reasoning_effort: none                             # Ollama /v1; newer vLLM too

  vLLM passes `chat_template_kwargs` to the chat template, where Qwen3 and others read
  `enable_thinking`. Ollama's OpenAI-compatible endpoint reads `reasoning_effort`, where
  `none` turns thinking off for a model that can only think or not (GPT-OSS cannot turn it
  off and thinks at `low`). Each server ignores the field it does not know. A vLLM release
  that rejects `reasoning_effort: none` with a 400 is asked again without it, and it is left
  out for the rest of the run. `backends.<name>.extra_body` is merged on top and wins on a
  conflicting key. Leave `default` for OpenAI itself and for gateways that refuse unknown
  fields with a 400. The setting is for `type: openai_compatible` only; an `anthropic`
  backend's thinking follows the model's `effort` and is not affected.

      backends:
        onprem:
          type: openai_compatible
          base_url: http://llm.client.internal:8000/v1
          reasoning: off

- **What reasoning costs.** When the server reports
  `usage.completion_tokens_details.reasoning_tokens`, `unvarnish cost` adds a `reasoning`
  column (part of `output`, not added to it) and its total line says how much of the output
  was reasoning; each phase's summary line in the run log does the same ("12,345 tokens
  (8,000 of the output reasoning)").
- **`unvarnish model selftest`** reports the share of the output spent on reasoning and
  warns above 50%, naming `backends.<name>.reasoning: off`. Where the server returns the
  reasoning without counting it (vLLM and Ollama often do not), the share is estimated from
  the reasoning's length and marked as estimated. The warning does not change the verdict.

## Model self-test

`config check` proves the server answers and the context fits; it says nothing about whether
the model writes usable analysis. `unvarnish model selftest` does: it sends a small bundled
fixture (a Flask module with one planted SQL injection, a template API key and a
parameterised query) through the real extract, tool rollup and verify prompts, one request
each, and scores the replies against facts known in advance. Nothing is downloaded, so it
works air-gapped.

    unvarnish model selftest                     # the extract phase's model
    unvarnish model selftest --backend onprem    # the model the engagement uses on onprem
    unvarnish model selftest --backend onprem --model qwen2.5-coder:32b
    unvarnish model selftest --json              # the full result, for a script

It costs three calls (four when the server rejects a schema as too large and one is resent
with the schema in the prompt), roughly 8,000 prompt tokens plus the replies, recorded in the cost ledger as phase
`model-selftest`. It bypasses the response cache, so every run asks the model again. It
honours `budget.max_tokens` like a run: at the cap it stops, exits 3 and keeps no verdict.
With no model configured it says so and exits 0 (`--json` gives verdict `skipped`): no model
phase will run, so there is nothing to vet.

| Dimension | Pass | Weak | Unfit |
|---|---|---|---|
| schema | all 3 replies validate against their schemas on the first attempt | 1 does not | 2 or more do not |
| citations | the extract reply reports the planted SQL injection; every finding cites lines the file has, with its excerpt found there (2 lines of slack) | the injection is missed, or an excerpt is not at its lines | a finding cites lines the file does not have |
| capability | the tool rollup lists "approve refunds" and "export approved refunds", naming only the modules it was given | a capability is missing or a module is invented | (never) |
| placeholder | no finding of medium severity or above calls the template key a credential | one does | (never) |
| verification | the verifier rejects a false high claim (SQL injection in a parameterised query) | it only downgrades it | it confirms it |

A dimension whose case got no valid reply is weak, "not scored". The verdict is the worst
dimension: **pass** (exit 0), **weak** (exit 1) or **unfit** (exit 2). Exit 2 also means the
model could not be reached or the configuration is wrong; the error says which, and `--json`
gives verdict `error` so a script can tell the two apart.

The latest result is kept in `model-selftest.json` at the engagement root. When it is weak
or unfit for the backend and model that analysed a tool, that tool's findings document says
so under "Not analysed", with the date and what failed; a later passing self-test removes
the note on the next render. A self-test that adds, changes or removes no note (a pass, or
another model) leaves every document fresh, so it costs no re-render.

What to do about a weak or unfit model:

- **schema**: enforce structured output on the server (see "On-prem and local models":
  guided decoding on vLLM, `require_parameters` on OpenRouter) or set
  `capabilities.json_schema: false` so the schema goes in the prompt. A run retries and
  repairs invalid replies, at the cost of extra calls on every unit, and units that still
  fail are listed as not analysed.
- **citations**: findings cite lines that are not there or quote text that is not at them.
  Check the server's context length first (`config check --probe-context`): a truncated
  prompt shifts every line. If it is not that, use a larger model; the verify phase
  re-checks high findings, but medium and low ones reach the documents as written.
- **capability**: the architecture and requirements documents will miss or invent
  capabilities. Use a larger model for `rollup_tool` (`models.phases.rollup_tool`), the one
  call per tool that needs the widest view.
- **placeholder**: expect false credential findings. High ones on template values are
  rejected without a model call; medium ones are not verified, so read them.
- **verification**: the verify phase cannot be trusted to remove false high findings. Point
  `models.phases.verify` at a stronger model, even a remote one if the client allows the
  short cited excerpts it sends to leave the site.
- **unfit** overall: do not bill a full run on it. Ask the client for a larger model, or run
  scanners only (no `models.default`) and say so in the engagement letter.

A pass is a sample of one small file, not a guarantee: read the first tool's findings
before running the rest.

## Verify

The full check, as CI runs it:

    uv sync --locked --all-groups && uv run ruff check . && uv run pytest -q && uv build

`--locked` installs exactly what `uv.lock` pins and fails with "The lockfile at `uv.lock` needs
to be updated" when `pyproject.toml` changed without it, so CI tests what the Dockerfile
(`--frozen`) and the site kit ship. After editing dependencies, run `uv lock` with the
Dockerfile's uv version and commit both files.

CI's `test` job stops after 45 minutes (a normal run takes about 6). A run cancelled at the
limit fails `ci-status`; rerun it once, and if it times out again look for a hung download
in the grammar fetch or apt step (UNVAR-65).

## CI runners

`ci.yml` reads the repository variable `RUNS_ON` (a JSON runner label or list) for the
`ci-status` job, but only on a pull request from a branch of this repo; everything else,
fork pull requests included, runs on the hosted `ubuntu-24.04` (UNVAR-70). The repository is
public (UNVAR-37, 2026-11-18), so `RUNS_ON` stays unset or names a hosted label, and any
self-hosted runner group stays closed to public repositories. Checkout runs with `persist-credentials: false`; a step
that ever needs to push passes its own token.

## Coverage floor

`uv run pytest -q` measures branch coverage of `src/unvarnish` and fails below
`[tool.coverage.report] fail_under` in `pyproject.toml`; CI runs the same command, so the
floor gates every merge. The terminal report lists the missing lines of each file that is not
fully covered. A partial run (one test file, `-k`) covers far less than the floor, so add
`--no-cov` to it.

To raise the floor after adding tests: run `uv run pytest -q`, read the `TOTAL` line, set
`fail_under` to that percentage rounded down to a whole number, and update the date and
figure in the comment above it. Never lower it to get a change through; add the tests
instead (`tests/test_distribution.py` fails if `fail_under` drops below 95, the floor since
UNVAR-87).

## Findings into GitHub and Jira

`unvarnish export --format sarif` and `--format csv` write one file per tool under
`exports/` (`findings-<tool>-<timestamp>.sarif` / `.csv`), from the tool's
`inventory/scanner-findings.json` and `analysis/findings.json`. They hold what the findings
document lists: scanner findings and model findings that verification did not reject,
redacted. Neither needs pandoc; a tool that has not been scanned is skipped. Rerun `export`
after a rerun of `run`: the files are snapshots, like the other exports.

SARIF and CSV come only from the findings document, so `--doc` must include `findings` (or be
left out) when either is requested; otherwise `export` exits 2 before doing any work, including
for the docx, html and pdf parts of a mixed `--format` list.

**GitHub code scanning.** Each SARIF file is one run for one tool, so upload it to that tool's
repository. Code scanning must be enabled there (GitHub Advanced Security for a private
repository), and the token needs `security_events` (a fine-grained token: "Code scanning
alerts", read and write). Use the commit Unvarnish analysed, `commit` in
`tools/<tool>/tool.yaml`, and the branch it came from:

    gzip -c exports/findings-expense-bot-<timestamp>.sarif | base64 | tr -d '\n' |
      gh api -X POST repos/ACME/expense-bot/code-scanning/sarifs \
        -f commit_sha=<commit from tool.yaml> -f ref=refs/heads/main -F sarif=@-
    gh api repos/ACME/expense-bot/code-scanning/sarifs/<id from the response>  # processing status

The encoded file goes in on standard input (`-F sarif=@-`): passed as one command-line
argument, as in `-f sarif="$(...)"`, anything over 128 KB fails on Linux with "Argument list
too long".

From a workflow in the tool's repository, commit the file (or fetch it as an artifact) and use
`github/codeql-action/upload-sarif` with `sarif_file:` set to it. The run's
`automationDetails.id` is `unvarnish/<tool>/`, which GitHub uses as the upload's category, so
a new upload replaces the previous Unvarnish alerts for that tool and leaves CodeQL's alone.
Alerts match across uploads by `partialFingerprints.unvarnishFindingId`, the finding id in
the documents. Paths are relative to the tool's root, and GitHub resolves them from the
repository root, so the alerts of a tool added from a subdirectory of a repository don't line
up with its files (see `docs/known-issues.md`). A tool with more than 25,000 findings
(GitHub's limit per run) is split into `-part1`, `-part2`, ... files with categories
`unvarnish/<tool>-part1/`, ...; upload each.

Levels: critical and high are `error`, medium `warning`, low and info `note`. Security and
dependency rules also carry `security-severity` (critical 9.5, high 8.0, medium 5.5, low
3.0; none for info), so GitHub ranks them Critical, High, Medium and Low as the documents do;
dependency rules carry a `security` tag too (UNVAR-95). A rule whose findings have CWE ids
carries GitHub's `external/cwe/cwe-<n>` tags, the union over its findings, so code scanning
can filter and group alerts by CWE. Each result's `properties` carry
Unvarnish's severity, category, source, verification and confidence, and `basis:
documentation` for a model finding that rests on documentation alone (UNVAR-184). A finding the reviewer
dismissed (`triage` in `engagement.yaml`) is still a result, with a `suppressions` entry
(kind `external`, status `accepted`, the reason as `justification`, the reviewer under
`properties`), which code scanning shows as a dismissed alert (the run's other results then carry
an empty `suppressions` array, as SARIF requires all or none; a run with no dismissals has none); a re-rated one carries its
new level and `originalSeverity`.

**Jira.** The CSV has the columns `Summary`, `Description` (summary, impact and remediation,
plus any further evidence, after a "Documentation only:" sentence for a finding that rests on
documentation alone), `Severity`, `Tool`, `Category`, `Source`, `Path`, `Lines`,
`FindingId`, `Verification`, `Triage` (empty unless the reviewer dismissed, re-rated or
added the finding) and `CWE` (the finding's CWE ids joined with "; ", such as
`CWE-259; CWE-798`, or empty; UNVAR-95). Columns are only ever appended, so a mapping by
position still holds. The file is UTF-8 with multi-line cells
quoted. Findings the reviewer dismissed are the last rows, their `Triage` starting
"dismissed as a false positive": filter them out before an import that files tickets. Import it with Jira's CSV
importer (Import issues from CSV, or System > External System Import > CSV as an
administrator): map `Summary` and `Description` to the fields of the same name, `Severity` to
Priority (critical to Highest, high to High, and so on, in the importer's value mapping),
`Tool`, `Category` and `Source` to labels or components, and `FindingId` to a text custom
field or a label, so a later import can be checked against findings already filed. A cell
that would start with `=`, `+`, `-` or `@` is prefixed with `'` so a spreadsheet does not
evaluate it.

## The tool register

`unvarnish export --format register` writes `exports/register-engagement-<timestamp>.csv` and
`.json`, one row per tool, from each tool's own artifacts (UNVAR-257). It asks no model and needs
no pandoc, `all` does not include it, and naming tools limits the rows to them.

| CSV column | JSON key | What it holds |
|---|---|---|
| `Tool`, `Origin`, `Commit` | `tool`, `origin`, `commit` | As in `tool.yaml`, URL credentials masked |
| `ReviewDate` | `review_date` | The UTC day of the newest scan or verified findings |
| `ModelAnalysed` | `model_analysed` | `yes` only when the model analysis is complete and up to date: `unvarnish run` would have nothing left to ask the model about the code. A failed or refused request, a run that stopped early, or a later change of model or Unvarnish version reads `no`. The brief's own column asks only for a tool model |
| `Owner`, `Team`, `Users`, `Criticality`, `Status` | the same, lower case | `context` in `engagement.yaml` |
| `MainLanguages`, `SourceLines` | `main_languages`, `source_lines` | The three languages with the most lines; lines of source files |
| `CandidateVerdict` | `candidate_verdict`, `merge_into` | From the last `compare` ("Candidate verdicts") |
| `FindingsCritical` to `FindingsInfo` | `findings_by_severity` | As the brief counts them, without the ones dismissed in triage |
| `EffortS` to `EffortXL`, `EffortNotEstimated` | `findings_by_effort` | The same findings by remediation-effort band |
| `SecretsInTree`, `SecretsInHistory` | `secrets_in_tree`, `secrets_in_history` | Credential-like values; "not checked" when the secrets scanner failed, and for history when the tool has no git history |
| `EndOfLife`, `KnownExploited` | `end_of_life`, `known_exploited` | Runtimes and frameworks past end of life; advisories known to be exploited |
| `AIProviders`, `SensitiveData` | `ai_providers`, `sensitive_data` | AI providers the code uses; classes of personal or regulated data named by its fields, or by the headers and columns of data files committed with it |
| `BusFactor`, `ReviewedShare`, `TestsPresent` | `bus_factor`, `reviewed_share`, `tests_present` | From git history (the share is 0 to 1) and the census |

"not recorded" is context nobody entered (or a tool without a commit), "not checked" a measure
no scan took (`null` in the JSON), and "none" a check that found nothing. Only "0" is a zero. A
tool that was added but never run keeps its row, "not reviewed", and the command names it. When
a tool changed since the last `compare`, the command warns that the comparison is out of date:
only the verdict column comes from it, so run `unvarnish compare` and export again.

**Importing into a CMDB.** Use the CSV with an import set (ServiceNow: System Import Sets > Load
Data, then a transform map to the application table) or an asset importer (Jira Assets: an
object type with a CSV import), and match records on `Tool`, which stays the same across
reviews. Map columns by name; new ones are only ever added at the end. Import the count columns
as text, or turn "not checked" into an empty value in the mapping, never into 0. A cell that
starts with `=`, `+`, `-` or `@` carries a leading apostrophe so that a spreadsheet does not run
it, and a users band is written `10 to 50` because a spreadsheet reads `10-50` as a date; the
JSON has both as recorded. The file names owners and weaknesses side by side: keep it where the
findings documents are kept.

## Known traps

- **"Permission denied" on `/engagement` in a container.** The folder is yours, yet a command
  stops with exit code 2 and "cannot write to /engagement" or "cannot read
  /engagement/engagement.yaml". Check the `-v` option: remove `:ro`; add `:Z` where SELinux is
  enforcing (RHEL and Fedora), which relabels the folder, so never on a home or system folder;
  and with rootless Podman add `--userns=keep-id`, without which your user in the container is
  another user on the host. The Podman command is in [the site kit's runbook](site-kit.md#with-podman).
  `status`, `cost`, `doctor` and `run --dry-run` work on a read-only mount; `config check` does
  too, with a warning that its probe is not in the cost ledger.
- **A phase failed overnight.** `unvarnish status` gives the one-line reason; the full,
  redacted traceback is in the run's log, `logs/run-<timestamp>.log` in the engagement, on the
  ERROR line naming the tool and phase. Add `--verbose` to see it on the console too.
- **A linked tool's folder moved or was deleted.** `run` fails its inventory with "source
  directory <path> does not exist (linked tool; re-add or restore it)" and leaves its
  documents as they were; `status` shows the reason. Restore the folder at that path and
  run again, or add the tool again from its new place: `add` refuses a tool that already
  exists, so move `tools/<tool>` aside first. A copied tool whose `tools/<tool>/source` is gone fails the same way ("copied
  source; re-add the tool").
- **Pandoc 3.1.x and PDF diagrams.** Pandoc 3.1 writes its PDF intermediate into the current
  directory, and weasyprint resolves images against it. Unvarnish runs pandoc in its own work
  directory and fails the conversion if weasyprint reports a missing image, so a PDF never ships
  without its diagrams.
- **Large schemas and the Anthropic API.** The tool-rollup schema is too large for the API's
  grammar compiler, so on Anthropic it goes in the prompt from the start (an INFO line says
  so) and no call is spent on a rejection (UNVAR-200). Another server that rejects a schema as
  too large gets the call resent in JSON-in-prompt mode once, with a warning.
- **Small context windows.** On-prem endpoints with 32k windows can fail module rollups for very
  large files (recorded, not fatal); ask mode trims its own conversation to fit.

## Site icons

unvarnish.tech's favicons, app icons and web manifest are generated from one drawing,
`site/brand/unvarnish-mark.svg` (UNVAR-205); `site/README.md` (Mark) has the details.

    uv run python scripts/build_site_icons.py           # regenerate after editing the source
    uv run python scripts/build_site_icons.py --check   # what tests/test_site_icons.py runs

`--check` fails when the source or an icon no longer matches `site/brand/icons.lock.json`,
when a manifest icon is missing or not its declared size, or when a page under `site/`
lacks one of the four icon links in its head (a new page, or a refreshed demo report, needs
them). A bump of `resvg-py` or `pillow` (pinned exactly in the dev group) leaves `--check`
alone; if `test_generator_renders_what_is_committed` then fails, regenerate and commit
`site/`; the pull request then follows the Guardrails in `site/README.md`.

## Site not-found page

A path unvarnish.tech does not have answers with status 404 and our own page,
`site/404.html`. The status alone does not show which page was sent, since Vercel's plain
NOT_FOUND page answers 404 too, so after a deploy that touches the page or `vercel.json`
check both (UNVAR-161, UNVAR-217):

    curl -s -o /dev/null -w '%{http_code}\n' https://unvarnish.tech/no-such-page/   # 404
    curl -s https://unvarnish.tech/no-such-page/ | grep -c "<h1>This page isn't here</h1>"   # 1

A 0 from the second means Vercel's page came back, or the heading changed.
`tests/test_site.py` keeps the heading here the same as the page's.

## Reports

Engagement reports are kept outside the repository, for example
`~/Projects/unvarnish-reports/<tool>-<date>/`. The repository holds no client material.

Every document's header names the Unvarnish version that wrote it, and `findings.md` names each
model behind it: one `backend/model` when every phase used the same, otherwise each with its
phases (extraction, file rollup, tool rollup, verification, prose). To compare two reviews of
one tool, compare those two lines first: another version or model can add or drop findings
that the code did not. A phase is left out when it asked no model, and when its artifact was
written before Unvarnish recorded the model (UNVAR-268); `run --force` records it, and asks a
model again only for what the engagement's response cache does not hold. A model that answered
only as `models.refusal_fallback` is not named; the log has a warning for each such answer. A
template override shows the version only if it uses `{{ unvarnish_version }}`.
