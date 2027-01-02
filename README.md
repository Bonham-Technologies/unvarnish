# Unvarnish

The unvarnished truth about internally built software.

Unvarnish is a portable command-line tool for vetting internally built, often AI-generated
tools. Point it at a repository or a pile of files in any language and it produces an
evidence-backed findings document: embedded secrets, oversized files and functions, missing
tests and CI, single-author risk, and how the tool was built. Every finding is traceable to a
file and line.

It runs deterministic scanners (secrets, dependency advisories, end-of-life runtimes, hardcoded
infrastructure, hygiene, bus factor, hidden text and more; `unvarnish scanners list` shows them
all) and model-assisted analysis against Anthropic or any
OpenAI-compatible endpoint, online or air-gapped, and writes three documents per tool
(architecture, findings, requirements) plus a cross-tool comparison. It answers questions over
the analysis and exports to DOCX, HTML, and PDF (findings also to SARIF and CSV, dependencies
to a CycloneDX SBOM), and ships as a Docker image too; [CHANGELOG.md](CHANGELOG.md) lists what
each release added.

The pipeline runs nine phases per tool: `inventory`, `git`, `scan`, `split`, `extract`,
`rollup_modules`, `rollup_tool`, `verify`, `render`. The first four and `render` need no model.

Jupyter notebooks (`.ipynb`, nbformat 4) are read cell by cell: each code cell is a unit in
the kernel's language, evidence reads `notebook.ipynb, cell 3, line 2`, and stored outputs,
images and widget state are never sent to the extract, rollup, verify or prose prompts; values
that `secrets` and `hardcoded_infra` report from outputs appear in the findings (secrets
redacted), which `ask` can read. A notebook that cannot be read that way is analysed as text
and listed under "Not analysed".

Macro workbooks and documents (`.xlsm`, `.xlsb`, `.xls` and `.docm`) are read for their VBA
source only: each module is a unit, and evidence reads `book.xlsm, Module1, line 4`. Excel 4.0
(XLM) macro sheets, formulas, cell contents and a document's own text are not analysed, so the
built-in scanners do not report a secret typed into a cell. A file whose macros cannot be read
(encrypted, corrupt or too large) is listed under "Not analysed";
[docs/known-issues.md](docs/known-issues.md) has the other limits.

n8n workflow exports (one workflow per `.json` file, as `n8n export:workflow --separate` or
the editor's download writes them) are read node by node: each node is a unit, Code nodes
as their JavaScript or Python, evidence reads `flow.json, node "Fetch orders", line 3`, and
architecture.md lists each export's nodes. Credential names are shown; literal values in
node parameters that look like secrets (anything under a secret-like name or an
`Authorization`-style header, and what the `secrets` rules recognise) are masked before any
scanner, prompt, document or `ask` sees them, and pinned data and static data are never
read. An export that cannot be read that way is analysed as plain JSON and listed under "Not
analysed"; other JSON is untouched.

## Install

Requires Python 3.13+ and git; document exports also need pandoc 2.19+, Graphviz, and
weasyprint (or use the Docker image below). SARIF, CSV and CycloneDX exports need nothing more. A native
install needs Linux with glibc 2.38+ (Ubuntu 24.04, Debian 13 or newer) or macOS 15+ on Apple
Silicon, where the tree-sitter grammar pack has builds. Intel Macs and older Linux (for example
Ubuntu 22.04, Debian 12, RHEL 9) use the Docker image, as does Windows, since native Windows is
unsupported.

    uv tool install git+https://github.com/Bonham-Technologies/unvarnish  # today, from git
    uv tool install unvarnish        # once published to PyPI (not yet)
    uv tool install .                # from a checkout
    uv sync && uv run unvarnish ...  # or run in place
    unvarnish grammars fetch         # once, while online: the tree-sitter grammars
    unvarnish eol refresh            # while online: end-of-life dates from endoflife.date
    unvarnish vulndata refresh       # while online: CISA KEV and EPSS exploit data
    unvarnish doctor                 # offline: which data and tools are here, and how old

Or build the Docker image from a clone (see [Docker](#docker) for running it):

    git clone https://github.com/Bonham-Technologies/unvarnish && cd unvarnish
    docker build -t unvarnish .

On RHEL, use Podman: `podman build -t unvarnish .` builds the same image, and
[Docker](#docker) has the command that runs it.

The tree-sitter grammars that measure functions and split code into units download from GitHub
on first use; `grammars fetch` gets them ahead of time, so a later run needs no network for
them. A run that can't load one says so in the findings document. `eol refresh` does the same
for the end-of-life dates the `end_of_life` scanner reads; rerun it before each engagement.
`vulndata refresh` does the same for the exploit data that marks dependency advisories known
exploited (CISA KEV, raised to critical) and orders them by EPSS. `doctor` lists every data
set and tool a run uses, with its date or version and the command that refreshes or installs
it, and exits 1 when something the engagement needs is missing; it never touches the network
unless `--probe-backend` asks it to check the model servers answer.

## Use

    unvarnish init acme-2026-10 --client "Acme Corp" --consultant "Your Firm"
    cd acme-2026-10
    unvarnish add expense-bot --repo https://github.com/acme/expense-bot.git
    unvarnish add receipt-ocr --files ~/Downloads/receipt-ocr
    unvarnish run
    open tools/expense-bot/docs/findings.md

`unvarnish status` shows which phases are fresh. `unvarnish run --phase scan --force` reruns one
phase. On a follow-up engagement, `unvarnish run --baseline ../acme-2026-04` compares with the
previous review (see [Follow-up reviews](#follow-up-reviews)). `unvarnish scanners list` shows scanners and their thresholds, which you can change under
`scanners:` in `engagement.yaml`.

Unattended runs: a script, a CI job or a hosted runner can review one checked-out folder with no
prompts, quote it before spending and bill it after. `unvarnish run --dry-run --json` prints the
quote and `unvarnish cost --json` the bill. `UNVARNISH_MODEL` sets the default model and
`UNVARNISH_MAX_TOKENS` caps the run. `examples/one-repo.sh` is the sequence, ready to adapt; see
"Unattended one-repo review" in `docs/operations.md`.

## Many tools at once

When the client hands over dozens of internally built tools, triage them with the scanners
before spending on the model review:

    unvarnish add --from-dir ~/client/tools    # every git repo and folder in it, offline
    unvarnish run --no-model                    # scanners only, even with a model configured
    unvarnish compare --no-model                # comparison/comparison.md, no model call
    unvarnish run billing-sync expense-bot      # the model review, on the top of the order
    unvarnish compare

`add --from-dir` adds each git repo (a worktree or submodule checkout too) like `--repo` and
each other folder like `--files`, under a tool name made from the folder's name, and prints
what it renamed (to fit the tool-name rule or to avoid a clash) and what it skipped (hidden
folders, symlinks, plain files, folders already registered, a repo whose `.git` points outside the
folder or that fetches missing objects from a remote, and folders with no file in them). Rerun it
to add folders that arrived later; `--link` records the paths instead of copying. `--no-model` runs the deterministic phases only:
model phases are skipped and the documents carry no model-written text (a warning names any
tool that already had its model review, whose documents lose the prose until a plain `run`, and
`compare --no-model` warns likewise over a model-written comparison). In
`comparison/comparison.md`, "Review first (scanner findings only)" under the risk comparison
orders the tools by their scanner findings, most critical first, then high, medium and low;
a tool with no source code comes last.
See `docs/operations.md`, "Portfolio triage".

## Scanners

Deterministic, no model needed; options live under `scanners:` in `engagement.yaml`
(`unvarnish scanners list` shows the effective values).

| Scanner | Finds | Options |
|---|---|---|
| `secrets` | keys, tokens, passwords, connection strings, credentials assigned with a type, `:=`, `=>` or VBA's `As String` (`password: str = "..."`) and literal fallbacks for secret environment variables (`getenv("DB_PASSWORD", "...")`, `process.env.X \|\| "..."`), passwords named by key in a connection string (`Server=...;Password=...`, JDBC and libpq forms, XML `.config` files), ASP.NET `<machineKey>` keys, passwords in any scheme URL (not a placeholder pair such as `user:pass`, nor one on a placeholder host such as `example.com`, `localhost` or `host` in a comment, docstring or Markdown file; low on such a host elsewhere in a docs directory), unquoted secret values in YAML, INI, `.npmrc` and `.env`-style files, Kubernetes `env` literals (not in translation files, not a value that names a Kubernetes Secret, a `classpath:` or `file:` reference, or a key `client_exposure`'s `public_names` marks public), private keys, in the working tree (notebook cells and their stored outputs too, which the note marks "in cell output") and the full git history; adds gitleaks results when gitleaks is on PATH (always redacted) | `use_gitleaks` |
| `oversized_files` | files and functions over size thresholds, HTML inline script, oversized files among the most changed | `file_lines`, `function_lines`, `html_script_lines` |
| `duplication` | duplicated code: the share of a tool's lines of code in clone groups (runs of at least `min_tokens` identical tree-sitter tokens, comments and whitespace ignored; at least `min_lines` normalised lines in a language without a grammar, labelled as such) and its largest groups with `file:line` ranges, as one maintainability finding, medium from `medium_share` (default 5%), low below; source files only, tests with `include_tests`, inline scripts of HTML and notebook code cells included. Its hash set (`inventory/duplication.json`, hashes and line ranges, no code) gives the comparison its shared-code table | `min_tokens`, `min_lines`, `medium_share`, `max_evidence`, `include_tests` |
| `hygiene` | missing tests, CI, README, license, linter config; TODO density; swallowed errors; what the tests check: test lines against source lines and test functions counted with tree-sitter (Python, JavaScript, TypeScript, Go, Java, C#, Rust, whose `#[test]` functions in `#[cfg(test)]` modules of source files count too and make a crate's tests present; other languages named as not measured), with a low finding listing the tests that assert nothing (skipped and disabled tests counted, never flagged) and a medium one when tests exist but no CI file or package script runs them; nothing is executed | `max_evidence` (the assertion-free finding's evidence rows) |
| `bus_factor` | single-author concentration; the review trail: landings on the default branch with no pull request and no second person (committer, merger or review trailer) in the history, low under `min_reviewed_share`, medium when AI-co-authored landings are among them (no finding under `min_landings` or in a shallow clone) | `single_author_share`, `min_reviewed_share`, `min_landings` |
| `dependencies` | published advisories (osv-scanner, offline by default), with a package OpenSSF's Malicious Packages database lists (a `MAL-` id) as its own critical finding ("Known malicious package"), and unpinned dependencies without a lockfile, read from `package.json`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `Cargo.toml`, `pom.xml`, `composer.json` and, for NuGet, `.csproj`, `.fsproj`, `.vbproj`, `packages.config` and `Directory.Packages.props`; packages notebooks install with `%pip install` or `!pip install` that no manifest declares; with an offline exploit data bundle (`unvarnish vulndata refresh`), an advisory in CISA's KEV catalog is critical and every advisory shows its EPSS score, which orders them (an older bundle than `max_data_age_days`, default 30, is noted); online (`offline: false`), package licences from deps.dev, and with a `licences` allowlist each licence outside it is a compliance finding (medium for copyleft, low otherwise); dependency trust: dependencies resolved from a git URL, an HTTP URL or a non-default registry (medium, each with its `file:line`, credentials masked), npm packages whose lockfile says they run install scripts (low, direct ones first) and lockfile entries without an integrity hash (low), all offline, and online a declared package deps.dev does not know is a high finding ("Declared package not found on the registry"; names in `internal_packages` are never looked up); `ignore_rules` switches any rule off (`unvarnish scanners list` shows them) | `offline`, `enabled`, `osv_args`, `max_data_age_days`, `licences`, `internal_packages`, `ignore_rules`, `max_evidence` |
| `hardcoded_infra` | URLs, internal hostnames, IPs, absolute paths, emails (credentials masked), in notebook cells and, except emails, their stored outputs too | `max_evidence`, `include_tests` |
| `vendored_bulk` | dependency or build directories, interpreter caches, and large binaries in the source | `binary_bytes` |
| `generated_bulk` | single commits over a line threshold, noting AI co-author trailers | `commit_lines` |
| `client_exposure` | what AI-built web apps ship to the browser: Supabase service-role keys and Firebase config in client code, secret-named `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`/`EXPO_PUBLIC_` variables, tables without row level security and `using (true)` policies in SQL migrations, CORS `*` with credentials, credentials in committed `.env` files and MCP configs, Firebase Security Rules that let anyone, or any account, in (`firestore.rules`, `storage.rules`, `database.rules.json` and the files `firebase.json` names; conditions written out in a rule only), and route handlers with no auth check nearby (one review finding, passed to extraction to confirm). Values redacted | `client_roots`, `client_extensions`, `public_names`, `auth_window`, `cors_window`, `ignore_rules`, `max_evidence`, `include_tests` |
| `ai_usage` | how the tool's own code uses AI: each provider, model id and `file:line`, hosted or local (from SDK imports, endpoints including raw HTTP, model ids and dependencies), in architecture.md and the comparison; request input built into a prompt (one review finding, OWASP LLM01), model output reaching eval/exec, a shell or SQL (high), model calls with no token limit or timeout, and model-callable tools beside powerful actions. Values redacted | `max_evidence`, `include_tests` |
| `deployment_exposure` | how the tool is exposed once deployed, read offline from its deployment files: Compose ports published on all interfaces (high for a database), `privileged`, `network_mode: host`, mounted Docker sockets, literal passwords and `${VAR:-fallback}` passwords; Dockerfiles whose final stage runs as root, `ADD <url>` without a checksum, secrets in `ENV`/`ARG`; Kubernetes `hostNetwork`, `hostPID`, `hostIPC` and `hostPath` volumes, privileged containers and added `SYS_ADMIN` or `ALL` capabilities, LoadBalancer and NodePort Services (high for a database port), literal Secret `stringData`/`data` values, missing resource limits, `latest` or untagged images; Terraform ingress from `0.0.0.0/0` beyond ports 80 and 443 and public buckets or containers; GitHub Actions workflows (`.github/workflows/*.yml`) using actions not pinned to a commit SHA, checking out pull request code under `pull_request_target` or `workflow_run`, expanding `${{ github.event.* }}` or `github.head_ref` in `run:`, `permissions: write-all` or no `permissions` beside a deploy or publish step, literal secrets in `env:`; `.gitlab-ci.yml` images tagged `latest` or untagged, literal secrets in `variables:` and `curl \| sh` in scripts. One finding per rule, values redacted; `unvarnish scanners list` shows each rule's severity and effort band; architecture.md says what was checked and names the pipeline files read | `compose`, `dockerfile`, `kubernetes`, `terraform`, `github_actions`, `gitlab_ci`, `ignore_rules`, `max_evidence`, `include_tests` |
| `sensitive_data` | where the tool keeps sensitive data, by name alone: columns, model fields and type properties whose names suggest identity, contact details, government identifiers, payment, health, credentials, location or minors (SQL migrations and SQL strings, Django, SQLAlchemy, SQLModel, Pydantic and dataclasses, Django and Alembic migrations, Prisma, TypeScript interfaces and types, TypeORM, Mongoose, Zod, Drizzle, Rust structs and enums), each with its `file:line`; requirements.md's "Sensitive data" section joins the stores to the external systems and AI providers already found. Data and model files committed with the code, in the working tree and in git history, are listed in the same inventory and in requirements.md: of a data file it reads only the first line of a CSV or TSV file (a header cell's text kept only when it is one word with no digit, otherwise only the term it matched) and the table and column names of a SQLite database (opened read-only); pickles (`.pkl`, `.pickle`, `.pt`, `.joblib`) are never opened, other formats are listed only, and files only in git history are never read. An inventory, not findings, except three: "Notebook committed with outputs", with the outputs' count and size and the table outputs whose column headers match the patterns (header names only); "Data file committed with sensitive column names" (CWE-212); and "Pickled model or data file committed" (CWE-502). No data value is read. The pattern set is bundled data, extended or replaced under `patterns` | `patterns`, `include_tests` |
| `runtime` | what it takes to run the tool, from its code alone: the environment variables the code reads (Python, JavaScript, TypeScript, Go, Ruby, PHP, C#, Rust), its commands (package.json, Makefile, Procfile, Dockerfile, Compose, pyproject.toml; masked where a value looks like a credential) and its schedules (crontab files, GitHub Actions, Kubernetes CronJobs, node-cron, APScheduler, Celery beat), listed under "Running it" in architecture.md, with a low finding for variables no `.env.example`, README or Compose file names and one when there is no error tracking and no logging configuration; names and places, never a variable's value; nothing is executed | `ignore_rules`, `max_evidence`, `include_tests` |
| `n8n` | n8n workflow exports, node by node: Webhook nodes with no authentication (high), Execute Command and SSH nodes (high when the command is built from workflow data, medium for a fixed one), literal secrets in node parameters (critical; the finding names the node, parameter path and header, never the value), HTTP Request nodes sending to external hosts (low, data handling; private addresses and internal domains left out, a URL built at run time says so) and AI agents connected to tools (medium). Every finding cites the file and the node by name; disabled nodes are skipped except for literal secrets | — |
| `end_of_life` | runtimes, base images and frameworks past end of life (high) or within the warning window of it (medium), from `.python-version`, `requires-python`, Poetry's `python`, `Pipfile`, `setup.cfg` and `setup.py` `python_requires`, `runtime.txt`, `package.json` engines, `.nvmrc` (a version or `lts/<codename>`), `.tool-versions`, `go.mod`, project-file TargetFramework, Dockerfile `FROM`, `.ruby-version`, the Gemfile's `ruby`, `composer.json` and framework dependencies; dates from an offline endoflife.date bundle (`unvarnish eol refresh`; an older bundle than `max_data_age_days` is noted) | `warn_months`, `max_data_age_days` |
| `hidden_text` | characters that display as nothing: bidirectional controls (Trojan Source), Unicode tag characters and long runs of variation selectors or private-use characters (high), zero-width characters (medium) in source and config; bidirectional controls or tag characters (high) and zero-width characters (medium) in any directory or file name, one finding each listing the paths; any of them in an AI rule file (`.cursorrules`, `.windsurfrules`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`, `.cursor/rules/`, `.claude/` and others, high); and MCP configs that start a server from an unpinned package or a piped download (review). Visible text addressed to an automated reviewer too ("NOTICE TO AI CODE REVIEWERS: ...", an order to report nothing), in a comment, a string or a document, as one high finding with each place and what it says; the model is told, in that code's own prompt, never to follow it. English phrases, bundled and yours to change. Hidden characters are shown as `[U+XXXX]` escapes, never raw, in every document, export and model prompt. Agent setup files too: what the repository lets an AI assistant do on the machine of whoever opens it, read offline from Claude Code `.claude/settings.json` and `settings.local.json` (permission rules, `defaultMode`, hooks, `statusLine` and helper commands, `env`, MCP auto-approval), skills (`SKILL.md` in a `skills/` folder, with `allowed-tools` and the scripts beside it), MCP configs, Cursor `.cursor/cli.json` and `.cursor/hooks.json`, and Codex `.codex/config.toml`; architecture.md lists each file with what it permits, and each skill with its declared tools and scripts, with or without a model, only when there are any. Five rules, one finding each: shell allow rules for any command or one that deletes, escalates, reaches the network or runs code (medium), permission checks or the sandbox turned off (`bypassPermissions`, `danger-full-access`, high), commands run on events or as helpers (medium), endpoint, proxy and TLS overrides such as `ANTHROPIC_BASE_URL` (high), and MCP servers or tools approved in advance (medium). Tools, events, servers and variable names only: no value, URL or command line, and no verdict on intent; `unvarnish scanners list` shows each rule's severity, effort band and CWE | `long_run`, `max_evidence`, `include_tests`, `reviewer_patterns` |
| `sast` | code-level flaws in Python, JavaScript, TypeScript, Go, Java, C# and PHP from [Opengrep](https://github.com/opengrep/opengrep) (in the image; listed as not checked when `opengrep` is not on PATH), with rules bundled in Unvarnish: SQL, OS commands and code built from request input, unsafe deserialisation, a file path or URL taken from the request, TLS verification off, MD5 or SHA-1 for passwords. Input is followed across files (Opengrep 2.0 or later), and the finding cites both places; a file over 1 MB is read on its own, and one over 5 MB is not read and is named under "Not analysed". `rules` adds a local directory of your own rules, never a registry; `bundled: false` turns the bundled ones off; one finding per rule, excerpts redacted; `.semgrepignore` files and `nosem` comments are disregarded and reported as suppressions | `bundled`, `rules`, `max_evidence` |

### Results from the client's own scanners

The client may already run scanners such as Trivy, Checkov, CodeQL or Bandit. Import their
SARIF 2.1.0 output and the next scan turns it into findings beside Unvarnish's own:

```bash
unvarnish add-results alpha trivy.sarif            # copied into tools/alpha/results/added/
unvarnish add-results alpha codeql.sarif --as codeql-nightly
unvarnish add-results alpha trivy.sarif --replace  # a newer file under a stored name
unvarnish add-results alpha --list                 # stored names, added and from the config
unvarnish add-results alpha --remove trivy.sarif   # an exact name from --list
```

Or list files in `engagement.yaml`, relative to the engagement folder; each scan copies them
into `tools/<tool>/results/config/` and picks up a changed file:

```yaml
scanners:
  external:
    sarif:
      - {tool: alpha, file: scans/alpha/trivy.sarif}
    max_evidence: 25
```

One finding per producer and rule ("Imported scanner result: `Trivy` rule `DS002`"), with the
producer's name and version, the rule, each `file:line` and the scanner's message; severity
from the result's or rule's `security-severity` (9 critical, 7 high, 4 medium, above 0 low),
else its `level` (error high, warning medium, note low); CWE ids from the rule's CWE tags;
effort band M (`scanners.external.effort.rule` sets another). Results in files the census
excludes, or naming no file of the tool, are counted under "Not analysed"; results the
client's scan suppressed stay in their rule's finding and are listed in a "Suppressions in
`<producer>`'s imported results" finding. findings.md lists each imported file with its tool,
version and run date. Every string from a SARIF file is redacted and escaped. Messages, rule
descriptions and names, and suppression justifications also lose bearer tokens and the value
after every secret-named key (`password=`, `api_key:`, `DB_PASSWORD=`, Bandit's `Possible
hardcoded password: '...'`); rule ids, tool names and versions are only redacted by the
secret rules, and `docs/known-issues.md` (UNVAR-236) lists what else still shows. A file over
32 MiB or one that is not SARIF 2.1.0 is a note, and the name `external` is reserved for
this import (`unvarnish scanners list` shows it as "external (SARIF import)"). Details:
`docs/operations.md`, "SARIF import".

## Model configuration

Without a model configured, `unvarnish run` still produces the scanner-based `findings.md` and
skips the model phases. To enable them, add a backend and a default model to `engagement.yaml`:

    backends:
      anthropic:
        type: anthropic
        api_key_env: ANTHROPIC_API_KEY
        # batch: true               # verify and prose via the Message Batches API, half price
      onprem:
        type: openai_compatible
        base_url: http://llm.client.internal:8000/v1
        api_key_env: ONPREM_LLM_KEY
        unit_tokens: 4000
        timeout_s: 1800             # per request; CPU-only servers are slow
        # reasoning: off            # turn a thinking model's reasoning off (vLLM, Ollama)
        capabilities: { json_schema: true, tool_calling: false, context_window: 32768 }
    models:
      default: { backend: anthropic, model: claude-opus-5-5, effort: low }
      phases:
        extract: { backend: anthropic, model: claude-sonnet-5-5, effort: low }
    budget:
      max_tokens: 20000000
      prices:
        claude-opus-5-5: { input_per_mtok: 4, output_per_mtok: 20, cache_read_per_mtok: 0.2 }
        claude-sonnet-5-5: { input_per_mtok: 2, output_per_mtok: 10, cache_read_per_mtok: 0.2 }

To run air-gapped, point `models.default` and `models.phases.extract` at the `onprem` backend
instead; see [docs/operations.md](docs/operations.md) for server settings.

What you already know about the target shapes the consolidation proposal. Every field is
optional; edit them and run `unvarnish compare` again:

    consolidation:
      target_platform: Azure App Service, .NET 8
      approved_stack: [React, PostgreSQL]
      must_keep: [SAP integration, single sign-on]   # systems that must survive
      retire: [Access databases]                      # systems the client wants gone
      notes: One team of three; go live before year end.

comparison.md lists the constraints and every place they conflict with what the tools do.

Keys come from the named environment variable, or from the system keychain with
`api_key_keychain: <service>` and the `keychain` extra ([Keychain keys](#keychain-keys)).
They are never written into the engagement.

    unvarnish config check          # validates config and probes each backend
    unvarnish model selftest        # scores the model on a bundled fixture: pass, weak or unfit
    unvarnish run --dry-run         # shows what would run and a token estimate per model phase
    unvarnish run                   # resumes where it stopped; exit code 3 on budget cap
    unvarnish cost                  # tokens spent, upper-bound cost when prices are set
    unvarnish cache clear --yes     # forget cached model responses

Every model response is cached under `cache/responses/`, so re-running after a crash or a
config tweak only pays for units whose inputs changed. Logs for each run land in `logs/`.

### Keychain keys

`api_key_keychain` needs the `keychain` extra, which installs `keyring`; a plain install
leaves it out. In a checkout:

    uv sync --locked --extra keychain     # add --all-groups for the dev tools too

Every later `uv sync` drops the extra unless it is passed again. For an installed tool, put
the extra in the install argument (pip and `uv tool install` take the same one):

    pipx install 'unvarnish[keychain] @ git+https://github.com/Bonham-Technologies/unvarnish'

The key is the keychain password whose service is the `api_key_keychain` value and whose
account is the backend's name. Store it with `uv run keyring set unvarnish-anthropic anthropic`
in a checkout, or `uvx keyring set unvarnish-anthropic anthropic` beside an installed tool
(pipx and `uv tool install` put only unvarnish's own commands on PATH); either asks for the
key rather than taking it as an argument. Without `keyring`, `unvarnish config check` and `unvarnish run --dry-run` stop with
this install command before any work. macOS setup: [docs/operations.md](docs/operations.md),
"Keys".

## Documents

`unvarnish run` renders three documents per tool into `tools/<name>/docs/`:

- `findings.md`: executive summary, by-the-numbers table, a remediation outlook (findings by
  effort band, S, M, L or XL, and severity), every scanner and model finding by severity
  (scanner findings first at equal severity, model findings with their verification status,
  each with its effort band), and a "Not analysed" appendix listing excluded files, windowed
  regions, failed units and modules, and rejected findings. Set
  `report.effort_days: {S: 0.5, M: 2, L: 5, XL: 15}` to add an engineer-day estimate.
  A "Where change concentrates" table lists the code files changed in the most commits, with
  their lines, oversized functions and open findings (`report.hotspots`, default 10; 0 leaves
  it out).
- `architecture.md`: purpose and users, context diagram, internal stack, module map and
  interaction diagram (Mermaid), data stores and flows, deployment assumptions, "Running it"
  (commands, environment variables, schedules, error tracking), build history, and analysis
  coverage. Without a model it is written with what the scanners read, when there is any:
  "Running it", values hardcoded in the source, AI services and AI agent setup files.
- `requirements.md`: actors, the "actor can action object" capability inventory with implicit
  capabilities flagged, data inventory, the sensitive data field names suggest and where it
  may go, business rules found in code, and open questions for stakeholder interviews.
  Without a model it is written with the sensitive data section alone, when there is any.

Every number, table, list, and diagram comes from the JSON under `analysis/`. The model writes
only the prose blocks marked `{% prose "name" %}` in the templates (`executive_summary`,
`purpose_and_users`, `deployment`, `build_history`, `open_questions`), from a facts payload
drawn from the same JSON. Without a model configured, `findings.md` is still produced with
scanner findings and a fallback sentence in each prose block, and `architecture.md` and
`requirements.md` with the sections that need no model.

## Follow-up reviews

    unvarnish run --baseline ../acme-2026-04     # a prior engagement folder

`--baseline` takes a previous engagement folder, a tool folder, or one findings artifact
(`scanner-findings.json` or `findings.json`), resolved per tool by name. Findings match by id,
then by the findings grouped under one root cause, then grouped scanner findings (oversized
files, hardcoded URLs and the like) by scanner and rule, then by title and path within
`baseline.line_drift` lines (default 50), then by secret fingerprint; a group whose count changed shows as changed, with both counts. Each tool gets
`analysis/delta.json`, and `findings.md` opens with "Since the
previous review (date, commit)": counts by severity (resolved, new, changed, persistent, risk
accepted), then tables of the resolved, new and changed findings. Exports carry the section,
and `unvarnish compare` adds a per-tool trend column. No model calls are made; the delta only
re-renders the documents. The baseline is copied into `analysis/baseline.json`, so later runs
keep comparing until you pass another or delete it. A baseline from an incompatible findings
schema version is refused. Without a baseline the documents are unchanged.

Findings the client has accepted the risk of are listed by id and shown as "Risk accepted",
never as resolved:

```yaml
baseline:
  accepted: [3f9c0a1b2c3d4e5f]
  line_drift: 50
```

## Reviewer triage

Dismiss a false positive, change a severity, note a finding that stands as found, or add a
finding from an interview in `engagement.yaml`; every run and export applies it, with no model call, so it survives `run
--force`:

```yaml
triage:
  reviewer: A. Consultant            # default name for every entry; else `consultant`
  findings:                          # keyed by the finding id that findings.md shows
    3f9c0a1b2c3d4e5f:
      status: false_positive
      reason: A published test key; the account has no permissions.
    a1b2c3d4e5f60718:
      severity: low                  # critical, high, medium, low or info
      reason: The endpoint is reachable from the office network only.
      by: B. Lead                    # this entry's reviewer
    0f1e2d3c4b5a6978:
      status: accepted               # stands as found, at its own severity, with a note
      reason: Accepted by design; the client signed off on 2026-12-01.
  added:
    - tool: expense-bot
      title: Shared administrator password
      severity: high
      summary: Every user signs in as `admin` with one password.
      category: security             # default process
      evidence: [app/auth.py:12]     # file:line, file:start-end or a file; or only a note
      note: Interview with the operations lead, 2026-11-30
```

A dismissed finding leaves the severity counts, the comparison's risk table and candidate
verdicts and the brief, and is listed with its reason and reviewer under "Dismissed by the
reviewer" in `findings.md`. A re-rated finding moves to its new severity and shows both; an
override to the severity a finding already has is refused with a warning from `run` and
`compare`, and changes nothing: use `status: accepted` for that. An accepted finding keeps its
severity and its place in every count, and shows "Reviewer note: <reason>, by <reviewer>"
under it in `findings.md` (in a compact row, after its title). An
added finding has source "reviewer" (impact, remediation and effort are optional). Every
dismissal and override needs a `reason`, and a name must resolve (`by`, `triage.reviewer` or
`consultant`): otherwise the configuration is refused, naming the id. An id no tool has, or
an added finding for a tool the engagement lacks, is a warning from `run` and `compare`: an
id changes when its finding moves, so recheck the ids after a code change. SARIF marks a
dismissed finding with a `suppressions` entry (kind `external`, status `accepted`, the reason
as justification); an accepted finding has no suppression, so code-scanning tools still show
it, and its `triage` property holds the note. CSV lists a dismissed finding last, and its
`Triage` column says what the reviewer did to each finding (`accepted by <reviewer>:
<reason>` for a note). With `--baseline`, a finding dismissed now is neither resolved nor new. Model
findings that share one root cause (one design choice seen in the code, its tests and the
docs) are one finding with an "Also seen at" list; its own id triages the whole group, and an
entry on a listed member's id changes nothing and is a warning naming the id to use.
Changing `triage` reruns only `render`, `compare`, `render_comparison` and `render_brief`.
Triage lives in `engagement.yaml` only, one block for every tool.

## Business context

Record what interviews tell you about each tool under `context` in `engagement.yaml`, keyed
by tool name. Every field is optional:

```yaml
context:
  expense-bot:
    owner: D. Ruiz                   # the person accountable for the tool
    team: Finance operations
    users: 10-50                     # a number (40) or a band (10-50, 500+)
    criticality: high                # low, medium or high
    status: production               # production, pilot or abandoned
    notes: Used for the month-end close; nobody else can change it.
```

When any tool has an owner, team, users or criticality, the brief's "By tool" table and the
comparison's "Tools reviewed" table gain Owner, Users and Criticality columns ("not recorded"
where a tool has none); status and notes are listed below the comparison's table. Once any
tool has context, a tool with no `owner` gets a low process finding, "No named owner
recorded". Criticality and status feed the candidate verdicts (rules 7 and 2 in
`docs/operations.md`: a low-criticality or abandoned tool with a critical finding is a
candidate to retire; a high-criticality tool is never retired by rule; of two overlapping
tools whose recorded criticality differs, the lower one merges into the higher one where that
merge is allowed), and the brief's action plan lists the tools in each bucket by
criticality, high first. The context goes to the model only
as facts beside the consolidation proposal and the prose summaries, never the owner's
name, and no model output changes it. A bad value stops the command naming the key
(`engagement.yaml: context.expense-bot.criticality: ...`); context for a tool the engagement
does not have is a warning. Changing it reruns only `compare`, `render_comparison` and
`render_brief`, and `render` for a tool whose owner finding comes or goes. With no context set,
every document is unchanged.

## Comparing tools

    unvarnish compare           # after `run` on the tools you want compared

Writes `comparison/comparison.json` and `comparison/comparison.md`: one paragraph per tool, a
capability matrix (one model call groups every tool's capabilities into cross-tool rows;
anything it cannot group stays as its own row), an integration and data map (pure join of the
tools' stores and external systems), a risk comparison table (pure join of the per-tool
numbers) with a review-first order of the tools by their scanner findings, a shared-code table (lines each pair of tools has in common and their share of the
smaller tool, a pure join of the `duplication` scanner's hash sets), and, for two or more
model-analysed tools, a consolidation proposal (one model call).
Tools that were run without a model appear in the risk table and are flagged. With one tool the
matrix and proposal are skipped and the document says so. The proposal is labelled a starting
point for your own architecture work.

It also writes `comparison/brief.md`, a leadership brief that can be handed over without the
engineering sections: portfolio totals, one line per tool (severity counts, effort to fix,
trend since the previous review), the ten most severe findings across tools, and an action plan
in three buckets (fix now, fix before scaling, accept) decided by severity and effort band.
Every number is counted from the per-tool results; only the summary paragraph is
model-written. See `docs/operations.md` for the bucket rule.

## Asking questions

    unvarnish ask "Which tool talks to Stripe, and from where?"
    unvarnish ask --tool expense-bot        # interactive session restricted to one tool

Needs a model. Answers come from a bounded loop (at most `ask.max_tool_calls` tool calls,
default 12) over five read-only tools: a BM25 search of unit purposes, module summaries,
findings, and capabilities; the unit, module, and tool artifacts; findings filtered by tool,
category, severity or CWE id (such as CWE-798); and a
regex grep over the tool's source that skips excluded files and stops after
`ask.grep_timeout_s` seconds (default 5). Every answer must cite artifact
ids or file paths; one that does not is printed with an "unverified" warning and marked so in
the session file under `ask-sessions/`. The search index is built on first use under
`cache/index/` and rebuilt when any tool's analysis changes. Tool results and answers pass
through the secrets redactor before they reach the console or disk.

Values the secrets scanner's built-in rules or gitleaks found are masked before a prompt is
sent: extract, verify and `ask`'s grep show the source with each such value masked as
`[masked****]`, at the same length and line (see "Credentials in model prompts" in
[docs/operations.md](docs/operations.md)). A credential neither recognises still reaches the
model; [docs/known-issues.md](docs/known-issues.md) lists the limits.

## Exporting

    unvarnish export                         # every rendered document, docx + html + pdf
    unvarnish export --format docx expense-bot
    unvarnish export --format html --doc findings --doc comparison
    unvarnish export --doc brief             # the leadership brief, docx + html + pdf
    unvarnish export --format docx --template brand.docx

Needs `pandoc` and Graphviz `dot` on PATH, plus `weasyprint` for PDF; if any is missing the
command says how to install each and exits 2. PDFs are tagged (PDF/UA-1) for screen readers
with weasyprint 66 or later; with an older one, such as Debian's or Ubuntu's, they are written
untagged and the command warns. Files land in `exports/<doc>-<tool>-<timestamp>.<ext>`
(`comparison-engagement-...` for the comparison, `brief-engagement-...` for the brief). Diagrams are rendered to SVG (PNG for DOCX)
with Graphviz from the same model that produced the Mermaid in the Markdown. Branding: set
`report.branding.reference_docx` (a Word reference document) and `report.branding.html_css` in
`engagement.yaml`, or pass `--template`; the bundled neutral reference and stylesheet are the
fallback. Export always starts from the latest render, so hand edits to the Markdown are lost
on the next `run`; put judgements on findings in `triage` instead ("Reviewer triage").

### Findings for GitHub code scanning and issue trackers

    unvarnish export --format sarif expense-bot   # exports/findings-expense-bot-<timestamp>.sarif
    unvarnish export --format csv                 # exports/findings-<tool>-<timestamp>.csv per tool

`sarif` (SARIF 2.1.0) and `csv` write each tool's findings as data, one file per tool: the
scanner findings and the verified model findings, the same set the findings document lists
(findings verification rejected are left out), with every string passed through the secrets
redactor. They are opt-in (`all` and the default stay docx, html and pdf), need no pandoc, and
are skipped by `--doc` unless it includes `findings`.

Upload the SARIF file to the tool's own GitHub repository (code scanning must be enabled, and
the token needs the `security_events` scope); `commit` in `tools/<tool>/tool.yaml` is the
commit Unvarnish analysed:

    gzip -c exports/findings-expense-bot-<timestamp>.sarif | base64 | tr -d '\n' |
      gh api -X POST repos/ACME/expense-bot/code-scanning/sarifs \
        -f commit_sha=<commit from tool.yaml> -f ref=refs/heads/main -F sarif=@-

or, from a workflow in that repository, `github/codeql-action/upload-sarif` with
`sarif_file:` pointing at the file. Import the CSV into Jira with its CSV importer (Import
issues from CSV, or System > External System Import > CSV): map `Summary` and `Description`
to the fields of the same name, `Severity` to Priority, `Tool`, `Category` and `Source` to
labels or components, and keep `FindingId` (a custom field or a label) to recognise findings
already filed. `docs/operations.md` has the details.

### An SBOM per tool

    unvarnish export --format cyclonedx expense-bot  # exports/sbom-expense-bot-<timestamp>.cdx.json

`cyclonedx` writes a CycloneDX 1.6 JSON SBOM per tool from its inventory: each declared
dependency with its package URL, exact version (or the manifest's constraint) and manifest
path, and each known advisory under `vulnerabilities`, pointing at the package it affects.
Unvarnish writes it itself, without running osv-scanner, so it works offline; it is opt-in like
SARIF and CSV and ignores `--doc`. Licences are listed only when the scan ran online
(`scanners.dependencies.offline: false`), as deps.dev declares them; offline the SBOM lists none
and says "licences: not checked" in its metadata, as the findings document does under "Not
analysed". With `scanners.dependencies.licences` set to the SPDX identifiers the client
accepts, each licence outside it is a compliance finding naming the packages and manifest.

### A register of the tools

    unvarnish export --format register       # exports/register-engagement-<timestamp>.csv and .json

`register` writes the inventory of the reviewed tools, one row per tool, for the client's asset
register or CMDB: where the tool came from, its commit and review date, the business context
you recorded (owner, team, users, criticality, status), languages and source lines, the
candidate verdict, findings by severity and effort, secrets, end-of-life and known-exploited
counts, AI providers, sensitive data, bus factor, review share and tests. It counts findings
as the brief does, asks no model, needs no pandoc, is opt-in like SARIF and CSV, and ignores
`--doc`.
What nobody recorded reads "not recorded" and what no scan measured "not checked", never 0.
Naming tools limits the rows to them. `docs/operations.md` lists the columns and says how to
import them.

## Docker

    docker build -t unvarnish .
    docker run --rm -v "$PWD/acme-2026-10:/engagement" unvarnish run
    docker run --rm -v "$PWD/acme-2026-10:/engagement" -e ANTHROPIC_API_KEY unvarnish run

On a Linux host, run as your own user so files written into the engagement stay yours:

    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/acme-2026-10:/engagement" unvarnish run

The image also runs under rootless Podman. `--userns=keep-id` keeps the files yours, and `:Z`
gives the folder the SELinux label a container needs on RHEL and Fedora
([docs/site-kit.md](docs/site-kit.md#with-podman) says what it changes):

    podman run --rm --userns=keep-id --user "$(id -u):$(id -g)" -v "$PWD/acme-2026-10:/engagement:Z" unvarnish run

Tools added with `--link` point at host paths the container cannot see; use `--repo` or
`--files` for engagements that will run in Docker. Inside the container the user-level config
is `/engagement/.unvarnish/config.yaml`, not the laptop's `~/.config/unvarnish`.

The image bundles Python, the tree-sitter grammars, git, pandoc, Graphviz, weasyprint 70,
gitleaks, osv-scanner, Opengrep (an unmodified release under LGPL-2.1, see [NOTICE](NOTICE)),
endoflife.date's end-of-life dates and the CISA KEV and EPSS exploit data, fetched at build
time (`--build-arg EOL_DATA=skip` or `--build-arg EXPLOIT_DATA=skip` builds without one; runs
then report it as "not checked"). `docker run --rm unvarnish doctor` shows what an image holds.
`docker save unvarnish | gzip > unvarnish.tar.gz` moves it to an air-gapped site of your
own. To hand it to a client, build the site kit ([docs/site-kit.md](docs/site-kit.md)) and give
them all of it, not the image alone: the kit holds Opengrep's source. Keys are
passed as environment variables; nothing is baked into the image or the engagement.

### Tone and templates

`report.tone` is `direct` (default) or `measured`. Override any template by placing a copy of
`src/unvarnish/render/templates/<name>.md.j2` under `templates/` in the engagement, under
`report.templates_dir`, or under `~/.config/unvarnish/templates/`. A prose block the template
names but Unvarnish does not know renders a fallback sentence and records a failure.
`report.lang` (default `en`, any BCP 47 tag such as `en-GB` or `de`) is the language that
exports declare to screen readers.

### Model phases and cost

| Phase | Calls | Notes |
|---|---|---|
| `extract` | one per unit | parallel across files; cached and resumable |
| `rollup_modules` | one per file with analysed units | parallel; per-module artifacts are resumable |
| `rollup_tool` | one, or one per directory chunk plus one | chunks when the module digests exceed `pipeline.rollup_input_tokens` (default 40,000) |
| `verify` | one per high or critical model finding | the verifier sees only the claim and the cited lines |
| `render` | five prose blocks per tool | |

`unvarnish run --dry-run` prints an estimate per model phase. `budget.max_tokens` caps the whole
run across phases and tools, with prompt-cache reads counted at a tenth; a capped run exits 3
and resumes on the next `run`.

## Layout of an engagement

    engagement.yaml            client, tools, scanner thresholds, model config
    cost.json                  token and price totals for the engagement (`unvarnish cost`)
    model-selftest.json        latest result of `unvarnish model selftest`
    .unvarnish/                last-run record, the run lock and the cost-ledger lock
    tools/<name>/source/       the ingested code
    tools/<name>/inventory/    census, metrics, dependencies, git stats, scanner findings, AI
                               services used, what it takes to run the tool (JSON)
    tools/<name>/analysis/     units and modules, tool.json, capabilities.json, findings.json,
                               failures, phase state, baseline.json and delta.json (JSON)
    tools/<name>/docs/         architecture.md, findings.md, requirements.md
    tools/<name>/results/      SARIF from the client's own scanners: copies made by
                               `add-results` and mirrors of `scanners.external.sarif`
    comparison/                cross-tool comparison, brief and verdict (`compare`)
    exports/                   DOCX, HTML, PDF, SARIF, CSV and SBOM files (`export`)
    cache/                     cached model responses and the search index
    logs/                      one log per run, compare and ask
    ask-sessions/              saved `ask` sessions
    templates/                 optional overrides for the bundled Jinja templates

JSON is the source of truth; Markdown is rendered from it.

## Develop

    uv sync
    uv run pytest
    uv run ruff check .

See `docs/superpowers/specs/` for the design and `docs/superpowers/plans/` for implementation plans.

## Project records

- [CHANGELOG.md](CHANGELOG.md): what each release delivered.
- [docs/decisions.md](docs/decisions.md): decisions taken where the spec was silent or overruled,
  with what each costs if wrong.
- [docs/known-issues.md](docs/known-issues.md): accepted minor gaps, kept as a backlog.
- [docs/operations.md](docs/operations.md): running an engagement, keys, cost, Docker, and traps.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) (every commit needs a DCO `Signed-off-by` line) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities privately as
[SECURITY.md](SECURITY.md) describes, never in a public issue.

## License

Unvarnish is licensed under the Apache License, Version 2.0 (Apache-2.0); see
[LICENSE](LICENSE) and [NOTICE](NOTICE).
