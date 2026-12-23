# Frequently asked questions

Short answers to the questions people ask first, with links to the details.

## Does my code leave my machine?

Not by default. Code goes only to a model server you configure, and dependency lookups run
offline unless you turn them on. Without a model, `unvarnish run` runs the scanners, writes a
findings document from their results and skips the model phases. With a model, code units, the
lines a finding cites and the facts behind the prose go to that backend: Anthropic's API, or an
OpenAI-compatible server, which can sit on the client's own network. With
`scanners.dependencies.offline: false`, the names and versions of declared packages are also
looked up on osv.dev and deps.dev; names listed in `internal_packages` are never sent to
deps.dev. Secret values the scanners recognise are masked before a prompt is sent. A notebook's
stored outputs are never sent to the analysis prompts; a URL, host or IP the scanners report
from an output appears in the findings, which `unvarnish ask` can read. A credential that
neither the built-in rules nor gitleaks recognise still reaches the model;
[known-issues.md](known-issues.md) lists the limits.

## Which models can it use?

Anthropic's models, or any model served over the OpenAI chat-completions protocol: vLLM,
Ollama, LM Studio or a gateway. One model can do everything, or each phase can have its own
([model configuration](../README.md#model-configuration)). The server's context length must
be at least 16k tokens. Before a billed run on a model you have not used before,
`unvarnish model selftest` scores it on a bundled fixture as pass, weak or unfit.

## Can it run with no internet at all?

Yes. Build the site kit on a connected machine: a Docker image with the tree-sitter grammars,
the scanners, offline advisory databases, end-of-life data and exploit data, plus checksums
and a runbook (`RUNBOOK.md` in the kit, [docs/site-kit.md](site-kit.md) in the repository).
At the site, Unvarnish talks only to the client's model server. `unvarnish doctor` lists
every data set and tool a run uses, with its date or version, without touching the network.
Run through [the checklist before you travel](operations.md#before-you-travel) first.

## What does it write?

Three Markdown documents for each tool: architecture, findings and requirements. Across
tools, `unvarnish compare` writes a comparison with a consolidation proposal, and a leadership
brief. Every number, table and diagram comes from the JSON analysis; a model writes only the
prose blocks. `unvarnish export` turns the documents into Word, HTML and PDF, findings into
SARIF and CSV, and dependencies into a CycloneDX SBOM ([exporting](../README.md#exporting)).

## Which languages does it read?

Code in any language. Tree-sitter grammars measure functions and split code into units for
the model, and Jupyter notebooks are read cell by cell. If a grammar cannot be loaded, the run
still finishes and the findings document notes it under "Not analysed"; after
`unvarnish grammars fetch`, a plain `unvarnish run` measures those files again.

Macro workbooks and documents (`.xlsm`, `.xlsb`, `.xls` and `.docm`) are read for their VBA
source only, module by module. Excel 4.0 (XLM) macro sheets, formulas, cell contents and a
document's own text are not analysed, so the built-in scanners do not report a secret typed
into a cell. [known-issues.md](known-issues.md) lists the other limits.

## Does it run the code it reviews?

Its scanners read the files and the git history, and the model phases read code as text. A
vetted repository's own git filter drivers never run, so a repository encrypted with
git-crypt is analysed as it is stored in git. [Before the first engagement on a
machine](operations.md#before-the-first-engagement-on-a-machine) has the details, including
the git version this relies on.

## What does a run cost?

Unvarnish is open source; what costs money is the model's usage, which depends on the model
and the size of the code. A run with no model has no model cost. `unvarnish run --dry-run`
shows a token estimate for each model phase before anything is spent, `budget.max_tokens`
caps a run (it stops with exit code 3 and resumes on the next `run`), and with
`budget.prices` set, `unvarnish cost` reports an upper-bound cost. [Cost and
time](operations.md#cost-and-time) lists measured runs.

## Does it run on Windows?

Not natively: on Windows the command stops at start-up with exit code 2. Run the Docker image
instead. Native installs need Linux with glibc 2.38+ (Ubuntu 24.04, Debian 13 or newer) or
macOS 15+ on Apple Silicon; Intel Macs and older Linux (for example Ubuntu 22.04, Debian 12,
RHEL 9) use the Docker image too, since the tree-sitter grammar pack has no builds for them.

## Are the secrets it finds shown in the reports?

No. Secret values are redacted in the findings, gitleaks results are always redacted, and
SARIF, CSV and the answers `unvarnish ask` gives pass through the same redactor. The finding
still names the file and line.

## Can I trust every finding?

Check them. Every finding cites a file and line. High and critical model findings are checked
again by a verifier that sees only the claim and the cited lines, and findings it rejects are
listed under "Not analysed" instead of being reported. Scanners can still be wrong: dismiss a
false positive or change a severity under `triage` in `engagement.yaml`, with a reason, and
every run and export applies it ([reviewer triage](../README.md#reviewer-triage)). The
consolidation proposal is a starting point for your own architecture work.

## What licence is it under?

The Apache License, Version 2.0. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
