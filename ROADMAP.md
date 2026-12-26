# Roadmap

What we are working on, what comes next, and what shipped recently. It is refreshed by
hand from our tracker each week; dates are not promises.

## Now

- A scanners-only run's architecture document lists the AI agent setup files, AI services
  and hardcoded values the scanners found, as a run with a model does.
- Each report says which version of Unvarnish and which models wrote it.

## Next

- unvarnish.tech moves onto the shared Bonham Technologies design system.

## Recently shipped

- Unvarnish's own rules look for code flaws, such as injection and unsafe calls, offline,
  and the Docker image carries the engine that runs them.
- Text in a tool's code or documents that is written to sway an AI reviewer is reported,
  and the model is told not to follow it.
- A register of the reviewed tools, one row per tool, exports to CSV and JSON.
- A folder that holds only data or documents is marked as having no source code, and the
  requirements summary counts the kinds of sensitive data that committed data files match.
- Each report says what it takes to run the tool.
- The air-gapped site kit runs under rootless Podman.
- Data and model files committed with the code (database files, CSV exports, pickles) are
  reported by their headers and schema names only, never their contents.
- One command adds every repository in a folder to an engagement, and a scanners-only
  pass ranks which tools deserve the model review first.
- The report says how many of each tool's changes went through a pull request or a second
  person, from the git history alone.
- A model bake-off: seeded fixture tools with an answer key score any model's findings,
  with the cost per reviewed tool.
- Scanner results imported from SARIF that cite a line past the end of the file get a note
  instead of a silent excerpt.
- Fewer duplication false alarms: data literals are no longer counted as copied code.
- Each tool's report says what its AI agent setup files let an agent do: permissions,
  hooks, skills and the commands that start MCP servers.
- Workflow automations exported from n8n are analysed as tools, node by node.
- Version 0.2.0.
- Excel and Word macro files are analysed as tools, from their VBA code.
- Rust: the sensitive-data scan reads Rust structs and enums, and test quality measures
  Rust tests.
- Import results from scanners a client already runs (Trivy, Checkov, CodeQL, Bandit)
  from SARIF files into the same findings, offline.
- Test quality: the report says how much each tool's tests really check, not only whether
  test files exist.
- One root cause is reported as one finding with its locations, and findings that rest on
  documentation alone are capped.
- A reviewer can note a finding as found and accepted without dismissing or re-rating it,
  and is warned when added evidence cites a missing file or line.
- Unattended one-repo reviews write a machine-readable estimate and usage record, and the
  dry run shows the extraction estimate as a range.
- Secrets are handled more carefully: every secret-named value on a reported line is
  redacted, private keys in any form are masked, placeholder URL credentials are no longer
  reported as critical, and repository text is written into reports as code, never as live
  links.
- Failed model calls are charged to the budget and the cost ledger.
- Keys kept in the system keychain work on an install made from the lockfile.
- Dependency records: npm and yarn alias dependencies are recorded under the real package
  name, and pnpm and multi-spec values are read correctly.
- Interpreter caches are reported apart from vendored code.
- Tool names in engagement.yaml are checked against the tool-name rule when it loads.
- The comparison leaves out the integration diagram when there is nothing to draw, and
  small wording slips in the generated documents are fixed.
- unvarnish.tech: a case study from running Unvarnish on its own code, install and how-to
  docs built from the repository, its own mark and icons, a branded 404 page, clearer
  titles and descriptions, and links to the other Bonham Technologies products.
- Churn hotspots, known-malware dependencies as critical findings, CWE identifiers, CI/CD
  pipeline checks, dependency trust, copy-paste measurement, Jupyter notebooks and
  reviewer triage (all in early December).
