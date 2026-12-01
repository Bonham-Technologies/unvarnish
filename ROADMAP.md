# Roadmap

What we are working on, what comes next, and what shipped recently. It is refreshed by
hand from our tracker each week; dates are not promises.

## Now

- unvarnish.tech moves onto the shared Bonham Technologies design system, and the site
  names unvarnish.tech as its canonical address everywhere (links, previews, sitemap).
- The leadership brief never carries a table a model wrote into its summary.
- Candidate verdicts never propose merging into a tool whose analysis is incomplete, and
  say when a merge candidate is missing.
- Dependency inventory fixes: packages whose names start with "http" (httpx, httplib2)
  are no longer dropped, and pinned requirements with an environment marker or `--hash`
  keep their version in the SBOM.

## Next

- CWE identifiers on findings, carried into the documents, CSV and SARIF.
- Sturdier documents: file names with a backtick or pipe stay in their table cells, the
  brief's tables get row headers for screen readers, and the low-findings note points to
  the right file.
- Hidden-text detection also checks file names for bidirectional overrides and tag
  characters.

## Recently shipped

- Version 0.1.1, with a release workflow that publishes SHA256SUMS, build attestations
  and an SBOM.
- `unvarnish doctor`: before an air-gapped trip, see which offline data is present, how
  old it is, and what the report won't be able to check. The image and site kit now carry
  the exploit data.
- Deployment exposure: each tool's Compose, Dockerfile, Kubernetes and Terraform files are
  read for how it would really be reachable once deployed.
- A sensitive-data section in each requirements document: the personal or regulated data
  a tool's field names suggest it holds, and where that data leaves the tool.
- A rule-based verdict for each tool in the comparison (keep, fix, replace, retire or
  merge), with the facts that drove it.
- `unvarnish model selftest`: find out in minutes whether an on-prem model is good enough
  for the analysis, before a billed run.
- Exact resolved versions in the SBOM and dependency inventory, read offline from
  lockfiles.
- Credentials in URLs are masked in dependency files, the SBOM, model text and excerpts.
- `export` warns when the comparison or leadership brief is older than the per-tool
  results; a damaged exploit-data file costs a note, not the run.
- A two-page leadership brief across every tool: the portfolio, its top risks and a
  three-bucket action plan.
- Optional Opengrep scanning with your own rules, offline; a record of where each tool
  calls AI services, with four OWASP LLM checks; hidden-text detection for invisible
  Unicode and bidirectional controls.
