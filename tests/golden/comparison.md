# Acme: Tool Comparison

**Prepared by:** Bonham Technologies · **Generated:** 2026-11-08 12:00 UTC by Unvarnish <version> · **Tools:** `alpha`, `beta`

> Rendered from `comparison/comparison.json`. Prose sections are model-written (stub/stub-model);
> every table and diagram is generated directly from the per-tool analysis. Tools without a model
> analysis appear in the risk table only.

## 1. Tools reviewed

PROSE Write one paragraph per tool, in the ord

| Tool | Purpose | Actors | Capabilities | Source lines | Model analysis |
|---|---|---|---:|---:|---|
| `alpha` | Tracks expenses. | admin | 2 | 3,032 | yes |
| `beta` | Tracks expenses. | admin | 2 | 3,032 | yes |

## 2. Capability matrix

| Capability | Actor | alpha | beta | Covered by |
|---|---|---|---|---:|
| Admin Can Export Report | staff | admin can export report | admin can export report | 2 |
| Admin Can Bypass Approval | staff | admin can bypass approval | admin can bypass approval | 2 |

## 3. Integration and data map

<!-- unvarnish-diagram: integration -->
```mermaid
flowchart LR
    n0[["alpha"]]
    n1[["beta"]]
    n2[("expenses db")]
    n3{{"AWS"}}
    n0 -->|"db"| n2
    n1 -->|"db"| n2
    n0 -->|"storage"| n3
    n1 -->|"storage"| n3
```

| System | Category | Tools | Details |
|---|---|---|---|
| expenses db | data store | alpha, beta | alpha: db; beta: db |
| AWS | external system | alpha, beta | alpha: storage outbound; beta: storage outbound |

## 4. Risk comparison

| Measure | alpha | beta | 
|---|---:|---:|
| Model analysis | yes | yes | 
| Files analysed | 7 | 7 | 
| Source lines | 3,032 | 3,032 | 
| Largest file (lines) | 3,008 | 3,008 | 
| Hotspot files (oversized and most changed) | 1 | 1 | 
| Automated tests | **none** | **none** | 
| Test lines per source line | 0.00 | 0.00 | 
| Test functions (no assertion / skipped) | none | none | 
| Secrets in working tree | 0 | 0 | 
| Secrets in history | 2 | 2 | 
| Client-exposed credentials / open tables | 0 / 0 | 0 / 0 | 
| AI services used | none found | none found | 
| Undocumented env vars | 1 | 1 | 
| Schedules | 0 | 0 | 
| Bus factor | 1 | 1 | 
| Top author share | 100% | 100% | 
| Reviewed (from history) | 0% (0% by pull request) | 0% (0% by pull request) | 
| Critical or high findings | 10 | 10 | 
| Findings: high | 10 | 10 | 
| Findings: medium | 7 | 7 | 
| Findings: low | 5 | 5 | 
| Cost to fix (effort bands) | 6 S · 4 M · 4 L · 1 XL; 7 not estimated | 6 S · 4 M · 4 L · 1 XL; 7 not estimated | 
| AI tooling indicators | 2 | 2 | 
| Dependency vulnerabilities | not checked | not checked | 

### Review first (scanner findings only)

The order in which to spend the model review, from scanner findings only: the most critical findings first, then high, medium and low; ties go by tool name. Model findings and info findings do not count, so a tool keeps its place when its model review runs. Review the top tools with `unvarnish run <tool>`.

| Order | Tool | Critical | High | Medium | Low | Model analysis |
|---:|---|---:|---:|---:|---:|---|
| 1 | `alpha` | 0 | 5 | 5 | 5 | yes |
| 2 | `beta` | 0 | 5 | 5 | 5 | yes |

### Shared code

Lines of code each pair of tools has in common, counted in the smaller tool (fewer lines of code compared): a join of the `duplication` scanner's hashes of runs of identical tokens (normalised lines where a language has no grammar), comments and whitespace ignored. No model is involved, and shared code changes no verdict.

| Tools | Smaller tool | Shared lines | Share of the smaller tool |
|---|---|---:|---:|
| `alpha` and `beta` | `alpha` | 3,003 | 100% |

## 5. Consolidation proposal

> This proposal is a starting point for the consultant's architecture work, generated from the
> matrix, the integration map, and the tool models. It is not a design.

PROSE Write the consolidation proposal in thre

### Union of capabilities

- export reports
- bypass approval

### Abstract requirements

| Requirement | Serves users of |
|---|---|
| Finance can export a report | alpha, beta |

### Recommended approach per capability

| Capability | Keep the approach of | Why |
|---|---|---|
| export reports | alpha | single data store |

### Gaps and conflicts

- no audit trail

### Open questions

- who owns the data?

### Candidate verdict per tool

The consultant's starting point, not a decision: each verdict comes from fixed rules over the numbers above and the consultant constraints, first match wins, and no model writes or changes it. The rules are in the operations guide under "Candidate verdicts".

| Tool | Candidate verdict | Why | Facts |
|---|---|---|---|
| `alpha` | **fix** (rule 4) | It has critical or high findings to fix before it can be relied on. | 0 critical, 10 high findings; known-exploited advisories: not checked, past end-of-life runtimes: not checked; 2 of 2 capabilities also in `beta`; bus factor 1; tests: no test code |
| `beta` | **merge** into `alpha` (rule 2) | Most of its capabilities already exist in `alpha`, which ranks ahead of it (fewer critical or high findings, then more capabilities, then listed first): merge there. The duplication scanner backs it: 3,003 lines of code, 100% of `alpha`, are in both tools. | 0 critical, 10 high findings; known-exploited advisories: not checked, past end-of-life runtimes: not checked; 2 of 2 capabilities also in `alpha`; 3,003 lines of code also in `alpha` (100% of `alpha`); bus factor 1; tests: no test code |
