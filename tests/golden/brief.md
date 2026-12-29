# Acme: Leadership Brief

**Prepared by:** Bonham Technologies · **Generated:** 2026-11-08 12:00 UTC by Unvarnish <version> · **Tools:** `alpha`, `beta`

> Every number in this brief is counted from the per-tool scanner and analysis results; only the
> summary paragraph is model-written. Each tool's findings document holds the detail behind its
> counts, and the comparison document compares the tools for engineers.

## Summary

PROSE Write a short summary for leadership acr

## Portfolio totals

| Measure | Value |
|---|---|
| Tools reviewed | 2 (`alpha`, `beta`) |
| Files analysed | 14 |
| Findings | 44 (20 high, 14 medium, 10 low) |
| Credential-like values (secrets scanner) | 0 in the working tree, 4 only in git history |
| Credentials exposed to browsers | 0 |
| End-of-life runtimes and frameworks | not checked |
| Known-exploited dependency advisories (CISA KEV) | not checked |
| Effort to fix (bands) | 12 S · 8 M · 8 L · 2 XL; 14 not estimated |

Effort bands: S up to half a day, M up to two days, L up to a week, XL weeks. No engineer-day figures were configured for this engagement.

## By tool

| Tool | Files | Critical | High | Medium | Low | Info | Effort to fix |
|---|---:|---:|---:|---:|---:|---:|---|
| `alpha` | 7 | 0 | 10 | 7 | 5 | 0 | 6 S · 4 M · 4 L · 1 XL; 7 not estimated |
| `beta` | 7 | 0 | 10 | 7 | 5 | 0 | 6 S · 4 M · 4 L · 1 XL; 7 not estimated |
| **Total** | 14 | 0 | 20 | 14 | 10 | 0 | 12 S · 8 M · 8 L · 2 XL; 14 not estimated |

## Candidate verdicts

The consultant's starting point, not a decision: fixed rules over the findings, the capabilities the tools share and the consultant's constraints. The comparison document lists the facts behind each.

- `alpha`: **fix**. It has critical or high findings to fix before it can be relied on.
- `beta`: **merge** into `alpha`. Most of its capabilities already exist in `alpha`, which ranks ahead of it (fewer critical or high findings, then more capabilities, then listed first): merge there. The duplication scanner backs it: 3,003 lines of code, 100% of `alpha`, are in both tools.

## Highest-severity findings

The 10 most severe of 44 findings across all tools.

| # | Severity | Finding | Tool | Location | Effort |
|---|---|---|---|---|---|
| 1 | high | Single-author concentration | `alpha` | whole tool | L |
| 2 | high | AWS access key ID in git history | `alpha` | `app.py` | M |
| 3 | high | Database connection string with embedded password in git history | `alpha` | `app.py` | M |
| 4 | high | Oversized file | `alpha` | `app.py:1` | L |
| 5 | high | Very large function | `alpha` | `app.py:7` | L |
| 6 | high | Single-author concentration | `beta` | whole tool | L |
| 7 | high | AWS access key ID in git history | `beta` | `app.py` | M |
| 8 | high | Database connection string with embedded password in git history | `beta` | `app.py` | M |
| 9 | high | Oversized file | `beta` | `app.py:1` | L |
| 10 | high | Very large function | `beta` | `app.py:7` | L |

## Action plan

Each finding goes into one bucket by its severity and effort band alone.

| Bucket | Rule | Findings | By tool | Effort to fix |
|---|---|---:|---|---|
| Fix now | Critical findings, whatever the effort; high findings with effort S or M, or not estimated | 14 | `alpha` 7, `beta` 7 | 4 M; 10 not estimated |
| Fix before scaling | High findings with effort L or XL; medium findings, whatever the effort | 20 | `alpha` 10, `beta` 10 | 2 S · 4 M · 8 L · 2 XL; 4 not estimated |
| Accept | Low and info findings: accept the risk on record, or fix them when the code is next changed | 10 | `alpha` 5, `beta` 5 | 10 S |
