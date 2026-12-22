# Autopilot: local rules for this repository

This file belongs to this repository. `bin/vendor-claude-setup` in bonham-ops created it
once and never changes it, so rules here survive every refresh of the vendored policy.
It loads in every session, like `.claude/rules/autopilot.md`.

Where this file conflicts with the autopilot policy (`.claude/rules/autopilot.md` and the
role files in `.claude/autopilot/`), this file wins, except for the hard rules
(**Always**) and the `ap-owner-merge` criteria, which it can only make stricter.

Put each rule under a heading that names the policy section it changes, such as
`## Ticket classes`, `## Steward` or `## Builder, step 2`, and say whether it adds to
that section or replaces part of it. A rule that applies only to one role is still read
by every role, so name the role.

## Ticket classes

Adds nothing for `site/`: BORG-328 replaces the BORG-70 rule (2026-11-05) that made every
change under it `ap-owner-merge`. A change under `site/`, or to a section of a doc the site is
built from (`PAGES` in `scripts/build_site_docs.py`), follows the core policy's `site/` lines
and the builder's **Site copy without a new claim**:

- No visible text added or changed, or copy where QC reports `Claims: none`: it merges once
  the reviewer and QC pass. A change to how a page looks still needs the screenshots and QC's
  finding of no brand or visual-identity change. This lifts only the `site/` reason: a diff
  that touches any other `ap-owner-merge` line, such as our hosting config in
  `site/vercel.json` (**Shipped files**, below), still waits for the owner.
- A new or changed claim, brand or visual identity, pricing, legal or privacy terms, and
  removals: it waits for the owner.

Applies to the steward when it classes a ticket, and to the builder and dependabot roles when
they build or merge.

## Shipped files (adds, every role)

Names this repository's paths for the builder's **Shipped files** (BORG-329):

- **Shipped to customers:** `Dockerfile` (the distributable image), `.dockerignore`,
  `docker/weasyprint.in` and `docker/weasyprint.txt`.
- **Our hosting:** `site/vercel.json`.
- A path this section does not name counts as hosting.

The image stays on the shipped list because merging here changes nothing we host: anything of
ours that runs it builds it at a pinned commit outside this repository, and moving that pin is
the hosting change that waits for the owner. If a merge here ever reaches our hosting
directly, those four paths count as hosting.

## Builder, step 6

Adds (owner decision on BORG-70): never merge, or turn on auto-merge for, a PR from a fork
(its `head.repo.full_name` is not this repository) or one whose author (`user.login`) is
anyone other than the owner (`mrbonha`) or `dependabot[bot]`. Label it `needs-owner`
instead. Applies to the builder and dependabot roles, and to any thread asked to merge.
