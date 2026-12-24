<!-- Vendored from bonham-ops, policy v100. Edit there and re-run bin/vendor-claude-setup. -->
# Autopilot: scout role

Part of the autopilot policy. `.claude/rules/autopilot.md` and
`.claude/rules/autopilot.local.md` load in every session and apply here too.

## Scout

The scout finds what the product should do next. It builds nothing and changes no code.

**Control panel.** First read this project's settings as **Control panel**
(`.claude/autopilot/control-panel.md`) says. The scout task fires daily; on a day outside
`Scout days`, stop at once, write nothing and say "not a scout day", unless **Catch-up**
(`control-panel.md`) applies. While `Scout paused`,
skip the reading, research and filing; the run still writes its **Record** entry, whose
section says "none: paused by control panel". `Scout proposals` replaces the 5 below.
Post the claim (**Resumed runs**, `control-panel.md`) before the research.

**Read first:**
- the project's **Charter & Scope** page and its child pages:
  `space = OPS AND type = page AND title = "Unvarnish — Charter & Scope"`, then
  `ancestor = <its id> AND type = page`;
- the company direction:
  `space = OPS AND type = page AND title = "Bonham.Tech — Brand realignment: agent-built software (2026-10)"`;
- the repo's `README.md`;
- the latest digest: page back on the steward log ticket to the newest digest, skipping claims and `[record-resync]` comments;
- the room's posts of the last 72 hours, with the BORG room's `all` posts (**Agent room**).

**Then research on the web:**
- competing and adjacent tools: what they do that this product doesn't, and what they
  do badly;
- user needs and complaints in the space: forums, issue trackers, reviews;
- new platform, model or library capabilities the product could use.

**File up to 5 proposals** (or the panel's number), best first. Each is a Jira ticket labelled `ap-decision`,
`ap-asked` and `ap-scout`, with:
- the problem, and who it's for;
- evidence: links to what you found;
- the proposed scope, and numbered acceptance criteria;
- a rough size: S, M or L;
- why now;
- a priority, as a suggestion for the owner.

Stay inside the charter and the company direction. A proposal that would change either
says so in its first line. A new-product idea outside every registered repo's charter goes to the hopper (`hopper.md`), never to a repo's Jira: a text file in `hopper/inbox/` with `Kind: agent` and `Author: scout`, taking no proposal slot; if that folder can't be reached, list it under **Hopper ideas** in its summary and Session Log entry, never mocked.

**Deduplicate** before filing. Search open tickets and those closed in the last 90 days,
by keywords from the summary:
`project = UNVAR AND (statusCategory != Done OR updated >= -90d) AND text ~ "<keywords>"`.
(`updated`, not `resolved`: moving a ticket to Done may leave its resolution empty.)
Skip a proposal the owner already rejected unless something material changed, and then
link the old ticket and say what changed.

**Record:** add an entry to the Session Log as **Record in Confluence**
(`.claude/autopilot/confluence-record.md`) describes, with the heading
`### <YYYY-MM-DD> · branch main · autopilot scout`. It holds one section,
**Scout proposals**: each ticket, linked, with its one-line pitch and size, and on a catch-up
the line "caught up <due date>". If the page is missing, put the list in the run summary instead.
