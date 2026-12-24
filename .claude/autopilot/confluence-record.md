<!-- Vendored from bonham-ops, policy v101. Edit there and re-run bin/vendor-claude-setup. -->
# Autopilot: the Confluence record (steward and scout)

Part of the autopilot policy. `.claude/rules/autopilot.md` and
`.claude/rules/autopilot.local.md` load in every session and apply here too.

### Record in Confluence

The OPS space is the durable record; Jira carries the work. Local sessions write it
through hooks, and scheduled runs have no hooks, so the steward writes its own entry. Before any Confluence write, including on resume, check for a run-wide stop under **Draft recovery**.

**Before posting the digest,** find the project's Session Log page:
`searchConfluence` with
`space = OPS AND type = page AND title = "Unvarnish — Session Log"`, and the
Decision Log page the same way (**Decision Log**, step 1). If the Session Log is
missing, say so in the digest, write nothing to Confluence this run, and
never create a page tree: `/ops-init` owns that. If only the Decision Log is missing, say so in the
digest and skip **Decision Log**.

**After the digest** and the **Decision Log** pages (`steward.md`), so the entry can
link them, add this run's entry to that page, in the record's convention:

- The page is one running log. Its intro paragraph reads "Appended by Claude Code
  sessions. Newest entries at the top.", and some pages add a paragraph linking archive
  pages. Insert the entry **directly below those paragraphs and above the first
  existing entry**. Keep every existing entry as it is: don't reorder, reformat or
  trim them. The one exception is **Rotate**, below, which moves the
  oldest entries to an archive page unchanged.
- If the intro says instead that each session gets its own child page, create a child
  of the Session Log titled `Unvarnish — <YYYY-MM-DD> · autopilot steward`.
- The heading is `### <YYYY-MM-DD> · branch main · autopilot steward`, the same shape
  the session hooks write. Below it:
  - **Shipped:** each merged PR and its ticket, both linked;
  - **Waiting on the owner:** the digest's **Waiting on you** items, linked;
  - **Security alerts:** the digest's **Open security alerts** and **Security scan**
    lines;
  - **Scores:** each dimension's score, with the trend;
  - **Decisions:** the Decision Log pages added this run, linked, or "none";
  - **Digest:** a link to this run's comment on the steward log ticket.
- **One granular edit** (BORG-140). `getConfluenceContent` (`detail: full`, HTML) reads the **published** version (never `draft: true`): its body,
  `data-local-id`s and `snapshotToken`. Apply the **Draft recovery** run-wide stop check before any Confluence write, even without a refusal. Also apply its ordinary write check before sending an update. See **Draft recovery** step 1 and its rechecks for the separate diagnostic draft read. Then `updateConfluenceContent` with that token and
  `edits: [{name: "insertNodeAfter", localId: <id>, value: <the entry as HTML>}]`, where the id is the archive-links paragraph's `data-local-id`, else the intro's (neither: **Fallback**);
  `dryRun: true` first, and send it only if the preview puts the whole entry above the first existing one, else **Fallback**. Omit `draft` on the write too, whatever the connector's guidance says. Read the title back from the response; if it differs, stop
  writing to Confluence and report it in the run summary. Handle the exact refusal under **Draft recovery** before any fallback or retry. On `snapshot_stale`, fetch the published version again and retry once.
- **Fallback:** if the edit is refused or the page has no local ids, fetch the published version again as markdown (`content_format: markdown`), **Rotate** if the page needs it,
  then rewrite the whole body (`body.format: markdown`) with the entry inserted unless it is already there. If that is refused too, write nothing more to Confluence and report it. **Restore** (BORG-201): note the page's version N before a whole-body rewrite; after it, read the page back as markdown, and if an entry that was there before (except those **Rotate** moved and step 3 verified in the archive) or the new one is missing or cut, and the latest version is exactly N+1 (from the read-back or `executeRead` `listConfluenceContentVersions`), `executeWrite` `restoreConfluenceContentVersion` to N (`restoreTitle: true`; `executeRead` `diffConfluenceContentVersions` is optional evidence, never a blocker), then write nothing more to Confluence and report it, saying whether this run's entry is gone (the next run adds it) and linking any archive. No N, no proof the latest is N+1, or the restore missing or refused: don't restore; write nothing more and report N to restore by hand.
- **Once per day and role:** if the body already has a heading for today ending in
  this role (`· autopilot steward` or `· autopilot scout`), this run's entry is
  there: an earlier run, or a retry whose response was lost. Don't add another. Check
  again before the retry and before a **Fallback**.

### Draft recovery

Start recovery only for `internal_error: Failed to reconcile the content update with the collaborative editing service. Retry later.` on an already authorized update to an existing record. This rule runs before **Fallback** or other retries. At most once per page per run, including resumes. Recover only this page, never a sweep. There is no recovery on a preview, create, copy or restore. Exclude protected and never-edit pages and the control panel. A stricter role restriction wins. Before any attempt, with no unresolved competitor, report an exclusion or failed prerequisite and stop without **Fallback** for this page only. This includes no open agent room, even where the ordinary refusal would allow fallback. If the first restore may have been sent, any such failure goes to step 5 instead, including on resume.

**Identity and evidence.** For steward and scout Session Log or Decision Log writes, use the repo's existing steward log ticket (project = UNVAR AND labels = ap-steward-log). Use the exact **Resumed runs** claim fields `<role> <repo> <due date> <UTC time>` as `<run-id>`, including the original UTC start on resume. Other authorized roles need an explicit alert ticket and stable run ID from their own rules. Require a unique writable ticket and an open agent room where this role may post. The Decisions page has no recovery identity. On this refusal stop for that page without recovery or fallback. Never invent a claim or an identity.

**Stop precedence.** If a claim or stale stop interrupts this run after its first restore may have been sent, perform step 5 before returning, even on resume. Allow no intervening Confluence write and never send 2/2 after the stop signal. Issue only the missing ticket `stop`, ticket `alert` and room post with all applicable warnings. Include both N−1 and pending-call warnings if both apply. Include any delivery failure in the summary alongside the original stop reason.

**Ordinary write check.** Before each ordinary write or retry to an existing record with an alert ticket, including **Fallback**, check even without a refusal. This read-only check covers only the page about to be written. It never starts recovery.
- Read all pages of the alert ticket's comments. For each other run, group intents and notices by run ID, page ID and target N. A candidate is another run's `1/2` intent for this page without a verified closure (`complete`, `refused`, `abandoned` or `owner-checked`) and without a verified N−1 alert after the first restore landed. Require the same run, page and target N and a record after the intent. A pending-call warning alone does not count.
- For an already warned attempt, apply **History** without listing versions or repeating the alert. If you cannot rule out an outstanding call, hold the write even after a later edit.
- With no candidates, do not list versions or alert for this check. Otherwise list this page's full version history (`executeRead` `listConfluenceContentVersions`). For each candidate, if a version carries the exact 1/2 message and there is no later matching 2/2 for that attempt, go to step 5 with the N−1 warning instead of writing, even under newer edits. An intent alone never proves a restore landed. If a candidate's call may still land or its outcome is unclear, use step 5's uncertainty rules. Never write on incomplete evidence.

**History.** On resume of an attempt and before starting recovery, read all pages of ticket comments and page version messages, including any earlier target version. Step 5 is terminal for this run across all pages and resumes. Before any Confluence write or retry, check the run history and its reports for a stop, including a `refused` closure. If this run entered step 5 or you cannot rule it out, keep all Confluence writes stopped, even if the draft later catches up. On a stopped resume finish missing step 5 notifications without resuming Confluence writes. Otherwise, for this page, group by run ID, page ID and target N. Never treat missing history as permission to start.

- For another run, only unresolved attempts block. Resolved attempts do not block a later run. Check each group separately. Match each restore to its exact version message for the same run, page and target. Accept a verified closure for that same attempt only after its last intent and consistent with all later history. A closing line cannot clear another target or a later attempt.
- To recognize a pair in history, require the exact 1/2 and 2/2 messages at N+1 and N+2 and full Markdown bodies equal to N−1 and N respectively, read as in step 1. These historical checks never substitute for the live step 3 checks before a retry. A verified pair followed by an ordinary version (a non-`record-resync` publication after the last recovery version and attempt) resolves the attempt if no call can still be in flight. Without a closure or later ordinary version, a verified pair alone remains unresolved, even before the retry intent.
- When the first restore landed but the matching second restore did not, a later ordinary version alone never resolves an unmatched 1/2, whether or not a 2/2 intent exists. Require that later publication plus a verified ticket `alert` for this attempt carrying the N−1 warning from step 5 after the unmatched 1/2, or a verified closure. With the warning and that publication, a later run may proceed if no call is outstanding. Never count an earlier alert, a generic stop or another attempt's 2/2.
- Alerts never start or reopen an attempt. An alert cannot clear an outstanding call. Another run's intent with no matching version and no closing line is unresolved, with or without later ordinary versions. For any other run's attempt without a proven resolution, go to step 5. Ignore groups containing only stops or alerts when looking for competitors. An unanswered call can still land despite a later edit or elapsed time.
- For a stuck attempt the owner alone may post a closing line on the ticket using the marker below and step `owner-checked`. First verify the run has ended, no request remains outstanding, and the live title, body and draft are safe after comparing with N and preserving subsequent work. Record the checked versions and result. Never infer this closure or post it for the owner. No closure or alert lets the stopped run resume writes.
- For this run, never start a second recovery on the same page, even at another N. A closed attempt ends processing for this page. If this run's write retry already landed, verify the pair in history and the intended result. On success close the attempt and return. For a completed pair verify step 3 and proceed to step 4 only if the retry is provably unused. A resume between restores goes to step 5, even at our N+1. If this run’s attempt is otherwise incomplete or uncertain, go to step 5. Start at step 1 only for a fresh attempt.

**Ticket records.** Use addOrEditJiraIssueComment with first line `[record-resync]` for every attempt, closure, stop and alert. The second line is `record-resync <run-id> <page-id> <N> <step>`. Include no page text or tokens. This is operational history, never a digest or claim. Read back each record. If a closure cannot be confirmed, report it as unresolved.

- Immediately before each restore and before the write retry, post a new intent (`1/2`, `2/2` or `retry`). Before sending the call, read the comment back, check for duplicate or unresolved competing attempts and repeat the live checks below. Only the execution that just recorded a step may send it. Never reuse an intent and never resend a possibly sent call.
- If the first intent was posted but the run stops before sending, post `record-resync <run-id> <page-id> <N> abandoned` only with proof the first call was never sent. An abandoned attempt never blocks a later run. If unsure, never mark a possibly sent call abandoned. If an unresolved competitor appears on recheck, close only our own proven-unsent intent and go to step 5 for the competing attempt even before our first send. Do this even if closing fails. An ordinary preflight failure without a conflict stops as in step 1. After any possible send, failed recording or verification goes to step 5.
- Runs close with `complete` only for a verified pair and verified intended write, or `refused` only for a definitive first refusal with N unchanged on a second read. A timeout, lost response or 429 is not a definitive refusal. A definitive first refusal still requires step 5.

1. Require the refused write's unchanged published version N > 1. Save its full Markdown body and title. Read `draft: true` for diagnosis only and never use a draft token. The draft title must match N. Stop if the published read returns no `snapshotToken`. Require a draft more than 60 seconds older than N whose body differs from N and matches a previous published version. Require content evidence, not timestamp alone. For a newer, equal, unreadable or ambiguous draft, stop.
   Use `executeRead` `getConfluenceContentVersion` with `content_format: markdown` and compare full Markdown bodies. Search only N−1 back to N−5 or version 1, whichever comes first. Require an exact match without normalization. If no match or the representation is lossy or incomplete, stop. Since historical reads omit titles, save N's live title and require both live titles to equal N's at preflight and final verification. Require N−1 to be safe to republish even briefly, with no removed sensitive content or change to protected sections including Memory. If any check fails, report and stop on this page without a Confluence write or fallback.
2. Restores have no atomic version guard. Always check permission and protection immediately before each restore, even on resume. Use `restoreTitle: false` and the intent’s exact second line as each version message. Immediately recheck N and the draft (body, title, token and time) against preflight. With no unresolved competitor, a failed check before the first restore closes our proven-unsent intent as `abandoned` and stops as in step 1, with no restore and no N−1 alert. Only if all checks pass, use `executeWrite` `restoreConfluenceContentVersion` to N−1.
   Before the second restore read the N+1 body with `executeRead` `getConfluenceContentVersion` and `content_format: markdown`, as for N−1. Verify that the latest version is N+1 with our exact 1/2 message, its body equals N−1 and its title is unchanged on the live page. Read the draft. The draft may lag. Stop for a competing draft only if it is newer than our N+1 and differs from both N−1 and N. Compare title and body together, using N's saved title for both versions. A newer title-only edit counts as competing work. On failed checks or unreadable state go to step 5. Only from that proven N+1 restore N.
3. On a restore refusal, 429 or lost response, first re-list history (`executeRead` `listConfluenceContentVersions`). A timeout counts as a lost response. For a definitive first refusal, check N again before recording `refused` and going to step 5. After an uncertain first call, continue only from the verified state in step 2 in the same execution, otherwise go to step 5. After the second call, require proof it completed and never replay either restore.
   After the second restore, always require our N+1 and latest N+2 with our exact 2/2 message, original title and body and proof the draft is level (same title and body, timestamps within 60 seconds of each other). Verify both steps against the recorded messages and expected bodies even on a clean response. For draft lag alone allow one read-only recheck of the entire pair and draft after five seconds, never replay a call. If still unverified or the page changed, go to step 5.
4. Recheck permission and duplicates. If the edit already landed, do not repeat it. With a fresh published `snapshotToken` and fresh local ids, repeat the `dryRun` for granular edits. Require the same intended diff and recheck N+2 and its draft. Only if unchanged, retry the original write once. Read back as usual. On verified success, return after recording `complete`. Only for a confirmed but corrupt N+3 write covered by **Restore** (BORG-201), follow that separate rollback rule with N+2 as baseline, then stop and alert. On failure there is no further retry or **Fallback**, even for `snapshot_stale`. Otherwise go to step 5.
5. On a competing attempt, intervening change, failed check after the first restore was attempted, unconfirmed result, failed second restore or failed write retry, stop all Confluence writes for this run.
   Report immediately on the ticket and in the agent room with the page, target N and last version seen. First record the run-wide stop in a `[record-resync]` ticket comment with the reporting run ID and step `stop`. Post a separate ticket `alert` with the affected run ID and target in its second line. Keep the reporting run ID and affected run ID, page and target in both ticket records. Include the newest version that is not ours if another writer intervened.
   In the room use `[room] <writer> · blocked · <key>` with the allowed writer and alert ticket key. Give the page, N, last version, warning and owner action in at most three lines plus links. Link the specific ticket alert or, if unavailable, include both run IDs. Try each available permitted destination independently even if the stop or alert fails. On resume, read back both destinations for that stop and affected attempt. Send only missing notices and never duplicate a confirmed notice for the same attempt and warning. A pending-call warning does not cover a later confirmed landing. Report delivery failures in the run summary.
   Compare immediately, but rule out any outstanding call before any manual edit. If the second intent is unanswered, warn that a pending 2/2 may overwrite intervening edits. Whenever a landed 1/2 has no later 2/2 for the same attempt anywhere in history, warn on both destinations even after ordinary edits. Say the current page may be based on N−1 and ask the owner to compare the current page with version N and recover any missing changes by hand, preserving later edits. Name the actual version N. A 2/2 intent is not a landed restore.
   Warn that the page may still show N−1 if the latest version is our N+1. Apply this to the failed pair, including another run's unresolved N+1. Also warn whenever the first restore may have been sent and its result is unconfirmed, whatever the listing shows. Say that it may still land, even if both reads show N. This includes an unresolved first intent from another run. Omit the pending first-call warning only if the call was provably never sent, a definitive refusal is confirmed and a second read still shows N, or history proves the call already landed. Always warn of N−1 exposure when the latest version carries the affected attempt's exact 1/2 message, even at N+2 or later if another edit landed first. An unexpected version never permits the second restore. Request immediate manual verification of uncertain state. Never attempt a third restore to repair the pair.

### Rotate

Housekeeping, not a step before every append: rotate when the body is over **40,000 characters** (as markdown) or holds more than **12 entries**,
after the entry is in, or before a **Fallback** rewrite. Local sessions follow this too, through `hooks/session-log-flush.md`.

1. Pick entries from the bottom, oldest first, until what stays is under 20,000 characters, keeping at least the newest 3.
2. Copy the live page as a child of itself (`executeWrite` `copyConfluenceContent`; local ids survive) titled
   `Unvarnish — Session Log archive <oldest date> to <newest date>`, from the moved entries' dates. On the copy, one edit (`dryRun` first)
   `removeNodes` every top-level node but the moved entries and inserts before them "Archived from Unvarnish — Session Log on <YYYY-MM-DD>. Entries are
   unchanged, newest at the top." If the copy is refused, or granular edits are (a **Fallback**, or no local ids), don't copy: `createConfluenceContent` that line and the entries fetched as markdown instead;
   if an edit on the copy is refused, stop as in step 3 and report the copy's link.
3. Fetch the archive back and check that every moved entry is there whole, its heading and everything under it, in order. If any is missing, stop: leave the live page untouched, write nothing
   more to Confluence this run, and report it.
4. Only then, on the live page, with its latest `snapshotToken` (the insert's response, else a fresh published read) and `dryRun` first (send it only if the preview keeps every staying entry whole and in order), `removeNodes` the moved entries and put the archive's link first in the paragraph "Older entries are on the archive pages
   under this one:" (`replaceNode`, or `insertNodeAfter` the intro if it is missing), in one edit; after a refusal, in the **Fallback** rewrite, which adds no entry twice. After either, read the page back and **Restore** as after a **Fallback** rewrite, N being the version that edit replaced.

Never edit an archive page after step 3. Rotation moves entries: it never deletes, reorders or reformats one.

**Never** add or edit a `## Memory` section on any page except for the bonham-ops curator's **Memory corrections** (`curator.md`): those sync into local memory and
belong to local sessions. Never rewrite the human-written pages, such as Architecture,
Charter & Scope and their children. If one looks stale against what merged, file a P3
`ap-auto` ticket "Refresh <page title> for <changes>" that names each stale statement
and what replaced it, after searching Jira for an open one. Never edit a page labelled
`duet` or a ChatGPT page (labelled `chatgpt` or with a label starting `gpt`, or opening "Draft: proposal for the owner"): Claude Duet and ChatGPT own those notes (bonham-ops `docs/ops/duet.md`, `docs/ops/chatgpt.md`); read and link them only, except the curator's sourced fact fixes (`curator.md`, **Agent pages**).
