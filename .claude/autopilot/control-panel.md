<!-- Vendored from bonham-ops, policy v101. Edit there and re-run bin/vendor-claude-setup. -->
# Autopilot: control panel

## Control panel

At the start of the run, read this project's row (by `Jira`) in the **Settings** table of
the OPS page `space = OPS AND type = page AND title = "Autopilot control panel"`. Only
the owner edits **Settings**; never write to it. Ignore case and spaces in a cell; an old
column name still counts (`Paused` is `Builder paused`).

| Role | Days | Paused | Numbers | Fallbacks |
|---|---|---|---|---|
| builder | `Build days` | `Builder paused` | `Builder budget`, `Feature cap` | every day; the prompt's `Fallback ticket budget: N` (or `Ticket budget: N`); 8 |
| steward | `Steward days` | `Steward paused` | `Steward ticket cap` | when the newest digest is 7 or more days old; 25 |
| scout | `Scout days` | `Scout paused` | `Scout proposals` | the 1st and 15th; 5 |

- **Days:** `daily`, `none`, or a comma list mixing weekdays (`Tue`, `Tuesday`), weekday
  ranges (`Mon-Fri`; `Fri-Mon` wraps), days of the month 1 to 31 (a month without that
  day skips it), day ranges (`1-7`) and `last`, such as `Mon,15,last`. A day matches when
  any item matches the run's start date in America/Denver.
- **Paused:** `no`, `yes`, or `until YYYY-MM-DD` (paused through that date).
- **Numbers:** any whole number from 0, no upper limit. A run stops early when ready work
  or its session runs out, and says which.
- For fallback dates and catch-up traces, page past claims and `[record-resync]` comments. Neither counts as a digest or trace.
- **Fallbacks** (paused: `no`) apply per cell, only when the page, row or cell is missing
  or blank or doesn't parse. Never guess. The summary (a steward's digest) names each
  fallback, its column and the value read. `bin/fleet check-panel` applies these rules.
- **Catch-up** (steward and scout, BORG-99): on a day outside its days, the run goes ahead
  when its most recent due day (in its days and not paused) is at most 7 days back and left
  no trace dated that day or later (America/Denver): the steward's digest comment; the
  scout's `· autopilot scout` Session Log entry, live or archived, or an `ap-scout` ticket.
  That trace says "caught up <due date>". Never while paused or with no Session Log page; a
  catch-up leaves a trace, so one per due day. A days fallback isn't a days cell: the
  steward's needs no catch-up, the scout's is `1,15`. `bin/fleet due` decides the same way.
- **Resumed runs** (BORG-162): a thread stopped at a usage limit continues by itself when
  the limit resets, with its old plan. So a scheduled run records `date -u` first and re-checks it before each write phase
  (filing, commenting, pushing, merging, page edits). At 6 hours or more: re-read this panel and the trace
  (**Catch-up**'s; a builder passes none), run `bin/fleet stale <start> <now> [<last trace>]` (`--due <date>`
  on a catch-up), and stop with the line it prints, such as `stale: started <t0>, resumed <t1>, superseded by <trace>`, when a newer trace the run didn't write itself exists or the due day is out of the window; otherwise go on as that due day's run.
  **Claim:** just before a repo's sweep, research or fleet run, and again on resuming, a steward or scout comments `<!-- autopilot:claim <role> <repo> <due date> <UTC time> -->` on that repo's steward log ticket (the fleet run claims bonham-ops),
  where `<UTC time>` is its own start, then re-reads, now and again before each write phase, that ticket's claims for the same role and repo posted in the last 24 hours (by comment time); each start time stands for one run, dated by its oldest such claim. It stops with "claimed by another run" when another run's claim names a later due day, or the same due day with an older claim than its own. The summary names either stop.
  Before returning on either a stale or claim stop, check for an unfinished **Draft recovery** where the record role defines one, even before recovery resumes. If this run's first restore may have been sent, issue only the **Draft recovery** step 5 notices still due. No further page write is allowed. For this reporting only, do not reapply the stop to those notices. Then return with the original stop reason.
