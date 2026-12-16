"""Check the result of the live Message Batches smoke (UNVAR-159; `scripts/smoke.sh`).

    uv run python scripts/check_batch_smoke.py <engagement> <tool>

Passes (exit 0) only when the verify phase and the render prose each went through a message
batch and the batch answered every request: no ordinary call was billed for either phase
(an errored, expired, refused or unparseable batch reply is sent again as an ordinary call)
and failures.json holds nothing for either. Otherwise it names each problem and exits 1.
It reads only the engagement's artifacts: no network and no key.
"""
from __future__ import annotations

import sys
from pathlib import Path

from unvarnish.artifacts import read_artifact
from unvarnish.engagement import Engagement
from unvarnish.model.batch import BATCH_PHASES
from unvarnish.model.budget import load_ledger
from unvarnish.schemas.analysis import Failures


def problems(engagement: Path, tool: str) -> list[str]:
    """One line per problem, each starting with its phase; empty when the smoke passed."""
    eng = Engagement.load(engagement)
    entries = [e for e in load_ledger(eng).entries if e.tool == tool]
    paths = eng.tool_paths(tool)
    failures = (read_artifact(paths.failures, Failures).data.items
                if paths.failures.exists() else [])
    found: list[str] = []
    for phase in BATCH_PHASES:
        mine = [e for e in entries if e.phase == phase and e.usage.total()]
        if not any(e.batch for e in mine):
            found.append(f"{phase}: no message batch was billed, so none ran")
        sync = sum(e.usage.total() for e in mine if not e.batch)
        if sync:
            found.append(f"{phase}: {sync:,} tokens went as ordinary calls: a batch request "
                         "fell back to an ordinary call (errored, expired, refused or a reply "
                         "that did not parse)")
        failed = [f for f in failures if f.phase == phase]
        if failed:
            found.append(f"{phase}: {len(failed)} item(s) in failures.json, first: "
                         f"{failed[0].unit_id or '?'}: {failed[0].error[:200]}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_batch_smoke.py <engagement> <tool>", file=sys.stderr)
        return 2
    found = problems(Path(argv[0]), argv[1])
    for line in found:
        print(f"batch smoke FAILED: {line}", file=sys.stderr)
    if found:
        return 1
    print("batch smoke passed: verify and render prose answered entirely by message batches, "
          "with no ordinary call and no failure")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
