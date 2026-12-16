#!/usr/bin/env bash
# Live smoke test against a real backend. Needs ANTHROPIC_API_KEY (or edit the backend below).
#
# It ends with an opt-in live Message Batches check (UNVAR-159), off by default: set
# UNVARNISH_LIVE_BATCH_SMOKE=1 as well as ANTHROPIC_API_KEY to run it. `--batch-only` runs that
# check alone. It spends a few cents; see docs/operations.md, "Batch mode (Anthropic)".
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

batch_smoke() {
  if [ "${UNVARNISH_LIVE_BATCH_SMOKE:-}" != 1 ] || [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    echo "live batch smoke skipped: set UNVARNISH_LIVE_BATCH_SMOKE=1 and ANTHROPIC_API_KEY" \
      "to run it (it spends a few cents)"
    return 0
  fi
  local B status=0
  B=$(mktemp -d)/batch-smoke
  uv run unvarnish init "$B" --client "Batch smoke" >/dev/null
  # The key stays in the environment: the engagement names only the variable. The file is
  # written whole: init's own holds every key, and a key given twice is an error.
  cat > "$B/engagement.yaml" <<YAML
client: Batch smoke
backends:
  anthropic: { type: anthropic, api_key_env: ANTHROPIC_API_KEY, batch: true }
models:
  default: { backend: anthropic, model: claude-sonnet-5-5, effort: low }
budget:
  max_tokens: 150000
YAML
  uv run unvarnish add batch --files "$ROOT/tests/data/batch-smoke" -e "$B"
  # verify and render each submit one message batch and poll it every 30 seconds.
  uv run unvarnish run -e "$B" || status=$?
  uv run unvarnish cost -e "$B"
  uv run python "$ROOT/scripts/check_batch_smoke.py" "$B" batch || status=1
  echo "batch smoke engagement at $B"
  return "$status"
}

case "${1:-}" in
  "") ;;
  --batch-only) batch_smoke; exit ;;
  *) echo "usage: $0 [--batch-only]" >&2; exit 2 ;;
esac

E=$(mktemp -d)/smoke
uv run unvarnish init "$E" --client Smoke >/dev/null
cat > "$E/engagement.yaml" <<YAML
client: Smoke
backends:
  anthropic: { type: anthropic, api_key_env: ANTHROPIC_API_KEY }
models:
  default: { backend: anthropic, model: claude-opus-5-5, effort: low }
budget:
  max_tokens: 200000
YAML
uv run unvarnish add scanners --files "$ROOT/src/unvarnish/scanners" -e "$E"
uv run unvarnish add render --files "$ROOT/src/unvarnish/render" -e "$E"
uv run unvarnish config check -e "$E"
uv run unvarnish run --dry-run -e "$E"
uv run unvarnish run -e "$E" || echo "run exited $? (recorded failures are expected to be visible below)"
uv run unvarnish compare -e "$E" || echo "compare exited $?"
uv run unvarnish ask "What does the scanners tool do, and what is its most serious finding?" -e "$E" || echo "ask exited $?"
uv run unvarnish export --format html -e "$E" || echo "export exited $?"
uv run unvarnish status -e "$E"
uv run unvarnish cost -e "$E"
echo "engagement at $E"
batch_smoke
