#!/usr/bin/env bash
# Review one checked-out folder unattended: no prompts, no keychain (UNVAR-228).
# docs/operations.md, "Unattended one-repo review", explains every step and exit code.
#
#   UNVARNISH_MODEL=llm:<model-id> UNVARNISH_MAX_TOKENS=2000000 \
#     examples/one-repo.sh <checked-out folder> <new engagement folder>
#
# Required:
#   UNVARNISH_MODEL       [PHASE=]llm:MODEL[@EFFORT] specs, space-separated; the backend this
#                         script writes is named `llm`. The default model, then any per phase.
#   UNVARNISH_MAX_TOKENS  the run's token cap; the run stops at it and exits 3.
# Optional:
#   LLM_TYPE              anthropic (default) or openai_compatible
#   LLM_BASE_URL          the model server's URL (needed for openai_compatible)
#   LLM_API_KEY_ENV       the variable that holds the key (default ANTHROPIC_API_KEY); the key
#                         itself stays in the environment and is never written
#   PRICE_INPUT_PER_MTOK, PRICE_OUTPUT_PER_MTOK
#                         USD per million tokens, for the dollar figures; one price for every
#                         model this run uses (engagement.yaml takes one per model)
#   CLIENT, TOOL          the client's name (default "Review") and the tool's (default repo)
#   UNVARNISH             the command to run (default: unvarnish)
#
# CLIENT, LLM_TYPE, LLM_API_KEY_ENV and LLM_BASE_URL may hold quotes, backslashes, colons and
# hashes (written quoted); a newline or other control character exits 2. The prices must be
# plain numbers.
#
# Writes <engagement>/estimate.json (run --dry-run --json) and <engagement>/usage.json
# (cost --json), and the documents as HTML and PDF under <engagement>/exports/.
# Exit code: 2 for a usage or configuration error at any step; otherwise the run's own code
# when it is not 0 (1 recorded failures, 3 stopped at the cap, 130 interrupted), else the
# export's (0, or 1 when a conversion failed).
set -euo pipefail

usage() { echo "usage: $0 <checked-out folder> <new engagement folder>" >&2; exit 2; }
[ "$#" -eq 2 ] || usage
SRC=$1
ENG=$2
UNV=${UNVARNISH:-unvarnish}
for var in UNVARNISH_MODEL UNVARNISH_MAX_TOKENS; do
  if [ -z "${!var:-}" ]; then
    echo "error: set $var (examples/one-repo.sh, docs/operations.md)" >&2
    exit 2
  fi
done
[ -d "$SRC" ] || { echo "error: $SRC is not a folder" >&2; exit 2; }
export UNVARNISH_MODEL UNVARNISH_MAX_TOKENS  # every step below sees the same model and cap

# Every environment value written into engagement.yaml goes through these two, so no value can
# end its scalar early and add a key (UNVAR-237). Checked before anything is written.
refuse() { echo "error: $* (examples/one-repo.sh, docs/operations.md)" >&2; exit 2; }
# yaml_str NAME VALUE: VALUE as a YAML double-quoted scalar; control characters (newline,
# carriage return, tab, escape...; in a UTF-8 locale the Unicode ones too) and the Unicode
# line breaks are refused with exit 2. A class, not a byte range: bash 3.2 (macOS) reads a
# range by the locale's collation, where \x01-\x1f can miss tab and newline.
yaml_str() {
  local v=$2
  case "$v" in
    *[[:cntrl:]]*|*$'\xc2\x85'*|*$'\xe2\x80\xa8'*|*$'\xe2\x80\xa9'*)
      refuse "$1 holds a control or line-break character; it is written into engagement.yaml" ;;
  esac
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  printf '"%s"' "$v"
}
client_y=$(yaml_str CLIENT "${CLIENT:-Review}")
type_y=$(yaml_str LLM_TYPE "${LLM_TYPE:-anthropic}")
key_env_y=$(yaml_str LLM_API_KEY_ENV "${LLM_API_KEY_ENV:-ANTHROPIC_API_KEY}")
base_url_y=
[ -z "${LLM_BASE_URL:-}" ] || base_url_y=$(yaml_str LLM_BASE_URL "$LLM_BASE_URL")
for var in PRICE_INPUT_PER_MTOK PRICE_OUTPUT_PER_MTOK; do
  case "${!var:-}" in
    ''|*[!0123456789.]*|.*|*.|*.*.*) [ -z "${!var:-}" ] || refuse "$var must be a number, not" "'${!var}'" ;;
  esac
done

# 1. A new engagement. The file is then written whole: init's own holds every key, and a
#    key given twice is an error.
$UNV init "$ENG" --client "${CLIENT:-Review}" >&2
{
  printf 'client: %s\n' "$client_y"
  printf 'backends:\n  llm:\n    type: %s\n    api_key_env: %s\n' "$type_y" "$key_env_y"
  if [ -n "$base_url_y" ]; then printf '    base_url: %s\n' "$base_url_y"; fi
  if [ -n "${PRICE_INPUT_PER_MTOK:-}" ] && [ -n "${PRICE_OUTPUT_PER_MTOK:-}" ]; then
    printf 'budget:\n  prices:\n    input_per_mtok: %s\n    output_per_mtok: %s\n' \
      "$PRICE_INPUT_PER_MTOK" "$PRICE_OUTPUT_PER_MTOK"
  fi
} > "$ENG/engagement.yaml"

# 2. The folder as one tool, linked in place: a git checkout with its history, else loose files.
#    .git is a file in a worktree or a submodule checkout, so test -e, not -d.
if [ -e "$SRC/.git" ]; then kind=--repo; else kind=--files; fi
$UNV add "${TOOL:-repo}" --link "$kind" "$SRC" -e "$ENG" >&2

# 3. The quote: tokens and dollars per phase, before anything is spent.
$UNV run --dry-run --json -e "$ENG" > "$ENG/estimate.json"

# 4. The run. 1 (recorded failures) and 3 (stopped at the cap) still go on to the bill and
#    the documents: the scanner results are complete, and a rerun resumes.
run_status=0
$UNV run -e "$ENG" >&2 || run_status=$?
case "$run_status" in 0|1|3) ;; *) exit "$run_status" ;; esac

# 5. The bill: actual tokens and dollars, and whether the run stopped at the cap.
$UNV cost --json -e "$ENG" > "$ENG/usage.json"

# 6. The documents as HTML and PDF.
export_status=0
$UNV export --format html --format pdf -e "$ENG" >&2 || export_status=$?
if [ "$run_status" -ne 0 ]; then exit "$run_status"; fi
exit "$export_status"
