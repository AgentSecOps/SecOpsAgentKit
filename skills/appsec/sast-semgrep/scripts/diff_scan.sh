#!/usr/bin/env bash
# Scan only code changed since a base branch (pull request security gate).
#
# Exit codes: 0 = no new findings, 1 = new findings, 2 = usage or Semgrep error

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

BASE_BRANCH="main"
FAIL_ON="high"
OUTPUT_FORMAT="text"
CONFIG="p/security-audit"

usage() {
    cat <<EOF
Usage: $0 [--base-branch BRANCH] [--fail-on high|medium|low] [--output text|sarif] [--config CONFIG]

Scan files changed since origin/BRANCH and fail only on findings introduced by the change.

Options:
  --base-branch BRANCH   Branch to diff against (default: main, compared as origin/BRANCH)
  --fail-on LEVEL        Minimum severity that fails the gate: high=ERROR,
                         medium=WARNING+ERROR, low=all (default: high)
  --output FORMAT        text or sarif (sarif writes semgrep-results.sarif)
  --config CONFIG        Semgrep config or registry ruleset (default: p/security-audit)
  -h, --help             Show this help

Exit codes: 0 no new findings, 1 new findings, 2 usage or Semgrep error
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --base-branch) BASE_BRANCH="${2:?--base-branch needs a value}"; shift 2 ;;
        --fail-on)     FAIL_ON="${2:?--fail-on needs a value}"; shift 2 ;;
        --output)      OUTPUT_FORMAT="${2:?--output needs a value}"; shift 2 ;;
        --config)      CONFIG="${2:?--config needs a value}"; shift 2 ;;
        -h|--help)     usage; exit 0 ;;
        *)             echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if ! command -v semgrep &>/dev/null; then
    echo -e "${RED}Error: semgrep is not installed${NC}" >&2
    exit 2
fi
if ! git rev-parse --git-dir &>/dev/null; then
    echo -e "${RED}Error: not a git repository${NC}" >&2
    exit 2
fi
if ! git rev-parse --verify --quiet "origin/${BASE_BRANCH}^{commit}" >/dev/null; then
    echo -e "${RED}Error: origin/${BASE_BRANCH} not found; fetch it first (git fetch origin ${BASE_BRANCH})${NC}" >&2
    exit 2
fi
# Compare with the merge base, not the branch tip: commits that landed on the base branch after this
# branch was created are not part of the change
if ! MERGE_BASE=$(git merge-base "origin/${BASE_BRANCH}" HEAD); then
    echo -e "${RED}Error: no merge base with origin/${BASE_BRANCH} (shallow clone? use fetch-depth: 0)${NC}" >&2
    exit 2
fi

# Telemetry off: --metrics=off (no usage metrics to Semgrep), --disable-version-check (no semgrep.dev call)
CMD=(semgrep scan --config "$CONFIG" --baseline-commit "$MERGE_BASE" --metrics=off --disable-version-check --error)

case "$FAIL_ON" in
    low)    CMD+=(--severity INFO --severity WARNING --severity ERROR) ;;
    medium) CMD+=(--severity WARNING --severity ERROR) ;;
    high)   CMD+=(--severity ERROR) ;;
    *)      echo "Invalid --fail-on: $FAIL_ON" >&2; exit 2 ;;
esac

case "$OUTPUT_FORMAT" in
    text)  ;;
    sarif) CMD+=(--sarif --output semgrep-results.sarif) ;;
    *)     echo "Invalid --output: $OUTPUT_FORMAT" >&2; exit 2 ;;
esac

echo -e "${YELLOW}=== Semgrep diff scan (PR security gate) ===${NC}"
echo "Base: origin/$BASE_BRANCH @ ${MERGE_BASE:0:12} | Fail on: $FAIL_ON | Config: $CONFIG"

set +e
"${CMD[@]}"
EXIT_CODE=$?
set -e

case "$EXIT_CODE" in
    0) echo -e "\n${GREEN}No new security findings in changed code${NC}"; exit 0 ;;
    1) echo -e "\n${RED}New security findings introduced by this change${NC}"; exit 1 ;;
    *) echo -e "\n${RED}Semgrep failed (exit $EXIT_CODE)${NC}" >&2; exit 2 ;;
esac
