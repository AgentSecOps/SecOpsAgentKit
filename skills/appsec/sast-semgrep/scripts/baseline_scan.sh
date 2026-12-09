#!/usr/bin/env bash
# Quick OWASP Top 10 baseline scan for CI/CD pipelines.
#
# Exit codes: 0 = no findings (or findings without --fail-on-error),
#             1 = findings with --fail-on-error, 2 = usage or Semgrep error

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

TARGET="."
FAIL_ON_ERROR=false

usage() {
    cat <<EOF
Usage: $0 [TARGET] [--fail-on-error]

Run the OWASP Top 10 ruleset (ERROR and WARNING severities) against TARGET (default: .).

Options:
  --fail-on-error   Exit 1 when findings are reported (default: report only)
  -h, --help        Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --fail-on-error) FAIL_ON_ERROR=true; shift ;;
        -h|--help)       usage; exit 0 ;;
        -*)              echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
        *)               TARGET="$1"; shift ;;
    esac
done

if ! command -v semgrep &>/dev/null; then
    echo -e "${RED}Error: semgrep is not installed (pip install semgrep)${NC}" >&2
    exit 2
fi

echo -e "${YELLOW}=== Semgrep baseline security scan: $TARGET ===${NC}"

set +e
# Telemetry off: --metrics=off (no usage metrics to Semgrep), --disable-version-check (no semgrep.dev call)
semgrep scan --metrics=off --disable-version-check --config p/owasp-top-ten \
    --severity ERROR --severity WARNING \
    --exclude vendor/ --exclude node_modules/ --exclude test/ --exclude tests/ \
    --error \
    "$TARGET"
EXIT_CODE=$?
set -e

case "$EXIT_CODE" in
    0)
        echo -e "\n${GREEN}No ERROR/WARNING findings${NC}"
        exit 0
        ;;
    1)
        echo -e "\n${RED}Security findings detected${NC}"
        if [[ "$FAIL_ON_ERROR" == true ]]; then
            exit 1
        fi
        echo -e "${YELLOW}Reporting only: pass --fail-on-error to fail the build${NC}"
        exit 0
        ;;
    *)
        echo -e "\n${RED}Semgrep failed (exit $EXIT_CODE)${NC}" >&2
        exit 2
        ;;
esac
