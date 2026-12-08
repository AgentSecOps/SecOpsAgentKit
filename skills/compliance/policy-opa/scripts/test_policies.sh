#!/usr/bin/env bash
#
# Run OPA policy unit tests, optionally enforcing a coverage threshold.
#
# Usage: ./test_policies.sh [POLICY_DIR]
# Exit codes: 0 = tests pass (and coverage meets threshold), 1 = test failures or
#             coverage below threshold, 2 = usage or OPA error

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

POLICY_DIR="${1:-.}"
COVERAGE_THRESHOLD="${OPA_COVERAGE_THRESHOLD:-80}"
VERBOSE="${VERBOSE:-false}"
RESULTS_FILE="${RESULTS_FILE:-opa-test-results.json}"

if [ "$POLICY_DIR" = "-h" ] || [ "$POLICY_DIR" = "--help" ]; then
    cat <<EOF
Usage: $0 [POLICY_DIR]

Environment variables:
  OPA_COVERAGE_THRESHOLD  Minimum coverage percent, 0 disables (default: 80)
  RESULTS_FILE            JSON test results output (default: opa-test-results.json)
  VERBOSE                 true = print verbose test output

Exit codes: 0 pass, 1 failing tests or coverage below threshold, 2 usage/OPA error
EOF
    exit 0
fi

for tool in opa jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo -e "${RED}Error: $tool is not installed${NC}" >&2
        exit 2
    fi
done
if [ ! -d "$POLICY_DIR" ]; then
    echo -e "${RED}Error: policy directory not found: $POLICY_DIR${NC}" >&2
    exit 2
fi

echo -e "${YELLOW}Running OPA tests in $POLICY_DIR (coverage threshold: ${COVERAGE_THRESHOLD}%)${NC}"

# opa test exits 0 when all tests pass and non-zero on failures or errors
set +e
opa test "$POLICY_DIR" --format=json > "$RESULTS_FILE"
TEST_EXIT_CODE=$?
set -e

if ! jq -e 'type == "array"' "$RESULTS_FILE" >/dev/null 2>&1; then
    echo -e "${RED}Error: OPA did not produce test results (exit $TEST_EXIT_CODE)${NC}" >&2
    cat "$RESULTS_FILE" >&2 || true
    exit 2
fi

# Result objects carry "fail": true for failures and "error" for evaluation errors (v1/tester/runner.go)
TOTAL_TESTS=$(jq 'length' "$RESULTS_FILE")
FAILED_TESTS=$(jq '[.[] | select(.fail == true or .error != null)] | length' "$RESULTS_FILE")
SKIPPED_TESTS=$(jq '[.[] | select(.skip == true)] | length' "$RESULTS_FILE")

echo "Total: $TOTAL_TESTS | Failed: $FAILED_TESTS | Skipped: $SKIPPED_TESTS"
if [ "$FAILED_TESTS" -gt 0 ]; then
    echo -e "${RED}Failed tests:${NC}"
    jq -r '.[] | select(.fail == true or .error != null) | "  - \(.package).\(.name)"' "$RESULTS_FILE"
fi
if [ "$TOTAL_TESTS" -eq 0 ]; then
    echo -e "${RED}No tests found: untested policies do not pass${NC}" >&2
    exit 1
fi
if [ "$TEST_EXIT_CODE" -ne 0 ] || [ "$FAILED_TESTS" -gt 0 ]; then
    exit 1
fi

if [ "$COVERAGE_THRESHOLD" -gt 0 ]; then
    set +e
    COVERAGE_JSON=$(opa test "$POLICY_DIR" --coverage --format=json --threshold "$COVERAGE_THRESHOLD")
    COVERAGE_EXIT_CODE=$?
    set -e
    COVERAGE=$(printf '%s' "$COVERAGE_JSON" | jq -r '.coverage // empty' 2>/dev/null || true)
    echo "Coverage: ${COVERAGE:-unknown}%"
    if [ "$COVERAGE_EXIT_CODE" -ne 0 ]; then
        echo -e "${RED}Coverage below ${COVERAGE_THRESHOLD}% (or coverage run failed)${NC}" >&2
        exit 1
    fi
fi

if [ "$VERBOSE" = "true" ]; then
    opa test "$POLICY_DIR" --verbose || true
fi

echo -e "${GREEN}All OPA tests passed${NC}"
