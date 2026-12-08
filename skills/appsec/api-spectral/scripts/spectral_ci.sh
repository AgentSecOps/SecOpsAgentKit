#!/usr/bin/env bash
# Spectral CI/CD wrapper for API security linting.
#
# Exit codes: 0 = no findings at/above --fail-severity, 1 = findings, 2 = usage or Spectral error

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'

FAIL_SEVERITY="error"
OUTPUT_DIR="./spectral-reports"
RULESET=".spectral.yaml"
FORMAT="stylish"
GENERATE_REPORT="false"
HTML_OUTPUT=""

usage() {
    cat <<EOF
Usage: $0 [OPTIONS] <spec-file-or-directory>

OPTIONS:
    -r, --ruleset FILE        Spectral ruleset (default: .spectral.yaml; Spectral defaults if missing)
    -s, --fail-severity LEVEL error|warn|info|hint (default: error)
    -f, --format FORMAT       stylish|json|junit|sarif|github-actions (default: stylish)
    -o, --output-dir DIR      Report directory (default: ./spectral-reports)
    -g, --generate-report     Also write JSON results and an HTML report
    -h, --help                Show this help

EXIT CODES: 0 clean, 1 findings at/above the fail severity, 2 usage or Spectral error
EOF
}

POSITIONAL=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        -r|--ruleset)         RULESET="${2:?}"; shift 2 ;;
        -s|--fail-severity)   FAIL_SEVERITY="${2:?}"; shift 2 ;;
        -f|--format)          FORMAT="${2:?}"; shift 2 ;;
        -o|--output-dir)      OUTPUT_DIR="${2:?}"; shift 2 ;;
        -g|--generate-report) GENERATE_REPORT="true"; shift ;;
        -h|--help)            usage; exit 0 ;;
        -*)                   echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
        *)                    POSITIONAL+=("$1"); shift ;;
    esac
done

if [ "${#POSITIONAL[@]}" -ne 1 ]; then
    echo -e "${RED}Error: provide exactly one specification file or directory${NC}" >&2
    usage >&2
    exit 2
fi
SPEC_PATH="${POSITIONAL[0]}"

case "$FAIL_SEVERITY" in error|warn|info|hint) ;; *) echo "Invalid --fail-severity: $FAIL_SEVERITY" >&2; exit 2 ;; esac
if ! command -v spectral &>/dev/null; then
    echo -e "${RED}Error: spectral is not installed (npm install -g @stoplight/spectral-cli)${NC}" >&2
    exit 2
fi
if [ ! -e "$SPEC_PATH" ]; then
    echo -e "${RED}Error: specification path not found: $SPEC_PATH${NC}" >&2
    exit 2
fi

RULESET_ARGS=()
if [ -f "$RULESET" ]; then
    RULESET_ARGS=(--ruleset "$RULESET")
else
    echo -e "${YELLOW}Warning: ruleset not found: $RULESET (using Spectral defaults)${NC}" >&2
fi

SPEC_FILES=()
if [ -d "$SPEC_PATH" ]; then
    while IFS= read -r -d '' f; do SPEC_FILES+=("$f"); done < <(
        find "$SPEC_PATH" -type f \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) -print0)
    if [ "${#SPEC_FILES[@]}" -eq 0 ]; then
        echo -e "${YELLOW}No API specification files found in $SPEC_PATH${NC}"
        exit 0
    fi
else
    SPEC_FILES=("$SPEC_PATH")
fi

mkdir -p "$OUTPUT_DIR"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
JSON_OUTPUT="$OUTPUT_DIR/spectral-results-${TIMESTAMP}.json"

echo -e "${GREEN}Spectral API security lint${NC} (${#SPEC_FILES[@]} file(s), fail severity: $FAIL_SEVERITY)"

set +e
spectral lint "${SPEC_FILES[@]}" "${RULESET_ARGS[@]+"${RULESET_ARGS[@]}"}" \
    --format "$FORMAT" --fail-severity "$FAIL_SEVERITY"
EXIT_CODE=$?
if [ "$GENERATE_REPORT" = "true" ]; then
    # Separate JSON run for the report; the gate uses the first run's exit code
    spectral lint "${SPEC_FILES[@]}" "${RULESET_ARGS[@]+"${RULESET_ARGS[@]}"}" \
        --format json --output "$JSON_OUTPUT" --fail-severity "$FAIL_SEVERITY" >/dev/null
fi
set -e

if [ "$GENERATE_REPORT" = "true" ] && [ -f "$JSON_OUTPUT" ]; then
    HTML_OUTPUT="$OUTPUT_DIR/spectral-report-${TIMESTAMP}.html"
    python3 "$(dirname "$0")/parse_spectral_results.py" \
        --input "$JSON_OUTPUT" --output "$HTML_OUTPUT" --format html --map-owasp
fi

echo ""
case "$EXIT_CODE" in
    0) echo -e "${GREEN}No findings at or above '$FAIL_SEVERITY'${NC}" ;;
    1) echo -e "${RED}Findings at or above '$FAIL_SEVERITY'${NC}" ;;
    *) echo -e "${RED}Spectral failed (exit $EXIT_CODE)${NC}" >&2; EXIT_CODE=2 ;;
esac
[ -f "$JSON_OUTPUT" ] && echo "JSON: $JSON_OUTPUT"
[ -n "$HTML_OUTPUT" ] && [ -f "$HTML_OUTPUT" ] && echo "HTML: $HTML_OUTPUT"
exit "$EXIT_CODE"
