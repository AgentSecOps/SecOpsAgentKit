#!/usr/bin/env bash
# Nuclei CI/CD wrapper: runs a scan, writes reports, and gates on findings.
#
# Exit codes: 0 = pass, 1 = findings at the fail threshold, 2 = usage or scan error
#
# Nuclei sends real requests: only scan targets you are authorized to test.

set -euo pipefail

TARGET_URL="${1:-}"
SEVERITY="${SEVERITY:-critical,high}"
OUTPUT_DIR="${OUTPUT_DIR:-nuclei-reports}"
FAIL_ON_FINDINGS="${FAIL_ON_FINDINGS:-true}"
FAIL_ON_HIGH="${FAIL_ON_HIGH:-false}"
REPORT_FORMAT="${REPORT_FORMAT:-jsonl}"
NUCLEI_TEMPLATES="${NUCLEI_TEMPLATES:-}"
EXCLUDE_TAGS="${EXCLUDE_TAGS:-dos,fuzz}"
RATE_LIMIT="${RATE_LIMIT:-50}"
CONCURRENCY="${CONCURRENCY:-10}"
UPDATE_TEMPLATES="${UPDATE_TEMPLATES:-true}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

usage() {
    cat <<EOF
Usage: $0 <target_url>

Configuration (environment variables):
  SEVERITY          Severities to scan (default: critical,high)
  OUTPUT_DIR        Report directory (default: nuclei-reports)
  FAIL_ON_FINDINGS  Fail on critical findings (default: true)
  FAIL_ON_HIGH      Also fail on high findings (default: false)
  REPORT_FORMAT     Extra report: jsonl, json or sarif (JSONL is always written)
  NUCLEI_TEMPLATES  Custom template path(s)
  EXCLUDE_TAGS      Template tags to exclude (default: dos,fuzz)
  RATE_LIMIT        Requests per second (default: 50)
  CONCURRENCY       Parallel templates (default: 10)
  UPDATE_TEMPLATES  Update templates before scanning (default: true)

Exit codes: 0 pass, 1 findings at the fail threshold, 2 usage or scan error
EOF
}

case "$TARGET_URL" in
    "")        echo -e "${RED}Error: target URL is required${NC}" >&2; usage >&2; exit 2 ;;
    -h|--help) usage; exit 0 ;;
esac
if ! command -v nuclei &>/dev/null; then
    echo -e "${RED}Error: nuclei is not installed${NC}" >&2
    exit 2
fi

mkdir -p "$OUTPUT_DIR"
REPORT_FILE="$OUTPUT_DIR/nuclei-scan-$(date +%Y%m%d_%H%M%S)"
JSONL_FILE="$REPORT_FILE.jsonl"

echo -e "${GREEN}=== Nuclei CI scan ===${NC}"
echo "Target: $TARGET_URL | Severity: $SEVERITY | Excluded tags: $EXCLUDE_TAGS"

if [ "$UPDATE_TEMPLATES" = "true" ]; then
    nuclei -update-templates -silent </dev/null || echo -e "${YELLOW}Warning: template update failed; using installed templates${NC}" >&2
fi

# Telemetry/third-party off: -disable-update-check stops the api.pdtm.sh version check (OS, arch,
# machine ID); -no-interactsh stops OAST callbacks to ProjectDiscovery's public servers.
NUCLEI_CMD=(nuclei -u "$TARGET_URL" -severity "$SEVERITY" -rate-limit "$RATE_LIMIT"
    -concurrency "$CONCURRENCY" -silent -no-color -disable-update-check -no-interactsh
    -o "$REPORT_FILE.txt" -jsonl-export "$JSONL_FILE")
if [ -n "$EXCLUDE_TAGS" ]; then
    NUCLEI_CMD+=(-exclude-tags "$EXCLUDE_TAGS")
fi
if [ -n "$NUCLEI_TEMPLATES" ]; then
    NUCLEI_CMD+=(-t "$NUCLEI_TEMPLATES")
fi
case "$REPORT_FORMAT" in
    jsonl) ;;
    json)  NUCLEI_CMD+=(-json-export "$REPORT_FILE.json") ;;
    sarif) NUCLEI_CMD+=(-sarif-export "$REPORT_FILE.sarif") ;;
    *)     echo -e "${RED}Error: unknown REPORT_FORMAT: $REPORT_FORMAT${NC}" >&2; exit 2 ;;
esac

set +e
# Nuclei reads extra targets from a non-TTY stdin and would block on an open pipe in CI
"${NUCLEI_CMD[@]}" </dev/null
SCAN_EXIT_CODE=$?
set -e

if [ "$SCAN_EXIT_CODE" -ne 0 ]; then
    echo -e "${RED}Error: nuclei exited $SCAN_EXIT_CODE${NC}" >&2
    exit 2
fi

# A clean scan may not create export files
touch "$JSONL_FILE"
count_severity() {
    grep -c "\"severity\":\"$1\"" "$JSONL_FILE" || true
}
TOTAL_FINDINGS=$(grep -c . "$JSONL_FILE" || true)
CRITICAL_FINDINGS=$(count_severity critical)
HIGH_FINDINGS=$(count_severity high)

echo ""
echo -e "${GREEN}=== Scan complete ===${NC}"
echo "Total: $TOTAL_FINDINGS | Critical: $CRITICAL_FINDINGS | High: $HIGH_FINDINGS"
echo "Reports: $REPORT_FILE.*"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
        echo "total_findings=$TOTAL_FINDINGS"
        echo "critical_findings=$CRITICAL_FINDINGS"
        echo "high_findings=$HIGH_FINDINGS"
        echo "report_file=$REPORT_FILE"
    } >> "$GITHUB_OUTPUT"
fi

EXIT_CODE=0
if [ "$FAIL_ON_FINDINGS" = "true" ]; then
    if [ "$CRITICAL_FINDINGS" -gt 0 ]; then
        echo -e "${RED}FAIL: critical findings${NC}"
        EXIT_CODE=1
    elif [ "$HIGH_FINDINGS" -gt 0 ] && [ "$FAIL_ON_HIGH" = "true" ]; then
        echo -e "${RED}FAIL: high findings (FAIL_ON_HIGH=true)${NC}"
        EXIT_CODE=1
    fi
fi

if [ "$TOTAL_FINDINGS" -gt 0 ]; then
    echo "Next: verify findings manually, then render a report with"
    echo "  python3 $(dirname "$0")/parse_nuclei_results.py --input $JSONL_FILE --output report.html"
fi
exit "$EXIT_CODE"
