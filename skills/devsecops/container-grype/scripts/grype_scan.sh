#!/usr/bin/env bash
#
# Grype scan wrapper: consistent scans with saved results and metadata.
#
# Usage:
#   ./grype_scan.sh <target>
#   ./grype_scan.sh <target> --fail-on high --format json
#   ./grype_scan.sh <target> --output-dir ./scan-results
#
# Exit codes: 0 = no vulnerabilities at/above --fail-on, 1 = scan error,
#             2 = vulnerabilities at/above --fail-on
#
# Telemetry off: Grype checks toolbox-data.anchore.io for a new version on every start unless
# GRYPE_CHECK_FOR_APP_UPDATE=false. (Vulnerability DB downloads still happen; they send no scan data.)
export GRYPE_CHECK_FOR_APP_UPDATE=false

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

OUTPUT_FORMAT="table"
OUTPUT_DIR="./grype-results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
FAIL_ON=""
TARGET=""
UPDATE_DB=false
VERBOSE=false

show_help() {
    cat <<EOF
Grype scan wrapper

Usage: $0 [OPTIONS] TARGET

Arguments:
  TARGET                 Image, directory, or SBOM (e.g. alpine:3.20, dir:., sbom:sbom.json)

Options:
  -f, --fail-on LEVEL    Exit 2 when vulnerabilities at or above LEVEL exist
                         (negligible, low, medium, high, critical)
  -o, --output-dir DIR   Directory for results (default: ./grype-results)
  --format FORMAT        table, json, sarif, cyclonedx-json (default: table)
  --update-db            Update the vulnerability database before scanning
  -v, --verbose          Print the grype command
  -h, --help             Show this help

Exit codes: 0 below threshold, 1 scan error, 2 vulnerabilities at/above --fail-on
EOF
}

log_info()  { echo -e "${GREEN}[INFO]${NC} $*" >&2; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*" >&2; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        -s|--severity)
            log_warn "--severity is not supported by grype output; use --fail-on to gate on severity"
            shift 2 ;;
        -f|--fail-on)    FAIL_ON="${2:?--fail-on needs a level}"; shift 2 ;;
        -o|--output-dir) OUTPUT_DIR="${2:?--output-dir needs a value}"; shift 2 ;;
        --format)        OUTPUT_FORMAT="${2:?--format needs a value}"; shift 2 ;;
        --update-db)     UPDATE_DB=true; shift ;;
        -v|--verbose)    VERBOSE=true; shift ;;
        -h|--help)       show_help; exit 0 ;;
        -*)              log_error "Unknown option: $1"; show_help >&2; exit 1 ;;
        *)               TARGET="$1"; shift ;;
    esac
done

if [[ -z "$TARGET" ]]; then
    log_error "No target specified"
    show_help >&2
    exit 1
fi
if ! command -v grype &>/dev/null; then
    log_error "grype not found. Install from https://github.com/anchore/grype (verify release checksums)"
    exit 1
fi
case "$FAIL_ON" in
    ""|negligible|low|medium|high|critical) ;;
    *) log_error "Invalid --fail-on: $FAIL_ON"; exit 1 ;;
esac

if [[ "$UPDATE_DB" == true ]]; then
    log_info "Updating Grype vulnerability database..."
    grype db update || log_warn "Database update failed; continuing with the existing database"
fi

mkdir -p "$OUTPUT_DIR"
SAFE_TARGET=$(printf '%s' "$TARGET" | tr -c 'A-Za-z0-9._-' '_')
OUTPUT_FILE="${OUTPUT_DIR}/grype_${SAFE_TARGET}_${TIMESTAMP}"

GRYPE_CMD=(grype "$TARGET")
if [[ -n "$FAIL_ON" ]]; then
    GRYPE_CMD+=(--fail-on "$FAIL_ON")
fi
case "$OUTPUT_FORMAT" in
    json)           OUTPUT_FILE+=".json";           GRYPE_CMD+=(-o json) ;;
    sarif)          OUTPUT_FILE+=".sarif";          GRYPE_CMD+=(-o sarif) ;;
    cyclonedx-json) OUTPUT_FILE+=".cyclonedx.json"; GRYPE_CMD+=(-o cyclonedx-json) ;;
    table)          OUTPUT_FILE+=".txt";            GRYPE_CMD+=(-o table) ;;
    *)              log_error "Unknown format: $OUTPUT_FORMAT"; exit 1 ;;
esac
GRYPE_CMD+=(--file "$OUTPUT_FILE")

log_info "Scanning $TARGET -> $OUTPUT_FILE"
if [[ "$VERBOSE" == true ]]; then
    log_info "Command: ${GRYPE_CMD[*]}"
fi

set +e
"${GRYPE_CMD[@]}"
SCAN_EXIT_CODE=$?
set -e

[[ "$OUTPUT_FORMAT" == "table" && -f "$OUTPUT_FILE" ]] && cat "$OUTPUT_FILE"

# grype exits 2 when --fail-on is met and 1 on errors (cmd/grype/cli/cli.go)
if [[ $SCAN_EXIT_CODE -eq 0 ]]; then
    log_info "No vulnerabilities at or above the threshold"
    EXIT_CODE=0
elif [[ $SCAN_EXIT_CODE -eq 2 ]]; then
    log_error "Vulnerabilities found at or above '$FAIL_ON'"
    EXIT_CODE=2
else
    log_error "Scan failed with exit code $SCAN_EXIT_CODE"
    EXIT_CODE=1
fi

python3 - "$OUTPUT_FILE.meta.json" "$TIMESTAMP" "$TARGET" "$FAIL_ON" "$OUTPUT_FORMAT" "$SCAN_EXIT_CODE" "$OUTPUT_FILE" <<'PY'
import json, sys
path, ts, target, fail_on, fmt, rc, out = sys.argv[1:]
json.dump({"timestamp": ts, "target": target, "fail_on": fail_on or None, "output_format": fmt,
           "scan_exit_code": int(rc), "output_file": out}, open(path, "w"), indent=2)
PY
log_info "Metadata: $OUTPUT_FILE.meta.json"

if [[ "$OUTPUT_FORMAT" == "json" && -f "$OUTPUT_FILE" ]]; then
    log_info "Prioritize with: $(dirname "$0")/prioritize_cves.py $OUTPUT_FILE"
fi
exit $EXIT_CODE
