#!/usr/bin/env bash
# OWASP ZAP Full Scan - spider plus ACTIVE scanning (sends attacks)
# Usage: ./zap_full_scan.sh <target_url> [report_name]
#
# Exit codes: 0 pass, 1 FAIL alerts or High risks with FAIL_ON_HIGH=true,
# 2 WARN alerts (0 instead when IGNORE_WARN=true), 3 scan error

set -euo pipefail

TARGET_URL="${1:-}"
REPORT_NAME="${2:-full-scan-report}"
ZAP_IMAGE="${ZAP_IMAGE:-zaproxy/zap-stable}"
OUTPUT_DIR="${OUTPUT_DIR:-./zap-reports}"
RULES_FILE="${RULES_FILE:-}"

if [ -z "$TARGET_URL" ] || [ "$TARGET_URL" = "--help" ] || [ "$TARGET_URL" = "-h" ]; then
    cat <<EOF
OWASP ZAP Full Active Scanner

Usage:
    $0 <target_url> [report_name]

Environment Variables:
    ZAP_IMAGE                Docker image (default: zaproxy/zap-stable; pin a digest in CI)
    OUTPUT_DIR               Report directory (default: ./zap-reports)
    RULES_FILE               ZAP rules .tsv to IGNORE/INFO/FAIL specific alerts
    FAIL_ON_HIGH             true = exit 1 when any High risk alert is reported (default: false)
    IGNORE_WARN              true = exit 0 on WARN-level alerts (default: false)
    ZAP_OPTIONS              Extra ZAP options passed with -z
    ZAP_CONFIRM_ACTIVE_SCAN  false = skip the interactive authorization prompt (CI)

Exit codes: 0 pass, 1 FAIL alerts (or High risks with FAIL_ON_HIGH), 2 WARN alerts, 3 scan error

WARNING: active scanning sends real attacks. Only scan targets you are explicitly
authorized to test, preferably staging environments, never production.
EOF
    [ -z "$TARGET_URL" ] && exit 2
    exit 0
fi

if ! [[ "$TARGET_URL" =~ ^https?:// ]]; then
    echo "Error: target must start with http:// or https://" >&2
    exit 2
fi
if ! [[ "$REPORT_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "Error: report name may only contain letters, digits, '.', '_' and '-'" >&2
    exit 2
fi

if [ "${ZAP_CONFIRM_ACTIVE_SCAN:-true}" = "true" ]; then
    echo "WARNING: active scanning will send real attacks to $TARGET_URL"
    read -r -p "Do you have authorization to scan this target? (yes/no): " confirm
    if [ "$confirm" != "yes" ]; then
        echo "Scan aborted"
        exit 2
    fi
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"   # docker bind mounts need an absolute path

DOCKER_ARGS=(run --rm -v "$OUTPUT_DIR:/zap/wrk/:rw")
ZAP_ARGS=(zap-full-scan.py -t "$TARGET_URL"
    -r "${REPORT_NAME}.html" -J "${REPORT_NAME}.json"
    -x "${REPORT_NAME}.xml" -w "${REPORT_NAME}.md")

if [ -n "$RULES_FILE" ]; then
    if [ ! -f "$RULES_FILE" ]; then
        echo "Error: rules file not found: $RULES_FILE" >&2
        exit 2
    fi
    cp "$RULES_FILE" "$OUTPUT_DIR/zap-rules.tsv"
    ZAP_ARGS+=(-c zap-rules.tsv)
fi
if [ "${IGNORE_WARN:-false}" = "true" ]; then
    ZAP_ARGS+=(-I)
fi
# Telemetry off: -silent stops ZAP's call-home telemetry, update checks and the packaged scan's
# add-on downloads. Extra ZAP_OPTIONS are appended after it.
ZAP_ARGS+=(-z "-silent${ZAP_OPTIONS:+ $ZAP_OPTIONS}")

echo "OWASP ZAP full active scan: $TARGET_URL -> $OUTPUT_DIR/$REPORT_NAME.*"

set +e
docker "${DOCKER_ARGS[@]}" "$ZAP_IMAGE" "${ZAP_ARGS[@]}"
EXIT_CODE=$?
set -e

JSON_REPORT="$OUTPUT_DIR/$REPORT_NAME.json"
if command -v jq &>/dev/null && [ -f "$JSON_REPORT" ]; then
    echo "Findings by risk:"
    jq -r '.site[].alerts[] | .riskdesc | split(" ")[0]' "$JSON_REPORT" | sort | uniq -c | sort -rn || true

    HIGH_COUNT=$(jq '[.site[].alerts[] | select((.riskdesc | split(" ")[0]) == "High")] | length' "$JSON_REPORT")
    if [ "${FAIL_ON_HIGH:-false}" = "true" ] && [ "$HIGH_COUNT" -gt 0 ] && [ "$EXIT_CODE" -ne 3 ]; then
        echo "Result: $HIGH_COUNT High risk alert(s) with FAIL_ON_HIGH=true"
        exit 1
    fi
fi

case "$EXIT_CODE" in
    0) echo "Result: pass" ;;
    1) echo "Result: FAIL-level alerts" ;;
    2) echo "Result: WARN-level alerts" ;;
    *) echo "Result: scan error (exit $EXIT_CODE)" >&2 ;;
esac
exit "$EXIT_CODE"
