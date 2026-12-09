#!/usr/bin/env bash
# OWASP ZAP Baseline Scan - spider plus passive scanning (no attacks)
# Usage: ./zap_baseline_scan.sh <target_url> [report_name]
#
# Exit codes follow zap-baseline.py: 0 pass, 1 FAIL alerts, 2 WARN alerts
# (0 instead when IGNORE_WARN=true), 3 scan error

set -euo pipefail

TARGET_URL="${1:-}"
REPORT_NAME="${2:-baseline-report}"
ZAP_IMAGE="${ZAP_IMAGE:-zaproxy/zap-stable}"
OUTPUT_DIR="${OUTPUT_DIR:-./zap-reports}"
RULES_FILE="${RULES_FILE:-}"

if [ -z "$TARGET_URL" ] || [ "$TARGET_URL" = "--help" ] || [ "$TARGET_URL" = "-h" ]; then
    cat <<EOF
OWASP ZAP Baseline Scanner

Usage:
    $0 <target_url> [report_name]

Environment Variables:
    ZAP_IMAGE       Docker image (default: zaproxy/zap-stable; pin a digest in CI)
    OUTPUT_DIR      Report directory (default: ./zap-reports)
    RULES_FILE      ZAP rules .tsv to IGNORE/INFO/FAIL specific alerts
    IGNORE_WARN     true = exit 0 on WARN-level alerts (default: false)
    ZAP_OPTIONS     Extra ZAP options passed with -z, e.g. "-config spider.maxDepth=10"

Exit codes: 0 pass, 1 FAIL alerts, 2 WARN alerts, 3 scan error

Baseline scans spider the target and scan passively; no attacks are sent.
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

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"   # docker bind mounts need an absolute path

DOCKER_ARGS=(run --rm -v "$OUTPUT_DIR:/zap/wrk/:rw")
ZAP_ARGS=(zap-baseline.py -t "$TARGET_URL"
    -r "${REPORT_NAME}.html" -J "${REPORT_NAME}.json" -w "${REPORT_NAME}.md")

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

echo "OWASP ZAP baseline scan: $TARGET_URL -> $OUTPUT_DIR/$REPORT_NAME.*"

set +e
docker "${DOCKER_ARGS[@]}" "$ZAP_IMAGE" "${ZAP_ARGS[@]}"
EXIT_CODE=$?
set -e

if command -v jq &>/dev/null && [ -f "$OUTPUT_DIR/$REPORT_NAME.json" ]; then
    echo "Findings by risk:"
    jq -r '.site[].alerts[] | .riskdesc | split(" ")[0]' "$OUTPUT_DIR/$REPORT_NAME.json" | sort | uniq -c | sort -rn || true
fi

case "$EXIT_CODE" in
    0) echo "Result: pass" ;;
    1) echo "Result: FAIL-level alerts" ;;
    2) echo "Result: WARN-level alerts" ;;
    *) echo "Result: scan error (exit $EXIT_CODE)" >&2 ;;
esac
exit "$EXIT_CODE"
