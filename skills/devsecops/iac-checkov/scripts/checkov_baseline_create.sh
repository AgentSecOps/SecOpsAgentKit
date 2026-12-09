#!/usr/bin/env bash
# Checkov baseline creation and drift detection.
#
# MODE=create writes a baseline of current findings; MODE=check fails only on
# findings that are not in the baseline.

set -euo pipefail

IAC_DIR="${1:-./infrastructure}"
BASELINE_FILE="${BASELINE_FILE:-.checkov.baseline}"
MODE="${MODE:-create}"
OUTPUT_DIR="${OUTPUT_DIR:-./checkov-reports}"

if [ "$IAC_DIR" = "--help" ] || [ "$IAC_DIR" = "-h" ]; then
    cat <<EOF
Checkov Baseline Management

Usage:
    MODE=create|check $0 <infrastructure_directory>

Environment Variables:
    BASELINE_FILE     Baseline file path (default: .checkov.baseline)
    MODE              create or check (default: create)
    OUTPUT_DIR        Report directory (default: ./checkov-reports)

Baselines allow gradual remediation of existing issues while preventing new ones.
Review the baseline before committing it: every entry is an accepted risk.
EOF
    exit 0
fi

if [ ! -d "$IAC_DIR" ]; then
    echo "Error: directory not found: $IAC_DIR" >&2
    exit 2
fi
if ! command -v checkov &>/dev/null; then
    echo "Error: checkov is not installed (pip install checkov)" >&2
    exit 2
fi
mkdir -p "$OUTPUT_DIR"

echo "Checkov baseline: mode=$MODE dir=$IAC_DIR baseline=$BASELINE_FILE"

case "$MODE" in
    create)
        # Checkov writes .checkov.baseline into the scanned directory and exits 1
        # when it finds issues, which is expected while creating a baseline.
        GENERATED="$IAC_DIR/.checkov.baseline"
        rm -f "$GENERATED"
        set +e
        # --skip-download: telemetry/third-party off (no run-config/guideline download from Prisma Cloud)
        checkov --skip-download -d "$IAC_DIR" --create-baseline -o cli -o json \
            --output-file-path "$OUTPUT_DIR" --compact
        RC=$?
        set -e
        if [ ! -f "$GENERATED" ]; then
            echo "Error: Checkov did not create a baseline (exit $RC)" >&2
            exit 2
        fi
        if [ "$(cd "$(dirname "$GENERATED")" && pwd)/$(basename "$GENERATED")" != \
             "$(mkdir -p "$(dirname "$BASELINE_FILE")" && cd "$(dirname "$BASELINE_FILE")" && pwd)/$(basename "$BASELINE_FILE")" ]; then
            mv "$GENERATED" "$BASELINE_FILE"
        fi
        echo "Baseline created: $BASELINE_FILE"
        echo "Next: review it, commit it, then run MODE=check in CI"
        exit 0
        ;;
    check)
        if [ ! -f "$BASELINE_FILE" ]; then
            echo "Error: baseline not found: $BASELINE_FILE (create it with MODE=create)" >&2
            exit 2
        fi
        set +e
        checkov --skip-download -d "$IAC_DIR" --baseline "$BASELINE_FILE" -o cli -o json \
            --output-file-path "$OUTPUT_DIR" --compact
        EXIT_CODE=$?
        set -e
        if [ "$EXIT_CODE" -eq 0 ]; then
            echo "No new issues relative to the baseline"
        else
            echo "New issues found (security drift from the baseline); see $OUTPUT_DIR"
        fi
        exit "$EXIT_CODE"
        ;;
    *)
        echo "Error: invalid MODE: $MODE (create or check)" >&2
        exit 2
        ;;
esac
