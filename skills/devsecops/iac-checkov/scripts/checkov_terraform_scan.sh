#!/usr/bin/env bash
# Terraform-specific Checkov scanner with variable file support.
#
# Exit code: Checkov's (0 = all checks passed, 1 = failed checks, other = error)

set -euo pipefail

TERRAFORM_DIR="${1:-./terraform}"
OUTPUT_DIR="${OUTPUT_DIR:-./checkov-reports}"
VAR_FILE="${VAR_FILE:-}"
DOWNLOAD_MODULES="${DOWNLOAD_MODULES:-false}"

if [ "$TERRAFORM_DIR" = "--help" ] || [ "$TERRAFORM_DIR" = "-h" ]; then
    cat <<EOF
Checkov Terraform Security Scanner

Usage:
    $0 <terraform_directory>

Environment Variables:
    OUTPUT_DIR            Report directory (default: ./checkov-reports)
    VAR_FILE              Terraform variables file
    DOWNLOAD_MODULES      true = download external modules (fetches remote code; default: false)
    SKIP_CHECKS           Comma-separated check IDs to skip
    HARD_FAIL_ON          Check IDs or severities that fail the scan (severities need a Prisma Cloud API key)

Common checks:
    CKV_AWS_19 S3 encryption | CKV_AWS_21 S3 versioning | CKV_AWS_23 security group rule descriptions
    CKV_AWS_40 IAM policies attached to groups/roles | CKV_AWS_16 RDS encryption at rest
EOF
    exit 0
fi

if [ ! -d "$TERRAFORM_DIR" ]; then
    echo "Error: Terraform directory not found: $TERRAFORM_DIR" >&2
    exit 2
fi
if ! command -v checkov &>/dev/null; then
    echo "Error: checkov is not installed (pip install checkov)" >&2
    exit 2
fi

mkdir -p "$OUTPUT_DIR"

CHECKOV_CMD=(checkov --skip-download -d "$TERRAFORM_DIR" --framework terraform
    -o cli -o json -o sarif --output-file-path "$OUTPUT_DIR"
    --skip-path '\.terraform/' --skip-path 'terraform\.tfstate' --compact)

if [ -n "$VAR_FILE" ]; then
    if [ ! -f "$VAR_FILE" ]; then
        echo "Error: VAR_FILE not found: $VAR_FILE" >&2
        exit 2
    fi
    CHECKOV_CMD+=(--var-file "$VAR_FILE")
fi
if [ "$DOWNLOAD_MODULES" = "true" ]; then
    CHECKOV_CMD+=(--download-external-modules true)
fi
if [ -n "${SKIP_CHECKS:-}" ]; then
    CHECKOV_CMD+=(--skip-check "$SKIP_CHECKS")
fi
if [ -n "${HARD_FAIL_ON:-}" ]; then
    CHECKOV_CMD+=(--hard-fail-on "$HARD_FAIL_ON")
fi

echo "Checkov Terraform scan: $TERRAFORM_DIR -> $OUTPUT_DIR"

set +e
"${CHECKOV_CMD[@]}"
EXIT_CODE=$?
set -e

RESULTS="$OUTPUT_DIR/results_json.json"
if command -v jq &>/dev/null && [ -f "$RESULTS" ]; then
    # results_json.json is an object for one framework and a list for several
    jq -r '[.] | flatten | .[] | .summary | "Passed: \(.passed) | Failed: \(.failed) | Skipped: \(.skipped)"' "$RESULTS" || true
    echo "Top failing checks:"
    jq -r '[.] | flatten | .[] | .results.failed_checks[]? | .check_id' "$RESULTS" | sort | uniq -c | sort -rn | head -5 || true
fi

echo "Reports: $OUTPUT_DIR/results_cli.txt, results_json.json, results_sarif.sarif"
exit "$EXIT_CODE"
