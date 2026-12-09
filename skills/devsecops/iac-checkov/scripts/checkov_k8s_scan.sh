#!/usr/bin/env bash
# Kubernetes security scanner using Checkov: manifests, Helm charts, kustomize overlays.
#
# Exit code: Checkov's (0 = all checks passed, 1 = failed checks, other = error)

set -euo pipefail

K8S_DIR="${1:-./k8s}"
OUTPUT_DIR="${OUTPUT_DIR:-./checkov-reports}"
SCAN_TYPE="${SCAN_TYPE:-kubernetes}"  # kubernetes, helm, kustomize

if [ "$K8S_DIR" = "--help" ] || [ "$K8S_DIR" = "-h" ]; then
    cat <<EOF
Checkov Kubernetes Security Scanner

Usage:
    $0 <directory>

Environment Variables:
    OUTPUT_DIR         Report directory (default: ./checkov-reports)
    SCAN_TYPE          kubernetes, helm, or kustomize (default: kubernetes)
    KUSTOMIZE_OVERLAY  Overlay directory to scan when SCAN_TYPE=kustomize (default: <directory>)
    SKIP_CHECKS        Comma-separated check IDs to skip

Examples:
    $0 ./k8s
    SCAN_TYPE=helm $0 ./helm-chart
    SCAN_TYPE=kustomize KUSTOMIZE_OVERLAY=./overlays/prod $0 .

Common checks:
    CKV_K8S_8 liveness probe | CKV_K8S_14 image tag not latest | CKV_K8S_16 not privileged
    CKV_K8S_22 read-only root filesystem | CKV_K8S_28 drop NET_RAW | CKV_K8S_43 image digest
EOF
    exit 0
fi

case "$SCAN_TYPE" in
    kubernetes|helm) SCAN_DIR="$K8S_DIR" ;;
    kustomize)       SCAN_DIR="${KUSTOMIZE_OVERLAY:-$K8S_DIR}" ;;
    *)               echo "Error: SCAN_TYPE must be kubernetes, helm, or kustomize" >&2; exit 2 ;;
esac
if [ ! -d "$SCAN_DIR" ]; then
    echo "Error: directory not found: $SCAN_DIR" >&2
    exit 2
fi
if ! command -v checkov &>/dev/null; then
    echo "Error: checkov is not installed (pip install checkov)" >&2
    exit 2
fi

mkdir -p "$OUTPUT_DIR"

# Checkov renders Helm charts and kustomize overlays itself (helm/kustomize binaries required)
CHECKOV_CMD=(checkov --skip-download -d "$SCAN_DIR" --framework "$SCAN_TYPE"
    -o cli -o json -o sarif --output-file-path "$OUTPUT_DIR" --compact)
if [ -n "${SKIP_CHECKS:-}" ]; then
    CHECKOV_CMD+=(--skip-check "$SKIP_CHECKS")
fi

echo "Checkov $SCAN_TYPE scan: $SCAN_DIR -> $OUTPUT_DIR"

set +e
"${CHECKOV_CMD[@]}"
EXIT_CODE=$?
set -e

RESULTS="$OUTPUT_DIR/results_json.json"
if command -v jq &>/dev/null && [ -f "$RESULTS" ]; then
    jq -r '[.] | flatten | .[] | .summary | "Passed: \(.passed) | Failed: \(.failed) | Skipped: \(.skipped)"' "$RESULTS" || true
    echo "Top failing checks:"
    jq -r '[.] | flatten | .[] | .results.failed_checks[]? | "\(.check_id): \(.check_name)"' "$RESULTS" \
        | sort | uniq -c | sort -rn | head -5 || true
fi

echo "Reports: $OUTPUT_DIR/results_cli.txt, results_json.json, results_sarif.sarif"
exit "$EXIT_CODE"
