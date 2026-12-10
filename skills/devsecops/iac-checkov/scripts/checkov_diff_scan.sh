#!/usr/bin/env bash
# Pull request mode: scan only IaC changed since the merge base with a base branch.
#
# Terraform is scanned per changed directory (a module needs its sibling files for variables and
# references); other IaC files (Kubernetes, CloudFormation, Dockerfile, Bicep, ...) are scanned as
# individual files. With --baseline, only failed checks not present in the base branch baseline
# are reported.
#
# Exit codes: 0 = no failed checks, 1 = failed checks, 2 = usage or Checkov error

set -euo pipefail

BASE_REF="origin/main"
BASELINE=""
OUTPUT_DIR="checkov-diff"
SOFT_FAIL=0
EXTRA_ARGS=()

usage() {
    cat <<EOF
Usage: $0 [--base-ref REF] [--baseline FILE] [--output-dir DIR] [--soft-fail] [-- CHECKOV_ARGS...]

Scan IaC files changed since the merge base of REF and HEAD (including uncommitted changes).

Options:
  --base-ref REF     Base branch or commit (default: origin/main)
  --baseline FILE    .checkov.baseline from the base branch; report only new failures
                     (applies to the Terraform directory scan)
  --output-dir DIR   Directory for CLI and SARIF results (default: checkov-diff)
  --soft-fail        Always exit 0 on failed checks (still exit 2 on errors)
  -h, --help         Show this help
  -- ARGS            Extra arguments passed to checkov (e.g. --check CKV_AWS_20 --compact)

Exit codes: 0 no failed checks, 1 failed checks, 2 usage or Checkov error
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --base-ref)   BASE_REF="${2:?--base-ref needs a value}"; shift 2 ;;
        --baseline)   BASELINE="${2:?--baseline needs a value}"; shift 2 ;;
        --output-dir) OUTPUT_DIR="${2:?--output-dir needs a value}"; shift 2 ;;
        --soft-fail)  SOFT_FAIL=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        --)           shift; EXTRA_ARGS=("$@"); break ;;
        *)            echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

command -v checkov >/dev/null || { echo "Error: checkov is not installed" >&2; exit 2; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "Error: not a git repository" >&2; exit 2; }
BASE=$(git merge-base "$BASE_REF" HEAD 2>/dev/null) || {
    echo "Error: no merge base with $BASE_REF; fetch it first (git fetch origin, or fetch-depth: 0 in CI)" >&2
    exit 2
}
[[ -z "$BASELINE" || -f "$BASELINE" ]] || { echo "Error: baseline $BASELINE not found" >&2; exit 2; }

cd "$(git rev-parse --show-toplevel)"
TF_DIRS=()
FILES=()
while IFS= read -r f; do
    [[ -f "$f" ]] || continue
    case "$f" in
        *.tf|*.tf.json|*.tfvars)
            TF_DIRS+=("$(dirname "$f")") ;;
        */package.json|package.json|*/package-lock.json|package-lock.json|*/tsconfig*.json|tsconfig*.json|*.lock)
            ;;
        *.yaml|*.yml|*.json|*.template|*.bicep|*Dockerfile*|*.dockerfile)
            FILES+=("$f") ;;
    esac
done < <(git diff --name-only --diff-filter=ACMR "$BASE"; git ls-files --others --exclude-standard)

if [[ ${#TF_DIRS[@]} -eq 0 && ${#FILES[@]} -eq 0 ]]; then
    echo "No IaC changes since $(git rev-parse --short "$BASE") ($BASE_REF)"
    exit 0
fi

mkdir -p "$OUTPUT_DIR"
# --skip-download: no run-config or guideline download from Prisma Cloud
COMMON=(--skip-download -o cli -o sarif ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"})
WORST=0

run_checkov() {
    local name="$1"; shift
    echo "=== checkov: $name ==="
    set +e
    checkov "$@" "${COMMON[@]}" --output-file-path "console,$OUTPUT_DIR/$name.sarif"
    local rc=$?
    set -e
    if [[ $rc -gt 1 ]]; then
        echo "Error: checkov failed on $name (exit $rc)" >&2
        exit 2
    fi
    [[ $rc -gt $WORST ]] && WORST=$rc
    return 0
}

if [[ ${#TF_DIRS[@]} -gt 0 ]]; then
    DIR_ARGS=()
    while IFS= read -r d; do DIR_ARGS+=(-d "$d"); done < <(printf '%s\n' "${TF_DIRS[@]}" | sort -u)
    BASELINE_ARGS=()
    [[ -n "$BASELINE" ]] && BASELINE_ARGS=(--baseline "$BASELINE")
    run_checkov terraform "${DIR_ARGS[@]}" --framework terraform ${BASELINE_ARGS[@]+"${BASELINE_ARGS[@]}"}
fi
if [[ ${#FILES[@]} -gt 0 ]]; then
    run_checkov files -f "${FILES[@]}"
fi

echo
echo "Base: $BASE_REF @ $(git rev-parse --short "$BASE") | Terraform dirs: ${#TF_DIRS[@]} | files: ${#FILES[@]}"
echo "SARIF: $OUTPUT_DIR/*.sarif"
if [[ $WORST -eq 1 ]]; then
    echo "Failed checks in changed IaC"
    [[ $SOFT_FAIL -eq 1 ]] && exit 0
    exit 1
fi
echo "No failed checks in changed IaC"
