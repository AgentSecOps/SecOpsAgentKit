#!/usr/bin/env bash
# Pull request mode: report only dependency vulnerabilities introduced since the merge base.
#
# Skips the scan when no dependency manifest or lockfile changed. Otherwise scans the base
# (in a temporary git worktree) and the working tree with the same Trivy DB, and keeps the
# vulnerabilities that are new in the change (scripts/trivy_diff.py).
#
# Exit codes: 0 = no new vulnerabilities, 1 = new vulnerabilities, 2 = usage or Trivy error

set -euo pipefail

BASE_REF="origin/main"
SEVERITY="HIGH,CRITICAL"
OUTPUT="trivy-new-vulns.json"
SARIF=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST_RE='(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|pyproject\.toml|go\.mod|go\.sum|Cargo\.lock|Gemfile\.lock|composer\.lock|pom\.xml|gradle\.lockfile|[^/]*\.gradle(\.kts)?|packages\.lock\.json|[^/]*\.csproj|Package\.resolved|pubspec\.lock|mix\.lock|conan\.lock)$'

usage() {
    cat <<EOF
Usage: $0 [--base-ref REF] [--severity LIST] [--output FILE] [--sarif FILE]

Options:
  --base-ref REF    Base branch or commit (default: origin/main)
  --severity LIST   Severities that fail the gate (default: HIGH,CRITICAL)
  --output FILE     Filtered Trivy JSON with only new vulnerabilities (default: trivy-new-vulns.json)
  --sarif FILE      Also write SARIF (trivy convert) for code scanning upload
  -h, --help        Show this help

Exit codes: 0 no new vulnerabilities, 1 new vulnerabilities, 2 usage or Trivy error
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --base-ref) BASE_REF="${2:?--base-ref needs a value}"; shift 2 ;;
        --severity) SEVERITY="${2:?--severity needs a value}"; shift 2 ;;
        --output)   OUTPUT="${2:?--output needs a value}"; shift 2 ;;
        --sarif)    SARIF="${2:?--sarif needs a value}"; shift 2 ;;
        -h|--help)  usage; exit 0 ;;
        *)          echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

command -v trivy >/dev/null || { echo "Error: trivy is not installed" >&2; exit 2; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "Error: not a git repository" >&2; exit 2; }
BASE=$(git merge-base "$BASE_REF" HEAD 2>/dev/null) || {
    echo "Error: no merge base with $BASE_REF; fetch it first (git fetch origin, or fetch-depth: 0 in CI)" >&2
    exit 2
}
ROOT="$(git rev-parse --show-toplevel)"
case "$OUTPUT" in /*) ;; *) OUTPUT="$PWD/$OUTPUT" ;; esac
[[ -z "$SARIF" ]] || case "$SARIF" in /*) ;; *) SARIF="$PWD/$SARIF" ;; esac
cd "$ROOT"

CHANGED=$( (git diff --name-only --diff-filter=ACMRD "$BASE"; git ls-files --others --exclude-standard) \
    | grep -E "$MANIFEST_RE" || true)
if [[ -z "$CHANGED" ]]; then
    echo "No dependency manifest or lockfile changed since $(git rev-parse --short "$BASE") ($BASE_REF); skipping"
    exit 0
fi
echo "Changed dependency files:"
echo "$CHANGED" | sed 's/^/  /'

TMP=$(mktemp -d)
cleanup() { git worktree remove --force "$TMP/base" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
git worktree add --detach --quiet "$TMP/base" "$BASE"

# Telemetry off; the second scan reuses the DB downloaded by the first
TRIVY=(trivy fs --skip-version-check --disable-telemetry --scanners vuln --format json --quiet)
"${TRIVY[@]}" --output "$TMP/head.json" . || { echo "Error: trivy failed on the working tree" >&2; exit 2; }
(cd "$TMP/base" && "${TRIVY[@]}" --skip-db-update --output "$TMP/base.json" .) \
    || { echo "Error: trivy failed on the base worktree" >&2; exit 2; }

set +e
python3 "$SCRIPT_DIR/trivy_diff.py" --base "$TMP/base.json" --head "$TMP/head.json" \
    --severity "$SEVERITY" --output "$OUTPUT"
RC=$?
set -e
[[ $RC -le 1 ]] || exit 2
if [[ -n "$SARIF" ]]; then
    trivy convert --format sarif --output "$SARIF" "$OUTPUT"
fi
exit "$RC"
