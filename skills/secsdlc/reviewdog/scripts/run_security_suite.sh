#!/usr/bin/env bash
#
# Run security scanners and report their findings through reviewdog.
#
# Every tool emits SARIF (or checkstyle) so reviewdog can parse it; secrets are
# always redacted before they reach reviewdog, because github-pr-review and
# similar reporters publish findings as PR comments.
#
# Exit codes: 0 = no findings at --fail-level, 1 = findings at --fail-level or a tool failed

set -euo pipefail

REPORTER="${REVIEWDOG_REPORTER:-local}"
FILTER_MODE="${REVIEWDOG_FILTER_MODE:-added}"
FAIL_LEVEL="${REVIEWDOG_FAIL_LEVEL:-error}"
PARALLEL="${PARALLEL:-true}"
SEMGREP_CONFIG="${SEMGREP_CONFIG:-p/security-audit}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

usage() {
    cat <<EOF
Run security scanners through reviewdog

Usage: $0 [OPTIONS]

Options:
    --reporter REPORTER   local, github-pr-review, github-pr-check, gitlab-mr-discussion (default: local)
    --filter-mode MODE    added, diff_context, file, nofilter (default: added)
    --fail-level LEVEL    none, any, info, warning, error (default: error)
    --no-parallel         Run tools one after another
    --help                Show this help

Environment:
    REVIEWDOG_GITHUB_API_TOKEN / REVIEWDOG_GITLAB_API_TOKEN   for PR/MR reporters
    SEMGREP_CONFIG        Semgrep ruleset (default: p/security-audit)

Tools used when installed: bandit (with the [sarif] extra), semgrep, gitleaks,
hadolint, shellcheck, checkov. Missing tools are skipped with a warning.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --reporter|--reporter=*)       [[ "$1" == *=* ]] && { REPORTER="${1#*=}"; shift; } || { REPORTER="${2:?}"; shift 2; } ;;
        --filter-mode|--filter-mode=*) [[ "$1" == *=* ]] && { FILTER_MODE="${1#*=}"; shift; } || { FILTER_MODE="${2:?}"; shift 2; } ;;
        --fail-level|--fail-level=*)   [[ "$1" == *=* ]] && { FAIL_LEVEL="${1#*=}"; shift; } || { FAIL_LEVEL="${2:?}"; shift 2; } ;;
        --no-parallel) PARALLEL=false; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)             echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

log()  { echo -e "${GREEN}[reviewdog]${NC} $1" >&2; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1" >&2; }
err()  { echo -e "${RED}[ERROR]${NC} $1" >&2; }

has() {
    if command -v "$1" &>/dev/null; then return 0; fi
    warn "$1 not found, skipping"
    return 1
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# report NAME FORMAT FILE: feed a report file to reviewdog, recording failures
report() {
    local name="$1" format="$2" file="$3"
    if [ ! -s "$file" ]; then
        err "$name produced no report"
        echo "$name" >> "$WORK/failed"
        return
    fi
    if ! reviewdog -f="$format" -name="$name" -reporter="$REPORTER" \
            -filter-mode="$FILTER_MODE" -fail-level="$FAIL_LEVEL" < "$file"; then
        echo "$name" >> "$WORK/failed"
    fi
}

# Exit code helper: scanners exit non-zero when they find issues; only treat
# codes outside the "findings" set as tool errors.
run_tool() {
    local name="$1" ok_codes="$2"; shift 2
    local rc=0
    "$@" || rc=$?
    if [[ " $ok_codes " != *" $rc "* ]]; then
        err "$name failed (exit $rc)"
        echo "$name" >> "$WORK/failed"
        return 1
    fi
}

run_bandit() {
    has bandit || return 0
    log "Bandit (Python SAST)"
    run_tool Bandit "0 1" bandit -r . -q -f sarif -o "$WORK/bandit.sarif" || return 0
    report "Bandit" sarif "$WORK/bandit.sarif"
}

run_semgrep() {
    has semgrep || return 0
    log "Semgrep ($SEMGREP_CONFIG)"
    run_tool Semgrep "0" semgrep scan --config "$SEMGREP_CONFIG" --metrics=off --disable-version-check --quiet \
        --sarif --output "$WORK/semgrep.sarif" || return 0
    report "Semgrep" sarif "$WORK/semgrep.sarif"
}

run_gitleaks() {
    has gitleaks || return 0
    log "Gitleaks (secrets, redacted)"
    # --redact keeps secret values out of the SARIF that reviewdog may post publicly
    run_tool Gitleaks "0 2" gitleaks dir . --redact --no-banner --exit-code 2 \
        --report-format sarif --report-path "$WORK/gitleaks.sarif" || return 0
    report "Gitleaks" sarif "$WORK/gitleaks.sarif"
}

run_hadolint() {
    has hadolint || return 0
    local files=()
    while IFS= read -r -d '' f; do files+=("$f"); done < <(
        git ls-files -z 2>/dev/null | grep -zE '(^|/)Dockerfile[^/]*$|\.dockerfile$' || true)
    [ "${#files[@]}" -eq 0 ] && return 0
    log "Hadolint (${#files[@]} Dockerfile(s))"
    run_tool Hadolint "0 1" hadolint --no-fail -f sarif "${files[@]}" > "$WORK/hadolint.sarif" || return 0
    report "Hadolint" sarif "$WORK/hadolint.sarif"
}

run_shellcheck() {
    has shellcheck || return 0
    local files=()
    while IFS= read -r -d '' f; do files+=("$f"); done < <(
        git ls-files -z 2>/dev/null | grep -zE '\.sh$' || true)
    [ "${#files[@]}" -eq 0 ] && return 0
    log "ShellCheck (${#files[@]} script(s))"
    run_tool ShellCheck "0 1" shellcheck -f checkstyle "${files[@]}" > "$WORK/shellcheck.xml" || return 0
    report "ShellCheck" checkstyle "$WORK/shellcheck.xml"
}

run_checkov() {
    has checkov || return 0
    log "Checkov (IaC)"
    run_tool Checkov "0 1" checkov --skip-download -d . -o sarif --output-file-path "$WORK" --quiet --compact >/dev/null || return 0
    report "Checkov" sarif "$WORK/results_sarif.sarif"
}

main() {
    if ! command -v reviewdog &>/dev/null; then
        err "reviewdog not found; install a release from https://github.com/reviewdog/reviewdog/releases (verify checksums.txt)"
        exit 1
    fi
    log "reporter=$REPORTER filter-mode=$FILTER_MODE fail-level=$FAIL_LEVEL"

    local tools=(run_bandit run_semgrep run_gitleaks run_hadolint run_shellcheck run_checkov)
    if [ "$PARALLEL" = "true" ]; then
        local pids=() t
        for t in "${tools[@]}"; do "$t" & pids+=($!); done
        for t in "${pids[@]}"; do wait "$t" || true; done
    else
        local t
        for t in "${tools[@]}"; do "$t"; done
    fi

    if [ -s "$WORK/failed" ]; then
        err "Failed or blocking: $(sort -u "$WORK/failed" | tr '\n' ' ')"
        exit 1
    fi
    log "Security suite passed"
}

main
