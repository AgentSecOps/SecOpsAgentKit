#!/usr/bin/env bash
# ZAP CI/CD integration examples.
#
# Usage: ./ci_integration.sh [baseline|full|github|gitlab|jenkins]
#   baseline / full  run the bundled scan scripts against $TARGET_URL
#   github / gitlab / jenkins  print a pipeline example
# Without an argument an interactive menu is shown.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_URL="${TARGET_URL:-https://staging.example.com}"

usage() {
    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
}

run_baseline_check() {
    OUTPUT_DIR="${REPORT_DIR:-./security-reports}" "$SCRIPT_DIR/zap_baseline_scan.sh" "$TARGET_URL" baseline-scan
}

run_full_scan() {
    OUTPUT_DIR="${REPORT_DIR:-./security-reports}" FAIL_ON_HIGH="${FAIL_ON_HIGH:-true}" \
        "$SCRIPT_DIR/zap_full_scan.sh" "$TARGET_URL" full-scan
}

github_actions_integration() {
    # Actions are pinned to full commit SHAs; update them deliberately, not via moving tags.
    cat <<'EOF'
# .github/workflows/zap-security-scan.yml
name: OWASP ZAP Security Scan
on:
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  zap_baseline:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: write   # only needed if allow_issue_writing is enabled
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: ZAP Baseline Scan
        uses: zaproxy/action-baseline@de8ad967d3548d44ef623df22cf95c3b0baf8b25 # v0.15.0
        with:
          target: ${{ vars.STAGING_URL }}
          rules_file_name: .zap/rules.tsv
          allow_issue_writing: false

  zap_full_scan:
    # Active scan: staging only, run on demand by someone authorized to test it
    if: github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: ZAP Full Scan
        uses: zaproxy/action-full-scan@3c58388149901b9a03b7718852c5ba889646c27c # v0.13.0
        with:
          target: ${{ vars.STAGING_URL }}
          rules_file_name: .zap/rules.tsv
          allow_issue_writing: false
EOF
}

gitlab_ci_integration() {
    cat <<'EOF'
# .gitlab-ci.yml (pin the ZAP image by digest: zaproxy/zap-stable@sha256:...)
zap_baseline:
  stage: test
  image:
    name: zaproxy/zap-stable
    entrypoint: [""]
  script:
    - mkdir -p /zap/wrk
    - zap-baseline.py -t "$STAGING_URL" -r baseline-report.html -J baseline-report.json -z "-silent"
  after_script:
    - mkdir -p reports && cp /zap/wrk/baseline-report.* reports/ || true
  artifacts:
    when: always
    paths: [reports/]
    expire_in: 1 week
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"

zap_full_scan:
  extends: zap_baseline
  script:
    - mkdir -p /zap/wrk
    - zap-full-scan.py -t "$STAGING_URL" -r full-scan-report.html -J full-scan-report.json -z "-silent"
  after_script:
    - mkdir -p reports && cp /zap/wrk/full-scan-report.* reports/ || true
  rules:
    - when: manual   # active scan: run deliberately against staging only
EOF
}

jenkins_integration() {
    cat <<'EOF'
// Jenkinsfile (pin the ZAP image by digest)
pipeline {
    agent any
    environment {
        STAGING_URL = 'https://staging.example.com'
    }
    stages {
        stage('ZAP Baseline') {
            steps {
                sh 'mkdir -p reports'
                // zap-baseline.py exits 1 on FAIL alerts and 2 on WARN alerts
                sh '''docker run --rm -v "$WORKSPACE/reports:/zap/wrk/:rw" zaproxy/zap-stable \
                      zap-baseline.py -t "$STAGING_URL" -r baseline-report.html -J baseline-report.json -z "-silent"'''
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/*', allowEmptyArchive: true
        }
    }
}
EOF
}

main() {
    local choice="${1:-}"
    if [ -z "$choice" ]; then
        echo "1) baseline  2) full  3) github  4) gitlab  5) jenkins"
        read -r -p "Choice: " choice
    fi
    case "$choice" in
        1|baseline) run_baseline_check ;;
        2|full)     run_full_scan ;;
        3|github)   github_actions_integration ;;
        4|gitlab)   gitlab_ci_integration ;;
        5|jenkins)  jenkins_integration ;;
        -h|--help)  usage ;;
        *)          echo "Invalid choice: $choice" >&2; usage >&2; exit 2 ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
