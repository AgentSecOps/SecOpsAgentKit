# Supported Security Tools for Reviewdog

This reference documents security tools that integrate with reviewdog, their configuration, and usage patterns.

## Table of Contents

- [SAST Tools](#sast-tools)
- [Secret Detection](#secret-detection)
- [Infrastructure as Code](#infrastructure-as-code)
- [Container Security](#container-security)
- [Linters and Formatters](#linters-and-formatters)

## SAST Tools

### Semgrep

**Description**: Multi-language static analysis for finding bugs and enforcing secure coding standards.

**Installation**:
```bash
pip install semgrep
```

**Reviewdog Integration**:
```bash
# Telemetry off: --metrics=off (no usage metrics to Semgrep); never --config auto (sends the repo URL)
semgrep --metrics=off --config p/default --sarif | reviewdog -f=sarif -reporter=github-pr-review
```

**Custom Rules**:
```bash
# OWASP Top 10
semgrep --metrics=off --config "p/owasp-top-ten" --sarif | reviewdog -f=sarif

# Security audit
semgrep --metrics=off --config "p/security-audit" --sarif | reviewdog -f=sarif

# Custom rules
semgrep --metrics=off --config ./custom-rules.yml --sarif | reviewdog -f=sarif
```

**CWE Coverage**: CWE-20, CWE-22, CWE-78, CWE-79, CWE-89, CWE-94, CWE-611, CWE-798

---

### Bandit

**Description**: Python security linter for finding common security issues.

**Installation**:
```bash
pip install bandit
```

**Reviewdog Integration**:
```bash
bandit -r . -f sarif | reviewdog -f=sarif -reporter=github-pr-review
```

**Configuration (.bandit)**:
```yaml
exclude_dirs:
  - /test
  - /tests
  - /.venv

tests:
  - B201  # Flask debug mode
  - B301  # Pickle usage
  - B601  # Shell injection
  - B602  # Subprocess with shell=True
```

**CWE Coverage**: CWE-78, CWE-79, CWE-89, CWE-259, CWE-327, CWE-338, CWE-502

---

### ESLint (with security plugins)

**Description**: JavaScript/TypeScript linter with security-focused plugins.

**Installation**:
```bash
npm install -D eslint eslint-plugin-security eslint-plugin-no-secrets
```

**Reviewdog Integration**:
```bash
eslint . --format=checkstyle | reviewdog -f=checkstyle -reporter=github-pr-review
```

**Configuration (.eslintrc.json)**:
```json
{
  "plugins": ["security", "no-secrets"],
  "extends": ["plugin:security/recommended"],
  "rules": {
    "no-eval": "error",
    "security/detect-object-injection": "warn",
    "security/detect-non-literal-regexp": "warn"
  }
}
```

**CWE Coverage**: CWE-79, CWE-94, CWE-798, CWE-1004

---

## Secret Detection

### Gitleaks

**Description**: SAST tool for detecting hardcoded secrets like passwords, API keys, and tokens.

**Installation**:
```bash
# Via Homebrew
brew install gitleaks

# Via Docker
docker pull zricethezav/gitleaks:latest
```

**Reviewdog Integration**:
```bash
gitleaks git --redact --exit-code 0 --report-format sarif --report-path - | reviewdog -f=sarif -reporter=github-pr-review
```

**Configuration (.gitleaks.toml)**:
```toml
[extend]
useDefault = true

[[rules]]
id = "custom-api-key"
description = "Custom API Key Pattern"
regex = '''(?i)api[_-]?key[_-]?=.{20,}'''
```

**CWE Coverage**: CWE-798 (Use of Hard-coded Credentials)

---

### TruffleHog

**Description**: Find credentials accidentally committed to git repositories.

**Installation**:
```bash
pip install truffleHog
```

**Reviewdog Integration**:
```bash
trufflehog --json . | reviewdog -f=trufflehog -reporter=github-pr-review
```

**CWE Coverage**: CWE-798

---

## Infrastructure as Code

### Checkov

**Description**: Static code analysis for IaC (Terraform, CloudFormation, Kubernetes, etc.).

**Installation**:
```bash
pip install checkov
```

**Reviewdog Integration**:
```bash
# --skip-download: telemetry/third-party off (no run-config/guideline download from Prisma Cloud)
checkov --skip-download -d . -o sarif | reviewdog -f=sarif -reporter=github-pr-review
```

**Filter by Severity**:
```bash
# Only critical/high
checkov --skip-download -d . --severity CRITICAL,HIGH -o sarif | reviewdog -f=sarif
```

**CWE Coverage**: CWE-250, CWE-284, CWE-326, CWE-601, CWE-668

---

### tfsec

**Description**: Security scanner for Terraform code.

**Installation**:
```bash
brew install tfsec
```

**Reviewdog Integration**:
```bash
tfsec . --format json | reviewdog -f=tfsec -reporter=github-pr-review
```

**CWE Coverage**: CWE-250, CWE-326, CWE-521

---

### Terrascan

**Description**: Detect compliance and security violations across IaC.

**Installation**:
```bash
brew install terrascan
```

**Reviewdog Integration**:
```bash
terrascan scan -o json | reviewdog -f=terrascan -reporter=github-pr-review
```

**CWE Coverage**: CWE-250, CWE-284, CWE-693

---

## Container Security

### Hadolint

**Description**: Dockerfile linter for best practices and security issues.

**Installation**:
```bash
brew install hadolint
```

**Reviewdog Integration**:
```bash
hadolint Dockerfile --format sarif | reviewdog -f=sarif -reporter=github-pr-review
```

**Common Issues Detected**:
- Running as root (CWE-250)
- Exposed secrets in ENV (CWE-798)
- Outdated base images
- Missing health checks

**CWE Coverage**: CWE-250, CWE-798

---

### Trivy

**Description**: Comprehensive container and IaC security scanner.

**Installation**:
```bash
brew install trivy
```

**Reviewdog Integration**:
```bash
# Telemetry off: --skip-version-check --disable-telemetry (both share one request to check.trivy.dev)
trivy fs --skip-version-check --disable-telemetry --format json . | reviewdog -f=trivy -reporter=github-pr-review
```

**Scan Types**:
```bash
# Container images
trivy image --skip-version-check --disable-telemetry --format json myimage:tag | reviewdog -f=trivy

# Filesystem
trivy fs --skip-version-check --disable-telemetry --security-checks vuln,secret --format json . | reviewdog -f=trivy

# Kubernetes manifests
trivy k8s --skip-version-check --disable-telemetry --report=summary --format json | reviewdog -f=trivy
```

**CWE Coverage**: Varies by vulnerability database

---

## Linters and Formatters

### ShellCheck

**Description**: Static analysis tool for shell scripts.

**Installation**:
```bash
brew install shellcheck
```

**Reviewdog Integration**:
```bash
shellcheck -f checkstyle script.sh | reviewdog -f=checkstyle -reporter=github-pr-review
```

**Security Checks**:
- Command injection (CWE-78)
- Unsafe variable expansion
- Insecure temporary files (CWE-377)

**CWE Coverage**: CWE-78, CWE-377

---

### yamllint

**Description**: YAML linter for syntax and best practices.

**Installation**:
```bash
pip install yamllint
```

**Reviewdog Integration**:
```bash
yamllint -f parsable . | reviewdog -f=yamllint -reporter=github-pr-review
```

---

### markdownlint

**Description**: Markdown linter for documentation quality.

**Installation**:
```bash
npm install -g markdownlint-cli
```

**Reviewdog Integration**:
```bash
markdownlint -j . | reviewdog -f=markdownlint -reporter=github-pr-review
```

---

## Multi-Tool Configurations

### Comprehensive Security Scan

Run all security tools in a single reviewdog session:

```yaml
# .reviewdog.yml
runner:
  semgrep:
    cmd: semgrep --metrics=off --config p/default --sarif
    format: sarif
    name: Semgrep SAST
    level: error

  bandit:
    cmd: bandit -r . -f sarif
    format: sarif
    name: Python Security
    level: warning

  gitleaks:
    cmd: gitleaks git --redact --exit-code 0 --report-format sarif --report-path -
    format: sarif
    name: Secret Detection
    level: error

  hadolint:
    cmd: hadolint Dockerfile --format sarif
    format: sarif
    name: Dockerfile Security
    level: warning

  checkov:
    cmd: checkov --skip-download -d . -o sarif --quiet
    format: sarif
    name: IaC Security
    level: error
```

Run with:
```bash
reviewdog -conf=.reviewdog.yml -reporter=github-pr-review
```

---

## Tool Selection Guide

Choose tools based on your tech stack:

**Python Projects**:
- Bandit (SAST)
- Semgrep (Multi-language SAST)
- Gitleaks (Secrets)

**JavaScript/TypeScript**:
- ESLint + security plugins
- Semgrep
- Gitleaks

**Infrastructure/Cloud**:
- Checkov (Terraform, K8s, CloudFormation)
- tfsec (Terraform-specific)
- Hadolint (Dockerfiles)
- Trivy (Containers + IaC)

**Multi-language/Polyglot**:
- Semgrep (20+ languages)
- Gitleaks (Universal secrets)
- ShellCheck (Shell scripts)

---

## Custom Tool Integration

To integrate a custom security tool:

1. **Convert output to supported format** (checkstyle, sarif, rdjson)
2. **Use rdjson for custom tools**:

```json
{
  "source": {
    "name": "custom-scanner",
    "url": "https://example.com"
  },
  "diagnostics": [
    {
      "message": "SQL Injection vulnerability detected",
      "location": {
        "path": "app/models.py",
        "range": {
          "start": {"line": 42, "column": 10}
        }
      },
      "severity": "ERROR",
      "code": {
        "value": "CWE-89",
        "url": "https://cwe.mitre.org/data/definitions/89.html"
      }
    }
  ]
}
```

3. **Pipe to reviewdog**:
```bash
./custom_scanner --json | reviewdog -f=rdjson -name="Custom Scanner"
```

---

## References

- [Reviewdog Supported Tools](https://reviewdog.github.io/supported-tools)
- [rdjson Format Specification](https://github.com/reviewdog/reviewdog/tree/master/proto/rdf)
- [SARIF Format](https://sarifweb.azurewebsites.net/)
