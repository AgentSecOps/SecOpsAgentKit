---
name: dast-zap
description: >
  Dynamic application security testing (DAST) using OWASP ZAP (Zed Attack Proxy) with passive and active scanning,
  API testing, and OWASP Top 10 vulnerability detection. Use when: (1) Performing runtime security testing of web
  applications and APIs, (2) Detecting vulnerabilities like XSS, SQL injection, and authentication flaws in deployed
  applications, (3) Automating security scans in CI/CD pipelines with Docker containers, (4) Conducting authenticated
  testing with session management, (5) Generating security reports with OWASP and CWE mappings for compliance.
version: 0.2.3
maintainer: SirAppSec
category: appsec
tags: [dast, zap, web-security, owasp, vulnerability-scanning, api-testing, penetration-testing]
frameworks: [OWASP, CWE]
dependencies:
  tools: [docker]
  optional: [python3, java]
references:
  - https://www.zaproxy.org/docs/
  - https://www.zaproxy.org/docs/docker/
  - https://www.zaproxy.org/docs/desktop/start/features/
---

# DAST with OWASP ZAP

## Overview

OWASP ZAP (Zed Attack Proxy) is an open-source DAST tool that acts as a manipulator-in-the-middle proxy to intercept,
inspect, and test web application traffic for security vulnerabilities. ZAP provides automated passive and active
scanning, API testing capabilities, and seamless CI/CD integration for runtime security testing.

## Quick Start

> **Telemetry is off in this skill.** ZAP's bundled call-home add-on sends telemetry and checks
> `zaproxy.org` for updates by default, and the Docker packaged scans (`zap-*.py`) download add-on
> updates on every run. Every command here passes `-z "-silent"` (or `zap.sh -silent`), which ZAP
> documents as "does not make any unsolicited requests"; the bundled scripts always add it. Pin the
> image (`zaproxy/zap-stable@sha256:...`) to update ZAP and its add-ons deliberately. Alpha rules
> (`-a`) need an add-on download that `-silent` prevents; only enable them if the user accepts the
> call-home traffic.

### Baseline Scan (Docker)

Run a quick passive security scan:

```bash
# -z "-silent": no telemetry, update checks or add-on downloads (ZAP call-home is on by default)
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py -t https://target-app.example -r baseline-report.html -z "-silent"
```

### Full Active Scan (Docker)

Perform comprehensive active vulnerability testing:

```bash
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-full-scan.py -t https://target-app.example -r full-scan-report.html -z "-silent"
```

### API Scan with OpenAPI Spec

Test APIs using OpenAPI/Swagger specification:

```bash
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-api-scan.py \
  -z "-silent" \
  -t /zap/wrk/openapi-spec.yaml \
  -f openapi \
  -O https://api.target.example \
  -r api-report.html
```

## Core Workflow

### Step 1: Define Scan Scope and Target

Identify the target application URL and define scope:

```bash
# Set target URL
TARGET_URL="https://target-app.example"

# For authenticated scans, prepare authentication context
# See references/authentication_guide.md for detailed setup
```

**Scope Considerations:**
- Exclude third-party domains and CDN URLs
- Include all application subdomains and API endpoints
- Respect scope limitations in penetration testing engagements

### Step 2: Run Passive Scanning

Execute passive scanning to analyze traffic without active attacks:

```bash
# Baseline scan performs spidering + passive scanning
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py \
  -z "-silent" \
  -t $TARGET_URL \
  -r baseline-report.html \
  -J baseline-report.json
```

**What Passive Scanning Detects:**
- Missing security headers (CSP, HSTS, X-Frame-Options)
- Information disclosure in responses
- Cookie security issues (HttpOnly, Secure flags)
- Basic authentication weaknesses
- Application fingerprinting data

### Step 3: Execute Active Scanning

Perform active vulnerability testing (requires authorization):

```bash
# Full scan includes spidering + passive + active scanning
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-full-scan.py \
  -t $TARGET_URL \
  -r full-scan-report.html \
  -J full-scan-report.json \
  -z "-silent -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true"
```

**Active Scanning Coverage:**
- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Path Traversal
- Command Injection
- XML External Entity (XXE)
- Server-Side Request Forgery (SSRF)
- Security Misconfigurations

**WARNING:** Active scanning performs real attacks. Only run against applications you have explicit authorization to test.

### Step 4: Test APIs with Specifications

Scan REST, GraphQL, and SOAP APIs:

```bash
# OpenAPI/Swagger API scan
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-api-scan.py \
  -z "-silent" \
  -t /zap/wrk/openapi.yaml \
  -f openapi \
  -O https://api.target.example \
  -r api-report.html

# GraphQL API scan
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-api-scan.py \
  -z "-silent" \
  -t https://api.target.example/graphql \
  -f graphql \
  --schema /zap/wrk/schema.graphql \
  -r graphql-report.html
```

Consult `references/api_testing_guide.md` for advanced API testing patterns including authentication and rate limiting.

### Step 5: Handle Authentication

For testing authenticated application areas:

```bash
# Header/token auth: the token is read from $API_TOKEN and sent only to the target host
python3 scripts/zap_auth_scanner.py --target $TARGET_URL --auth-type bearer \
  --token-env API_TOKEN --confirm-authorized --output auth-scan-report.html

# Form/HTTP auth: configure login, session handling and a test user in ZAP desktop,
# export the context, then run the scan as that user
python3 scripts/zap_auth_scanner.py --target $TARGET_URL --auth-type form \
  --context-file app.context --context-user testuser --confirm-authorized
```

Authentication methods supported:
- Form-based authentication
- HTTP Basic/Digest authentication
- OAuth 2.0 flows
- API key/token authentication
- Script-based custom authentication

See `references/authentication_guide.md` for detailed authentication configuration.

### Step 6: Analyze Results and Generate Reports

Review findings by risk level:

```bash
# Generate multiple report formats
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-full-scan.py \
  -z "-silent" \
  -t $TARGET_URL \
  -r /zap/wrk/report.html \
  -J /zap/wrk/report.json \
  -x /zap/wrk/report.xml
```

**Risk Levels:**
- **High**: Critical vulnerabilities requiring immediate remediation (SQLi, RCE, authentication bypass)
- **Medium**: Significant security weaknesses (XSS, CSRF, sensitive data exposure)
- **Low**: Security concerns with lower exploitability (information disclosure, minor misconfigurations)
- **Informational**: Security best practices and observations

Map findings to OWASP Top 10 using `references/owasp_mapping.md`.

## Automation & CI/CD Integration

### GitHub Actions Integration

Add ZAP scanning to GitHub workflows:

```yaml
# .github/workflows/zap-scan.yml
name: ZAP Security Scan
on: [push, pull_request]

jobs:
  zap_scan:
    runs-on: ubuntu-latest
    name: OWASP ZAP Baseline Scan
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: ZAP Baseline Scan
        uses: zaproxy/action-baseline@de8ad967d3548d44ef623df22cf95c3b0baf8b25 # v0.15.0
        with:
          target: 'https://staging.target-app.example'
          rules_file_name: '.zap/rules.tsv'
          cmd_options: '-a'
```

### Docker Automation Framework

Use YAML-based automation for advanced workflows:

```bash
# Create automation config (see assets/zap_automation.yaml)
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable \
  zap.sh -cmd -silent -autorun /zap/wrk/zap_automation.yaml
```

The bundled `assets/zap_automation.yaml` template includes:
- Environment configuration
- Spider and AJAX spider settings
- Passive and active scan policies
- Authentication configuration
- Report generation

### CI/CD Best Practices

- Use **baseline scans** for every commit/PR (low false positives)
- Run **full scans** on staging environments before production deployment
- Configure **API scans** for microservices and REST endpoints
- Set **failure thresholds** to break builds on high-severity findings
- Generate **SARIF reports** for GitHub Security tab integration

See `scripts/ci_integration.sh` for complete CI/CD integration examples.

## Security Considerations

- **Authorization**: Always obtain written authorization before scanning production systems or third-party applications
- **Rate Limiting**: Configure scan speed to avoid overwhelming target applications or triggering DDoS protections
- **Sensitive Data**: Never include production credentials in scan configurations; use environment variables or secrets management
- **Scan Timing**: Run active scans during maintenance windows or against dedicated testing environments
- **Legal Compliance**: Adhere to computer fraud and abuse laws; unauthorized scanning may be illegal
- **Audit Logging**: Log all scan executions, targets, findings, and remediation actions for compliance audits
- **Data Retention**: Sanitize scan reports before sharing; they may contain sensitive application data
- **False Positives**: Manually verify findings before raising security incidents; DAST tools generate false positives

## Bundled Resources

### Scripts (`scripts/`)

- `zap_baseline_scan.sh` - Passive baseline scan; propagates ZAP exit codes (0 pass, 1 FAIL, 2 WARN, 3 error)
- `zap_full_scan.sh` - Active scan with authorization prompt, rules file and `FAIL_ON_HIGH` gate
- `zap_api_scan.py` - OpenAPI/SOAP/GraphQL scans; auth header passed via environment, requires `--confirm-authorized`
- `zap_auth_scanner.py` - Header/bearer auth via `ZAP_AUTH_HEADER*`, form/HTTP auth via exported ZAP context
- `ci_integration.sh` - Runs the scans or prints SHA-pinned GitHub Actions, GitLab CI and Jenkins examples

### References (`references/`)

- `authentication_guide.md` - Complete authentication configuration for form-based, OAuth, and token authentication
- `owasp_mapping.md` - Mapping of ZAP alerts to OWASP Top 10 2021 and CWE classifications
- `api_testing_guide.md` - Advanced API testing patterns for REST, GraphQL, SOAP, and WebSocket
- `false_positive_handling.md` - Common false positives and verification techniques

### Assets (`assets/`)

- `zap_automation.yaml` - Automation framework configuration template
- `zap_context.xml` - Context configuration with authentication and session management
- `github_action.yml` - GitHub Actions workflow template
- `gitlab_ci.yml` - GitLab CI pipeline template

## Common Patterns

### Pattern 1: Progressive Scanning (Speed vs. Coverage)

Start with fast scans and progressively increase depth:

```bash
# Stage 1: Quick baseline scan (5-10 minutes)
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py -t $TARGET_URL -r baseline.html -z "-silent"

# Stage 2: Full spider + passive scan (15-30 minutes)
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py -t $TARGET_URL -r baseline.html -c baseline-rules.tsv -z "-silent"

# Stage 3: Targeted active scan on critical endpoints (1-2 hours)
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-full-scan.py -t $TARGET_URL -r full.html -c full-rules.tsv -z "-silent"
```

### Pattern 2: API-First Testing

Prioritize API security testing:

```bash
# 1. Test API endpoints from the specification (-O overrides the host in the spec)
python3 scripts/zap_api_scan.py --format openapi --spec openapi.yaml \
  --target https://api.target.example --confirm-authorized

# 2. Run active scan on discovered API endpoints
# (ZAP automatically includes spidered API routes)

# 3. Test authentication flows
python3 scripts/zap_auth_scanner.py --target https://api.target.example --auth-type bearer --token-env API_TOKEN --confirm-authorized
```

### Pattern 3: Authenticated Web Application Testing

Test complete application including protected areas:

```bash
# 1. Configure the authentication context in ZAP desktop (login URL, logged-in/out
#    indicators, test user) and export it; assets/zap_context.xml shows the shape

# 2. Run authenticated scan as the context user
python3 scripts/zap_auth_scanner.py \
  --target https://app.target.example \
  --auth-type form \
  --context-file app.context \
  --context-user testuser \
  --confirm-authorized \
  --output authenticated-scan.html

# 3. Review session-specific vulnerabilities (CSRF, privilege escalation)
```

### Pattern 4: CI/CD Security Gate

Implement ZAP as a security gate in deployment pipelines:

```bash
# Exit codes: 0 pass, 1 FAIL alerts, 2 WARN alerts, 3 scan error
RULES_FILE=.zap/rules.tsv scripts/zap_baseline_scan.sh https://staging.target.example
# Print pinned GitHub Actions / GitLab / Jenkins examples
scripts/ci_integration.sh github
```

## Integration Points

- **CI/CD**: GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI
- **Issue Tracking**: Jira, GitHub Issues (via SARIF), ServiceNow
- **Security Tools**: Defect Dojo (vulnerability management), SonarQube, OWASP Dependency-Check
- **SDLC**: Pre-production testing phase, security regression testing, penetration testing preparation
- **Authentication**: Integrates with OAuth providers, SAML, API gateways, custom authentication scripts
- **Reporting**: HTML, JSON, XML, Markdown, SARIF (for GitHub Security), PDF (via custom scripts)

## Troubleshooting

### Issue: Docker Container Cannot Reach Target Application

**Solution**: For scanning applications running on localhost or in other containers:

```bash
# Scanning host application from Docker container
# Use docker0 bridge IP instead of localhost
HOST_IP=$(ip -4 addr show docker0 | grep -Po 'inet \K[\d.]+')
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py -t http://$HOST_IP:8080 -z "-silent"

# Scanning between containers - create shared network
docker network create zap-network
docker run --network zap-network -t zaproxy/zap-stable zap-baseline.py -t http://app-container:8080 -z "-silent"
```

### Issue: Scan Completes Too Quickly (Incomplete Coverage)

**Solution**: Increase spider depth and scan duration:

```bash
# Configure spider to crawl deeper
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py \
  -t $TARGET_URL \
  -r report.html \
  -z "-silent -config spider.maxDepth=10 -config spider.maxDuration=60"
```

For JavaScript-heavy applications, use AJAX spider or Automation Framework.

### Issue: High False Positive Rate

**Solution**: Create custom scan policy and rules file:

```bash
# Use bundled false positive handling guide
# See references/false_positive_handling.md

# Generate rules file to suppress false positives
# Format: alert_id  URL_pattern  parameter  CWE_id  WARN|IGNORE|FAIL
echo "10202  https://target.example/static/.*  .*  798  IGNORE" >> .zap/rules.tsv

docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py -t $TARGET_URL -c .zap/rules.tsv -z "-silent"
```

### Issue: Authentication Session Expires During Scan

**Solution**: Configure session re-authentication:

```bash
# In ZAP desktop, set logged-in/logged-out indicators on the context so ZAP detects
# expired sessions and re-authenticates, export the context, then rescan:
python3 scripts/zap_auth_scanner.py \
  --target $TARGET_URL \
  --auth-type form \
  --context-file app.context \
  --context-user testuser \
  --confirm-authorized
```

### Issue: Scan Triggering Rate Limiting or WAF Blocking

**Solution**: Reduce scan aggressiveness:

```bash
# Slower scan with delays between requests
docker run --rm -v "$(pwd):/zap/wrk/:rw" -t zaproxy/zap-stable zap-baseline.py \
  -t $TARGET_URL \
  -r report.html \
  -z "-silent -config scanner.threadPerHost=1 -config scanner.delayInMs=1000"
```

## References

- [OWASP ZAP Documentation](https://www.zaproxy.org/docs/)
- [ZAP Docker Documentation](https://www.zaproxy.org/docs/docker/)
- [OWASP Top 10 2021](https://owasp.org/Top10/)
- [ZAP Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/)
- [GitHub Actions for ZAP](https://github.com/zaproxy/action-baseline)
