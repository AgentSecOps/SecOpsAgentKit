---
name: sca-blackduck
description: >
  Software Composition Analysis (SCA) using Black Duck for identifying open source
  vulnerabilities, license compliance risks, and supply chain security threats with CVE,
  CWE, and OWASP framework mapping. Use when: (1) Scanning dependencies for known
  vulnerabilities and security risks, (2) Analyzing open source license compliance and
  legal risks, (3) Identifying outdated or unmaintained dependencies, (4) Integrating
  SCA into CI/CD pipelines for continuous dependency monitoring, (5) Providing remediation
  guidance for vulnerable dependencies with CVE and CWE mappings, (6) Assessing supply
  chain security risks and third-party component threats.
version: 0.2.3
maintainer: SirAppSec
category: appsec
tags: [sca, blackduck, dependency-scanning, vulnerability-management, license-compliance, supply-chain, cve, owasp]
frameworks: [OWASP, CWE, NIST, SOC2, PCI-DSS]
dependencies:
  tools: [java, git, detect]
  access: [blackduck-url, api-token]
references:
  - https://documentation.blackduck.com/bundle/detect/page/introduction.html
  - https://owasp.org/www-project-dependency-check/
  - https://nvd.nist.gov/
  - https://www.cisa.gov/sbom
---

# Software Composition Analysis with Black Duck

## Overview

Perform comprehensive Software Composition Analysis (SCA) using Black Duck to identify
security vulnerabilities, license compliance risks, and supply chain threats in open source
dependencies. This skill provides automated dependency scanning, vulnerability detection with
CVE mapping, license risk analysis, and remediation guidance aligned with OWASP and NIST standards.

## Quick Start

Scan a project with the bundled wrapper. It downloads a pinned Detect release,
verifies its SHA-256, and passes the API token through the environment:

```bash
export BLACKDUCK_URL=https://blackduck.example.com
export BLACKDUCK_TOKEN=<api token>
scripts/blackduck_scan.py --project "MyProject" --version "1.0.0" --fail-on-policy
```

To run Detect directly, reuse the verified jar the wrapper caches and keep credentials
in the environment (`BLACKDUCK_URL`, `BLACKDUCK_API_TOKEN`). Never pipe a remote
script into a shell:

```bash
export DETECT_JAR=~/.cache/blackduck-detect/detect-11.5.1.jar
export BLACKDUCK_API_TOKEN="$BLACKDUCK_TOKEN"
# Telemetry off: Detect sends usage metrics to Google Analytics ("phone home") unless this is set
export BLACKDUCK_SKIP_PHONE_HOME=true
java -jar "$DETECT_JAR" \
  --detect.project.name="MyProject" \
  --detect.project.version.name="1.0.0"
```

> **Telemetry is off in this skill.** Detect reports anonymized usage metrics to Google Analytics by
> default ("phone home"). `scripts/blackduck_scan.py` and the CI examples set
> `BLACKDUCK_SKIP_PHONE_HOME=true`; keep it exported in any shell where you run Detect directly.
> Scan data itself goes only to your own Black Duck server (`BLACKDUCK_URL`).

Scan with policy violation enforcement:

```bash
# Fail build on policy violations
java -jar "$DETECT_JAR" \
  --detect.policy.check.fail.on.severities=BLOCKER,CRITICAL
```

## Core Workflows

### Workflow 1: Initial Dependency Security Assessment

Progress:
[ ] 1. Identify package managers and dependency manifests in codebase
[ ] 2. Run `scripts/blackduck_scan.py` with project detection
[ ] 3. Analyze vulnerability findings categorized by severity (CRITICAL, HIGH, MEDIUM, LOW)
[ ] 4. Map CVE findings to CWE and OWASP Top 10 categories
[ ] 5. Review license compliance risks and policy violations
[ ] 6. Generate prioritized remediation report with upgrade recommendations

Work through each step systematically. Check off completed items.

### Workflow 2: Vulnerability Remediation

1. Review scan results and identify critical/high severity vulnerabilities
2. For each vulnerability:
   - Check if fixed version is available
   - Review breaking changes in upgrade path
   - Consult `references/remediation_strategies.md` for vulnerability-specific guidance
3. Apply dependency updates using package manager
4. Re-scan to validate fixes
5. Document any vulnerabilities accepted as risk with justification

### Workflow 3: License Compliance Analysis

1. Run Black Duck scan with license risk detection enabled
2. Review components flagged with license compliance issues
3. Categorize by risk level:
   - **High Risk**: GPL, AGPL (copyleft licenses)
   - **Medium Risk**: LGPL, MPL (weak copyleft)
   - **Low Risk**: Apache, MIT, BSD (permissive)
4. Consult legal team for high-risk license violations
5. Document license decisions and create policy exceptions if approved

### Workflow 4: CI/CD Integration

1. Add Black Duck Detect to the CI/CD pipeline using `assets/ci_integration/`
2. Configure environment variables for Black Duck URL and API token
3. Set policy thresholds (fail on CRITICAL/HIGH vulnerabilities)
4. Enable SBOM generation for supply chain transparency
5. Configure alerts for new vulnerabilities in production dependencies

### Workflow 5: Supply Chain Risk Assessment

1. Identify direct and transitive dependencies
2. Analyze component quality metrics:
   - Maintenance activity (last update, commit frequency)
   - Community health (contributors, issue resolution)
   - Security track record (historical CVEs)
3. Flag high-risk components (unmaintained, few maintainers, security issues)
4. Review alternative components with better security posture
5. Document supply chain risks and mitigation strategies

## Security Considerations

- **Sensitive Data Handling**: Black Duck scans require API tokens with read/write access.
  Store credentials securely in secrets management (Vault, AWS Secrets Manager).
  Never commit tokens to version control.

- **Access Control**: Limit Black Duck access to authorized security and development teams.
  Use role-based access control (RBAC) for scan result visibility and policy management.

- **Audit Logging**: Log all scan executions with timestamps, user, project version, and
  findings count for compliance auditing. Enable Black Duck's built-in audit trail.

- **Compliance**: SCA scanning supports SOC2, PCI-DSS, GDPR, and HIPAA compliance by
  tracking third-party component risks. Generate SBOM for regulatory requirements.

- **Safe Defaults**: Configure policies to fail builds on CRITICAL and HIGH severity
  vulnerabilities. Use allowlists sparingly with documented business justification.

## Supported Package Managers

Black Duck Detect automatically identifies and scans:

- **JavaScript/Node**: npm, yarn, pnpm
- **Python**: pip, pipenv, poetry
- **Java**: Maven, Gradle
- **Ruby**: Bundler, gem
- **.NET**: NuGet
- **Go**: go modules
- **PHP**: Composer
- **Rust**: Cargo
- **C/C++**: Conan, vcpkg
- **Docker**: Container image layers

## Bundled Resources

### Scripts

- `scripts/blackduck_scan.py` - Runs a pinned, checksum-verified Detect jar without a shell, keeps the token out of argv, gates on Detect's policy check, and writes scan metadata. Findings stay in Black Duck; the script does not count or parse them.

### References

- `references/cve_cwe_owasp_mapping.md` - CVE to CWE and OWASP Top 10 mapping
- `references/remediation_strategies.md` - Vulnerability remediation patterns and upgrade strategies
- `references/license_risk_guide.md` - License compliance risk assessment and legal guidance
- `references/supply_chain_threats.md` - Common supply chain attack patterns and mitigations

### Assets

- `assets/ci_integration/github_actions.yml` - GitHub Actions workflow (pinned, checksum-verified Detect; SHA-pinned actions)
- `assets/ci_integration/gitlab_ci.yml` - GitLab CI policy gate and scheduled full report
- `assets/ci_integration/jenkins_pipeline.groovy` - Jenkins pipeline using credential bindings
- `assets/policy_templates/` - Pre-configured security and compliance policies
- `assets/blackduck_config.yml` - Recommended Black Duck Detect configuration

## Common Patterns

### Pattern 1: Daily Dependency Security Baseline

```bash
# Run comprehensive scan and generate SBOM
scripts/blackduck_scan.py \
  --project "MyApp" \
  --version "1.0.0" \
  --output scan-metadata.json \
  --risk-report
```

### Pattern 2: Pull Request Dependency Gate

```bash
# Scan PR changes, fail on new high-severity vulnerabilities
java -jar "$DETECT_JAR" \
  --detect.policy.check.fail.on.severities=CRITICAL,HIGH \
  --detect.wait.for.results=true
```

### Pattern 3: License Compliance Audit

```bash
# Generate license compliance report
java -jar "$DETECT_JAR" \
  --detect.project.name="MyApp" \
  --detect.project.version.name="1.0.0" \
  --detect.notices.report=true
```

### Pattern 4: Vulnerability Research and Triage

Triage in the Black Duck UI or export the project version's vulnerable components
through the Black Duck REST API, then follow `references/remediation_strategies.md`.

### Pattern 5: SBOM Generation for Compliance

Black Duck generates SBOMs server-side: request an SPDX or CycloneDX SBOM report for the
project version in the UI or through the SBOM report REST API. For a local SBOM without a
Black Duck server, use the `sbom-syft` skill.

## Integration Points

### CI/CD Integration

- **GitHub Actions**: Use Black Duck's official action (`blackduck-inc/black-duck-security-scan`) pinned to a full commit SHA
- **GitLab CI**: Run as security scanning job with dependency scanning template
- **Jenkins**: Execute Detect as pipeline step with quality gates
- **Azure DevOps**: Integrate using Black Duck extension from marketplace


### Security Tool Integration

- **SIEM/SOAR**: Export findings in JSON/CSV for ingestion into Splunk, ELK
- **Vulnerability Management**: Integrate with Jira, ServiceNow, DefectDojo
- **Secret Scanning**: Combine with Gitleaks, TruffleHog for comprehensive security
- **SAST Tools**: Use alongside Semgrep, Bandit for defense-in-depth

### SDLC Integration

- **Requirements Phase**: Define acceptable license and vulnerability policies
- **Development**: IDE plugins provide real-time dependency security feedback
- **Code Review**: Automated dependency review in PR workflow
- **Testing**: Validate security of third-party components
- **Deployment**: Final dependency gate before production release
- **Operations**: Continuous monitoring for new vulnerabilities in production

## Severity Classification

Black Duck classifies vulnerabilities by CVSS score and severity:

- **CRITICAL** (CVSS 9.0-10.0): Remotely exploitable with severe impact (RCE, SQLi)
- **HIGH** (CVSS 7.0-8.9): Significant security risks requiring immediate attention
- **MEDIUM** (CVSS 4.0-6.9): Moderate security weaknesses needing remediation
- **LOW** (CVSS 0.1-3.9): Minor security issues or defense-in-depth improvements
- **NONE** (CVSS 0.0): Informational findings

## Policy Management

### Creating Security Policies

1. Define organizational risk thresholds (e.g., fail on CVSS >= 7.0)
2. Configure license compliance rules in Black Duck policy management (starting point: `assets/policy_templates/`)
3. Set component usage policies (blocklists for known malicious packages)
4. Enable operational risk policies (unmaintained dependencies, age thresholds)
5. Document policy exceptions with business justification and expiration dates

### Policy Enforcement

```bash
# Enforce custom policy during scan
java -jar "$DETECT_JAR" \
  --detect.policy.check.fail.on.severities=BLOCKER,CRITICAL \
  --detect.wait.for.results=true
```

## Performance Optimization

For large projects with many dependencies:

```bash
# Use intelligent scan mode (incremental)
java -jar "$DETECT_JAR" \
  --detect.detector.search.depth=3 \
  --detect.blackduck.signature.scanner.snippet.matching=SNIPPET_MATCHING \
  --detect.parallel.processors=4

# Exclude test and development dependencies
java -jar "$DETECT_JAR" \
  --detect.excluded.detector.types=PIP,NPM_PACKAGE_LOCK \
  --detect.npm.include.dev.dependencies=false
```

## Troubleshooting

### Issue: Too Many False Positives

**Solution**:
- Review vulnerability applicability (is vulnerable code path used?)
- Use vulnerability suppression with documented justification
- Configure component matching precision in Black Duck settings
- Verify component identification accuracy (check for misidentified packages)

### Issue: License Compliance Violations

**Solution**:
- Review component licenses in Black Duck dashboard
- Consult `references/license_risk_guide.md` for risk assessment
- Replace high-risk licensed components with permissive alternatives
- Obtain legal approval and document policy exceptions

### Issue: Scan Not Detecting Dependencies

**Solution**:
- Verify package manager files are present (package.json, requirements.txt, pom.xml)
- Check Black Duck Detect logs for detector failures
- Ensure dependencies are installed before scanning (run npm install, pip install)
- Use `--detect.detector.search.depth` to increase search depth

### Issue: Slow Scan Performance

**Solution**:
- Use snippet matching instead of full file matching
- Increase `--detect.parallel.processors` for multi-core systems
- Exclude test directories and development dependencies
- Use intelligent/rapid scan mode for faster feedback

## Advanced Usage

### Vulnerability Analysis

For detailed vulnerability research, consult `references/remediation_strategies.md`.

Key remediation strategies:
1. **Upgrade**: Update to fixed version (preferred)
2. **Patch**: Apply security patch if upgrade not feasible
3. **Replace**: Switch to alternative component without vulnerability
4. **Mitigate**: Implement workarounds or compensating controls
5. **Accept**: Document risk acceptance with business justification

### Supply Chain Security

See `references/supply_chain_threats.md` for comprehensive coverage of:
- Dependency confusion attacks
- Typosquatting and malicious packages
- Compromised maintainer accounts
- Backdoored dependencies
- Unmaintained and abandoned projects

### SBOM Generation and Management

Black Duck supports standard SBOM formats:
- **CycloneDX**: Modern, machine-readable format for vulnerability management
- **SPDX**: ISO/IEC standard for software package data exchange

Use SBOMs for:
- Supply chain transparency
- Regulatory compliance (Executive Order 14028)
- Incident response (rapid vulnerability identification)
- M&A due diligence

## Best Practices

1. **Shift Left**: Integrate SCA early in development lifecycle
2. **Policy-Driven**: Define clear policies for vulnerabilities and licenses
3. **Continuous Monitoring**: Run scans on every commit and nightly for production
4. **Remediation Prioritization**: Focus on exploitable vulnerabilities first
5. **SBOM Management**: Maintain up-to-date SBOM for all production applications
6. **Supply Chain Hygiene**: Regularly review dependency health and maintainability
7. **License Compliance**: Establish license approval process before adoption
8. **Defense in Depth**: Combine SCA with SAST, DAST, and security testing

## References

- [Black Duck Documentation](https://documentation.blackduck.com/bundle/detect/page/introduction.html)
- [Black Duck Detect](https://documentation.blackduck.com/bundle/detect/page/introduction.html)
- [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/)
- [National Vulnerability Database](https://nvd.nist.gov/)
- [SBOM Standards (CISA)](https://www.cisa.gov/sbom)
- [CycloneDX SBOM Standard](https://cyclonedx.org/)
- [SPDX License List](https://spdx.org/licenses/)
