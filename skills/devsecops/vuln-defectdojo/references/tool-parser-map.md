# SecOpsAgentKit → DefectDojo Parser Map

Complete mapping of SecOpsAgentKit tools to DefectDojo parser names, required output formats, and the exact export command to produce compatible output.

## Table of Contents
- [Application Security (appsec)](#application-security-appsec)
- [DevSecOps (devsecops)](#devsecops)
- [Secure SDLC (secsdlc)](#secure-sdlc-secsdlc)
- [SARIF (any skill)](#sarif-any-skill)
- [Not Natively Supported](#not-natively-supported)
- [Verifying Available Parsers](#verifying-available-parsers)

---

## Application Security (appsec)

| SecOpsAgentKit Skill | DefectDojo Parser Name | Required Format | Export Command |
|---|---|---|---|
| `sast-semgrep` | `Semgrep JSON Report` | JSON | `semgrep --metrics=off --config p/default . --json > semgrep.json` |
| `sast-bandit` | `Bandit Scan` | JSON | `bandit -r . -f json -o bandit.json` |
| `dast-zap` | `ZAP Scan` | XML | `zap-cli report -o zap.xml -f xml` |
| `dast-zap` (API) | `ZAP API Scan` | JSON | Use ZAP API scan report output |
| `dast-nuclei` | `Nuclei Scan` | JSON | `nuclei -duc -ni -target https://target -json-export nuclei.json` |
| `sca-blackduck` | `Black Duck Hub Scan` | JSON | Export via Black Duck Hub API or Detect `--detect.output.path` |

| `mcp-agent-scan` | `SARIF` | SARIF | `scripts/mcp_config_audit.py --format sarif --output mcp-config.sarif` and `scripts/mcp_tools_snapshot.py check snap/*.json --format sarif --output mcp-tools.sarif` |
| `llm-promptfoo` | `SARIF` | SARIF | `scripts/promptfoo_results.py results.json --format sarif --output llm-redteam.sarif` |
| `api-spectral` | `SARIF` | SARIF | `spectral lint openapi.yaml --format sarif --output spectral.sarif` |

> **Note**: `dast-ffuf` and `api-mitmproxy` do not have native DefectDojo parsers. See [Not Natively Supported](#not-natively-supported).

---

## DevSecOps

| SecOpsAgentKit Skill | DefectDojo Parser Name | Required Format | Export Command |
|---|---|---|---|
| `secrets-gitleaks` | `Gitleaks Scan` | JSON | `gitleaks detect --report-format json --report-path gitleaks.json` |
| `iac-checkov` | `Checkov Scan` | JSON | `checkov --skip-download -d . -o json > checkov.json` |
| `container-grype` | `Anchore Grype` | JSON | `GRYPE_CHECK_FOR_APP_UPDATE=false grype <image> -o json > grype.json` |
| `container-hadolint` | `Hadolint Dockerfile check` | JSON | `hadolint -f json Dockerfile > hadolint.json` |
| `sca-trivy` | `Trivy Scan` | JSON | `trivy image --skip-version-check --disable-telemetry --format json --output trivy.json <image>` (PR mode: `scripts/trivy_diff_scan.sh --output trivy-new-vulns.json`) |
| `sca-slopsquat` | `SARIF` | SARIF | `scripts/check_packages.py --requirements requirements.txt --format sarif --output slopsquat.sarif` |

---

## Secure SDLC (secsdlc)

| SecOpsAgentKit Skill | DefectDojo Parser Name | Required Format | Export Command |
|---|---|---|---|
| `sast-horusec` | `Horusec Scan` | JSON | `horusec start -p . -o json -O horusec.json` |

> **Note**: `sbom-syft` generates SBOMs (not vulnerability findings) and is not imported into DefectDojo directly. Use `container-grype` with `grype sbom:syft.json` to scan a Syft SBOM and then import the Grype output.

---

## SARIF (any skill)

DefectDojo's `SARIF` parser imports SARIF 2.1.0 from any tool. Use it when a tool has no dedicated
parser or when one SARIF pipeline feeds both code scanning and DefectDojo. A dedicated parser,
when one exists, usually maps more fields (CVSS, fix versions) than SARIF.

| Skill | SARIF command |
|---|---|
| `sast-semgrep` | `semgrep scan --metrics=off --config p/default --sarif --output semgrep.sarif` |
| `sast-bandit` | `bandit -r . -f sarif -o bandit.sarif` (Bandit 1.7.8+) |
| `secrets-gitleaks` | `gitleaks git --redact --report-format sarif --report-path gitleaks.sarif` |
| `iac-checkov` | `checkov --skip-download -d . -o sarif --output-file-path .` |
| `sca-trivy` | `trivy fs --skip-version-check --disable-telemetry --format sarif --output trivy.sarif .` |
| `container-grype` | `grype <image> -o sarif > grype.sarif` |
| `container-hadolint` | `hadolint -f sarif Dockerfile > hadolint.sarif` |
| `policy-opa` (conftest) | `conftest test --output sarif <files> > conftest.sarif` |
| `mcp-agent-scan`, `sca-slopsquat`, `llm-promptfoo` | bundled scripts, `--format sarif` |

No SARIF output: `sast-horusec` (JSON, SonarQube), `dast-ffuf`, `webapp-nikto`, `webapp-sqlmap`,
`api-mitmproxy`, `hardening-openscap` (XCCDF; use the `Openscap Vulnerability Scan` parser).

---

## Not Natively Supported

These tools do not have built-in DefectDojo parsers. Options are listed below.

| SecOpsAgentKit Skill | Workaround |
|---|---|
| `dast-ffuf` | Convert ffuf JSON output to a generic finding format, or import manually as a **Generic Findings Import** (CSV). |
| `api-mitmproxy` | Export captured findings as a CSV and use **Generic Findings Import**. |

### Generic Findings Import Format

For tools without a native parser, create a CSV or JSON in DefectDojo's generic format:

```csv
Date,Title,CWE,URL,Severity,Description,Mitigation,Impact,References,Active,Verified
2026-01-15,"SQL Injection in /api/users",89,"https://app.example.com/api/users",High,"Unsanitized input passed to SQL query","Use parameterized queries","Data exfiltration possible","CWE-89",true,false
```

Import using parser name: `Generic Findings Import`

---

## Verifying Available Parsers

To list all parsers available in your DefectDojo instance (useful when upgrading):

```bash
curl -s "$DD_HOST/api/v2/importers/" \
  -H "Authorization: Token $DD_API_KEY" | python3 -m json.tool | grep '"name"'
```

Parser names are **case-sensitive** and must match exactly. The list above reflects DefectDojo parsers as of recent versions — always verify against your running instance.

---

## Re-import vs Import

| Operation | Flag | When to Use |
|---|---|---|
| First scan import | *(no flag)* | Initial import of a tool's findings for an engagement |
| Subsequent scans | `--reimport` | Any scan after the first; auto-closes findings not in new results |

Always use `--reimport` for recurring pipeline scans to avoid duplicates and enable automatic closure of fixed findings.
