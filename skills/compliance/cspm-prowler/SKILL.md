---
name: cspm-prowler
description: >
  Cloud security posture management with Prowler (open source, Apache-2.0) across AWS, Azure,
  GCP, Kubernetes, Microsoft 365 and GitHub: read-only misconfiguration scanning, compliance
  assessments (CIS, PCI DSS 4.0, SOC 2, HIPAA, NIST 800-53, ISO 27001:2022, GDPR, NIS2, FedRAMP),
  OCSF/SARIF output, severity gating and DefectDojo import. Use when: (1) auditing cloud accounts for
  misconfigurations (public storage, IAM, logging, encryption, network exposure), (2) producing
  compliance evidence for a framework, (3) running scheduled posture scans in CI with OIDC,
  (4) triaging and summarizing Prowler findings, (5) tracking posture drift over time.
version: 0.1.0
maintainer: asrour
category: compliance
tags: [prowler, cspm, cloud-security, aws, azure, gcp, kubernetes, cis, pci-dss, soc2, compliance]
frameworks: [NIST, SOC2, PCI-DSS, GDPR, ISO27001, HIPAA]
dependencies:
  tools: [prowler, python3]
  access: [cloud read-only role]
references:
  - https://github.com/prowler-cloud/prowler
  - https://docs.prowler.com/
  - https://hub.prowler.com/
---

# Cloud Security Posture Management with Prowler

## Overview

[Prowler](https://github.com/prowler-cloud/prowler) (~15k stars) runs read-only checks against
cloud and SaaS APIs: 662 AWS, 191 Azure, 110 GCP and 92 Kubernetes checks (5.54.0), mapped to
50+ compliance frameworks. This skill targets the **Prowler CLI 5.54.0**.

Behaviour to know:

- Exit code **3** means unmuted failed findings exist (`--ignore-exit-code-3` / `-z` disables it);
  other non-zero codes are errors
- Default outputs are CSV, OCSF JSON and HTML in `./output/`; formats are `csv`, `json-ocsf`,
  `json-asff`, `html`, `sarif`
- `--fixer` **changes cloud resources** to remediate findings: never use it without explicit approval
  and a change ticket

## Quick Start

```bash
# Install a pinned version in an isolated environment (Python 3.10-3.13)
pipx install "prowler==5.54.0"

# AWS with a named read-only profile, all regions, default outputs
prowler aws --profile security-audit

# Only critical/high, one framework, OCSF + SARIF
prowler aws --profile security-audit --severity critical high \
  --compliance cis_6.0_aws --output-formats json-ocsf sarif

# Summarize and gate (exit 1 on open critical findings)
scripts/prowler_report.py output/*.ocsf.json --framework CIS-6.0 --fail-on critical
```

Discover what is available instead of guessing IDs:

```bash
prowler aws --list-compliance        # e.g. cis_6.0_aws, pci_4.0_aws, soc2_aws, hipaa_aws
prowler aws --list-checks            # check IDs, e.g. s3_bucket_public_access
prowler aws --list-services
prowler aws --list-compliance-requirements cis_6.0_aws
```

## Core Workflows

### Workflow 1: Account Posture Assessment

1. Create a scan identity with read-only access only (see Access Control)
2. Run `prowler <provider>` with default outputs; scope with `--region` / `--filter-region`,
   `--services` or `--checks` for large estates
3. Summarize: `scripts/prowler_report.py output/*.ocsf.json --format markdown`
4. Triage by severity, then by blast radius (public exposure, IAM, logging, encryption)
5. Record accepted risks in a mutelist (`--mutelist-file`) with owner, reason and expiry instead of
   ignoring them; muted findings stay visible as `Suppressed`

### Workflow 2: Compliance Evidence

```bash
prowler aws --compliance pci_4.0_aws soc2_aws --output-formats csv json-ocsf html
scripts/prowler_report.py output/*.ocsf.json --framework PCI-4.0 --output pci-summary.md
```

Prowler writes per-framework CSVs under `output/compliance/`. The `--framework` key for the
report script is the key in each finding's `unmapped.compliance` (e.g. `CIS-6.0`, `PCI-4.0`,
`SOC2`); check the JSON if unsure. Treat automated results as evidence for technical controls only:
procedural requirements still need manual evidence.

### Workflow 3: Scheduled Scans in CI

`assets/github-actions-prowler.yml` runs weekly with GitHub OIDC (no stored AWS keys), the pinned
official Prowler action and image, SARIF upload, and a severity gate through
`prowler_report.py`. Set `vars.PROWLER_ROLE_ARN` and restrict the role's trust policy `sub` claim
to the repository and branch.

### Workflow 4: Multi-Account (AWS Organizations)

```bash
# Assume a read-only role in each member account from a delegated security account
prowler aws --role arn:aws:iam::<account-id>:role/ProwlerScanRole --external-id "$EXTERNAL_ID"
```

Iterate over accounts from your inventory, write each run to its own `--output-directory`, then
summarize all OCSF files together with `prowler_report.py` (it groups by account and region).

### Workflow 5: Kubernetes and Other Providers

```bash
prowler kubernetes --kubeconfig-file ~/.kube/config --compliance cis_1.12_kubernetes
prowler azure --az-cli-auth --compliance cis_6.0_azure
prowler gcp --project-id my-project --compliance cis_5.0_gcp
```

Use provider `--help` for authentication options; prefer workload identity or CLI-delegated auth over
static credentials.

### Workflow 6: Track in DefectDojo

DefectDojo has a `Prowler` parser (and `AWS Prowler V3plus` for older outputs). Import OCSF results
with the `vuln-defectdojo` skill and use re-import to auto-close resolved findings.

## Severity Triage

| Severity | Typical examples | Target |
|---|---|---|
| Critical | Root account without MFA, public buckets with sensitive data, wildcard admin policies | Fix immediately |
| High | Security groups open to 0.0.0.0/0 on admin ports, unencrypted databases, disabled CloudTrail | Days |
| Medium | Missing log retention, IMDSv1 allowed, unrotated keys | Sprint |
| Low / Informational | Hygiene and tagging | Backlog |

## Security Considerations

- **Access control**: scan with read-only identities only. AWS: `SecurityAudit` +
  `ViewOnlyAccess` + Prowler's
  [`prowler-additions-policy.json`](https://github.com/prowler-cloud/prowler/blob/master/permissions/prowler-additions-policy.json)
  (read-only). Azure: Reader + the documented custom role. Never scan with admin credentials, and
  never grant write access unless `--fixer` use is approved.
- **Sensitive data handling**: outputs contain account IDs, resource ARNs, IPs and sometimes
  configuration values. Store results in restricted locations, set artifact retention, and redact
  before sharing externally. `--scan-secrets-validate` validates discovered secrets against
  provider APIs: only enable it when approved.
- **Credentials**: prefer OIDC/SSO and short-lived roles; never commit credentials or put them on
  the command line; use profiles or environment-injected short-lived tokens.
- **Audit logging**: scans generate many read API calls in CloudTrail and equivalents; tell the
  SOC before the first run and tag the scan role so its activity is identifiable.
- **Compliance**: map results to SOC 2 CC7.1, PCI DSS 4.0 Req 2 and 11, ISO 27001:2022 A.8.9
  (configuration management) and NIST 800-53 CM-6/RA-5. Keep dated outputs as audit evidence.
- **Safe defaults**: no remediation (`--fixer`), no third-party lookups (`--shodan`), no data sent to
  Prowler Cloud (`--push-to-cloud`) unless explicitly requested.

## Bundled Resources

### Scripts (`scripts/`)

- `prowler_report.py` - Summarizes OCSF output (open failures by severity, top checks,
  account/region, compliance frameworks and failing requirements); `--fail-on` severity gate;
  Markdown or JSON

### Assets (`assets/`)

- `github-actions-prowler.yml` - Weekly AWS scan with OIDC, pinned action/image, SARIF upload,
  severity gate and artifacts

## Integration Points

- **policy-opa**: preventive policy-as-code complements Prowler's detective checks
- **iac-checkov / sca-trivy**: catch misconfigurations in IaC before they reach the cloud
- **vuln-defectdojo**: track findings and SLAs over time
- **ir-velociraptor**: investigate hosts when posture findings suggest active compromise

## Troubleshooting

- **AccessDenied on some checks**: the additions policy is missing, so those checks cannot evaluate
  their resources; attach it and rerun before treating results as complete
- **Very long scans**: limit regions (`--region`) and services (`--services`), or use `--checks`
- **Exit code 3 breaks CI**: expected when failures exist; gate with `prowler_report.py --fail-on`
  instead, or pass `-z`

## References

- [Prowler documentation](https://docs.prowler.com/) and [Prowler Hub](https://hub.prowler.com/)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [OCSF schema](https://schema.ocsf.io/)
