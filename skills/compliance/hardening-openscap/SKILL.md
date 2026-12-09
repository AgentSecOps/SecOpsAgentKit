---
name: hardening-openscap
description: >
  OS hardening assessment with OpenSCAP and ComplianceAsCode (SCAP Security Guide) content: scan
  Linux hosts, VM and container images against CIS, DISA STIG, PCI DSS, HIPAA, ANSSI and other
  profiles; tailor profiles; generate Bash/Ansible remediation for failed rules; gate on score or
  severity; and track drift between scans. Use when: (1) checking RHEL, Rocky/Alma, Fedora, SLES,
  Debian or Ubuntu systems against CIS or STIG, (2) producing OS-level compliance evidence,
  (3) generating remediation playbooks from scan results, (4) gating golden images in CI,
  (5) comparing scans to track hardening progress or regressions.
version: 0.1.0
maintainer: asrour
category: compliance
tags: [openscap, scap, xccdf, cis-benchmark, stig, hardening, complianceascode, pci-dss, compliance]
frameworks: [NIST, PCI-DSS, HIPAA, SOC2, ISO27001]
dependencies:
  tools: [oscap, python3]
  access: [root on the scanned host, or read access to the image]
references:
  - https://github.com/OpenSCAP/openscap
  - https://github.com/ComplianceAsCode/content
  - https://static.open-scap.org/
---

# OS Hardening Assessment with OpenSCAP

## Overview

Two projects work together:

- [OpenSCAP](https://github.com/OpenSCAP/openscap) (~1.9k stars, LGPL-2.1, NIST-certified SCAP
  scanner): the `oscap` CLI that evaluates SCAP content. This skill targets **1.4.6** (1.3.x is
  still maintained; Ubuntu 24.04 ships 1.3.9)
- [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) (~2.9k stars), packaged as
  SCAP Security Guide (SSG): the rules, profiles and remediations, built into data streams such as
  `ssg-rhel9-ds.xml`. This skill targets **v0.1.83**

The scanner is generic; the checks and fixes live in the content. Keep both current.

## Quick Start

```bash
# RHEL / Rocky / Alma / Fedora
sudo dnf install -y openscap-scanner scap-security-guide
ls /usr/share/xml/scap/ssg/content/       # ssg-rhel9-ds.xml, ssg-rhel10-ds.xml, ...

# List profiles in a data stream
oscap info --profiles /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Scan against CIS Level 1 Server; keep XCCDF results, ARF and the HTML report
sudo oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_cis_server_l1 \
  --results results.xml --results-arf arf.xml --report report.html \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Summarize and gate
scripts/oscap_report.py results.xml --fail-on high --min-score 85
```

`oscap xccdf eval` exits **0** when all rules pass, **2** when at least one rule fails, and **1** on
errors, so don't treat 2 as a tool failure in CI. The score is in the results XML (there is no
`Score:` line on stdout); `oscap_report.py` reads it.

## Content and Profiles

| Platform | Data stream | Common profiles (`xccdf_org.ssgproject.content_profile_<id>`) |
|---|---|---|
| RHEL 9 / 10 (and rebuilds) | `ssg-rhel9-ds.xml`, `ssg-rhel10-ds.xml` | `cis_server_l1`, `cis` (Level 2 Server), `cis_workstation_l1`, `cis_workstation_l2`, `stig`, `stig_gui`, `pci-dss`, `hipaa`, `anssi_bp28_*`, `cui`, `e8`, `ism_o`, `ospp` |
| Ubuntu 22.04 / 24.04 | `ssg-ubuntu2204-ds.xml`, `ssg-ubuntu2404-ds.xml` | `cis_level1_server`, `cis_level2_server`, `cis_level1_workstation`, `cis_level2_workstation`, `stig` |
| Debian 11-13, SLES 12/15/16, Amazon Linux 2023, Oracle Linux 9 | `ssg-<product>-ds.xml` | Run `oscap info --profiles` |

There is no `cis_server_l2` profile on RHEL: Level 2 Server is `cis`. Always list profiles from the
exact data stream instead of guessing IDs; they differ by product and release.

Getting content where the distribution package is missing or stale (Ubuntu's `ssg-debderived` is
0.1.71): download `scap-security-guide-0.1.83.zip` from the ComplianceAsCode GitHub release (it
contains the built data streams) and verify it before use:

```bash
sha512sum -c scap-security-guide-0.1.83.zip.sha512
```

## Core Workflows

### Workflow 1: Baseline a Host

1. Pick the profile matching the policy you are measured against (CIS level, STIG, PCI DSS)
2. Run `oscap xccdf eval` as root with `--results`, `--results-arf` and `--report`
3. `scripts/oscap_report.py results.xml --output summary.md` for failing rules by severity, with CCE
   identifiers
4. Open `report.html` for each failed rule's rationale, check details and remediation
5. Store results with host, date, content version and profile as evidence

Evaluate a single rule while fixing it: `--rule xccdf_org.ssgproject.content_rule_<id>`.

### Workflow 2: Tailor the Profile

Every exception needs an approval. Encode approved deviations in a tailoring file, not by editing
content or ignoring failures:

```bash
# From the JSON tailoring asset (short IDs are expanded with the ssgproject namespace)
autotailor --json-tailoring assets/tailoring.json -o tailoring.xml \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Or on the command line
autotailor -u xccdf_org.ssgproject.content_rule_<rule_id> \
  -V var_accounts_tmout=15_min -p cis_server_l1_site -o tailoring.xml \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml cis_server_l1

oscap xccdf eval --tailoring-file tailoring.xml \
  --profile xccdf_org.ssgproject.content_profile_cis_server_l1_site \
  --results results.xml --report report.html /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
```

Keep `tailoring.xml` in Git next to the change ticket for each deviation. `assets/tailoring.json`
shows rule selection, a severity change, and variable changes by option ID and by value.

### Workflow 3: Remediate

Generate fixes **from results**, so they cover only rules that failed on that host:

```bash
RESULT_ID=xccdf_org.open-scap_testresult_xccdf_org.ssgproject.content_profile_cis_server_l1
oscap xccdf generate fix --fix-type ansible --result-id "$RESULT_ID" \
  --output remediate.yml results.xml
oscap xccdf generate fix --fix-type bash --result-id "$RESULT_ID" \
  --output remediate.sh results.xml
```

Other fix types: `puppet`, `anaconda`, `kickstart`, `ignition`, `kubernetes`, `blueprint`, `bootc`.
Without `--result-id`, `generate fix --profile <id> <datastream>` produces fixes for the whole
profile (useful for image builds).

Remediation changes authentication, SSH, audit, firewall, mount and kernel settings, which can lock
out users or break applications. Review the generated playbook, run it in staging first, apply it
under change control with a rollback (snapshot), then rescan. Don't use `oscap xccdf eval
--remediate` on production systems: it applies all fixes during the scan with no review step.

### Workflow 4: Track Drift and Progress

`oscap xccdf generate report` renders a single result and does not compare scans. Compare two
scans with the script instead:

```bash
scripts/oscap_report.py after.xml --baseline before.xml --output delta.md
scripts/oscap_report.py after.xml --baseline before.xml --fail-on-new   # gate on regressions
```

It reports score change, new failures, rules no longer failing, and still-failing counts.

### Workflow 5: Images and Containers

```bash
# Podman image or container (offline, from the mounted filesystem)
sudo oscap-podman registry.example/app:1.4 xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_cis_server_l1 \
  --results img-results.xml /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Golden VM images or chroots: oscap-vm, oscap-chroot; bootc image mode: oscap-im
```

`oscap-docker image-cve <image> --results cve.xml --report cve.html` checks CVEs only for Red Hat
based images (it downloads the Red Hat CVE stream); `--report` requires `--results`. For CVEs in
any image, use the `sca-trivy` or `container-grype` skills. Many host rules (bootloader, kernel,
services) are not applicable inside containers; expect `notapplicable` results.

### Workflow 6: Gate Golden Images in CI

```bash
set +e
oscap xccdf eval --profile "$PROFILE" --results results.xml --report report.html "$DATASTREAM"
rc=$?
set -e
[ "$rc" -eq 1 ] && { echo "oscap error"; exit 1; }      # 2 = rule failures, handled below
scripts/oscap_report.py results.xml --fail-on high --min-score 90 --output summary.md
```

Publish `report.html` and `summary.md` as build artifacts, and keep `results.xml` for
`--baseline` comparisons in the next build.

### Workflow 7: Track in DefectDojo

DefectDojo's `Openscap Vulnerability Scan` parser reads XCCDF results (`--results` output, root
element `Benchmark`), not ARF. Import with the `vuln-defectdojo` skill and re-import per scan to
close fixed findings.

## Security Considerations

- **Access control**: scans need root to read protected configuration; run them through
  configuration management or a dedicated, audited account. `oscap-ssh` scans remote hosts over
  SSH with `sudo`; use key-based authentication and restrict that account.
- **Remote resources**: some data streams reference remote OVAL (e.g. vendor CVE feeds).
  `--fetch-remote-resources` downloads them at scan time; in restricted networks, mirror them and
  use `--local-files <dir>` instead.
- **Sensitive data handling**: ARF and OVAL results include system characteristics (users, packages,
  file permissions, configuration values). Store them with restricted access, or use
  `--thin-results` / `--without-syschar` when full detail is not needed.
- **Content integrity**: install content from distribution repositories (signed packages) or the
  upstream release with its `.sha512`; `--enforce-signature` processes only signed data streams.
- **Change safety**: never auto-remediate production without review and rollback (see Workflow 3).
- **Audit logging**: keep dated results, the content version and the tailoring file for each scan
  as audit evidence; log who ran remediation.
- **Compliance**: CIS and STIG baselines support PCI DSS 4.0 Req 2.2, HIPAA 164.312, SOC 2 CC6/CC7,
  ISO 27001:2022 A.8.9 and NIST SP 800-53 CM-6/CM-7. Automated results cover technical controls
  only; manual rules still need evidence.

## Bundled Resources

### Scripts (`scripts/`)

- `oscap_report.py` - Summarizes XCCDF or ARF results (profile, target, score, result counts,
  failing rules by severity with CCE), compares with `--baseline` (score change, new failures, no
  longer failing), and gates with `--fail-on`, `--min-score` and `--fail-on-new`; refuses XML with
  a DTD; Markdown or JSON

### Assets (`assets/`)

- `tailoring.json` - ComplianceAsCode JSON tailoring for RHEL 9 CIS Level 1 Server (rule selection,
  severity change, variables by option and by value) for `autotailor --json-tailoring`

## Integration Points

- **k8s-kube-bench**: CIS for Kubernetes nodes; OpenSCAP covers the underlying OS
- **cspm-prowler**: cloud control plane posture; OpenSCAP covers instance OS configuration
- **sca-trivy / container-grype**: CVEs in images; OpenSCAP covers configuration
- **vuln-defectdojo**: XCCDF import and tracking

## Troubleshooting

- **`No profile matching suffix`**: list profiles with `oscap info --profiles` for that data stream
- **Many `notapplicable` results**: wrong data stream for the OS, or scanning a container
- **`notchecked` results**: rules without automated checks; collect manual evidence
- **Exit code 2 fails CI**: expected when rules fail; gate with `oscap_report.py` instead

## References

- [OpenSCAP user manual](https://static.open-scap.org/openscap-1.3/oscap_user_manual.html)
- [ComplianceAsCode content](https://github.com/ComplianceAsCode/content) and its
  [releases](https://github.com/ComplianceAsCode/content/releases)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) and
  [DISA STIGs](https://public.cyber.mil/stigs/)
