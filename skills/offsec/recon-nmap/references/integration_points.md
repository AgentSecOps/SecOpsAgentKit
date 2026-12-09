# Integration Points

Detailed integration points for the `recon-nmap` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### CI/CD Integration

Automated security scanning in pipelines:

```bash
#!/bin/bash
# ci_network_scan.sh - Continuous network security validation

TARGET_NETWORK="$1"
OUTPUT_DIR="scan_results/$(date +%Y%m%d_%H%M%S)"

mkdir -p "$OUTPUT_DIR"

# Quick security scan
# "and not external": keeps vulners.nse from sending service versions to vulners.com
nmap -Pn -sV --script "vuln and not external" -p 21,22,25,80,443,3389,8080 \
  "$TARGET_NETWORK" -oA "$OUTPUT_DIR/security_scan"

# Parse results for critical findings
if grep -i "VULNERABLE" "$OUTPUT_DIR/security_scan.nmap"; then
  echo "CRITICAL: Vulnerabilities detected!"
  exit 1
fi

echo "Security scan completed successfully"
exit 0
```

### Security Tools Integration

- **Metasploit Integration**: Import Nmap XML with `db_import`
- **Vulnerability Scanners**: Feed Nmap results to Nessus, OpenVAS, Qualys
- **SIEM Integration**: Parse Nmap output for security monitoring
- **Asset Management**: Update CMDB with discovered hosts and services
- **Shodan/Censys**: Validate external exposure findings (searching them discloses the target IPs
  and names to those services; only with the client's agreement)

### MITRE ATT&CK Mapping

Map Nmap reconnaissance to ATT&CK framework:

- **Reconnaissance**: T1595 (Active Scanning)
  - T1595.001 (Scanning IP Blocks)
  - T1595.002 (Vulnerability Scanning)
- **Discovery**: T1046 (Network Service Scanning)
- **Discovery**: T1040 (Network Sniffing)
- **Credential Access**: T1110 (Brute Force) - when using NSE brute scripts
