#!/usr/bin/env python3
"""
Generate a Sigma rule template with MITRE ATT&CK tags.

The output is a single valid YAML document (Sigma specification v2: ISO dates,
hyphenated ATT&CK tactic tags). Development notes are emitted as YAML comments.
The placeholder selection matches nothing until you replace it.
"""

import argparse
import re
import sys
import uuid
from datetime import date
from pathlib import Path

import yaml

# Common ATT&CK techniques per tactic (Sigma tags use hyphenated tactic names)
ATTACK_TECHNIQUES = {
    "execution": {"T1059.001": "PowerShell", "T1059.003": "Windows Command Shell",
                  "T1106": "Native API", "T1203": "Exploitation for Client Execution"},
    "persistence": {"T1053.005": "Scheduled Task", "T1547.001": "Registry Run Keys",
                    "T1543.003": "Windows Service", "T1098": "Account Manipulation"},
    "privilege-escalation": {"T1055": "Process Injection", "T1134": "Access Token Manipulation",
                             "T1548.002": "Bypass User Account Control"},
    "defense-evasion": {"T1027": "Obfuscated Files or Information", "T1070.001": "Clear Windows Event Logs",
                        "T1112": "Modify Registry", "T1562.001": "Disable or Modify Tools"},
    "credential-access": {"T1003.001": "LSASS Memory", "T1003.002": "Security Account Manager",
                          "T1558.003": "Kerberoasting", "T1110": "Brute Force"},
    "discovery": {"T1087": "Account Discovery", "T1082": "System Information Discovery",
                  "T1083": "File and Directory Discovery", "T1046": "Network Service Discovery"},
    "lateral-movement": {"T1021.001": "Remote Desktop Protocol", "T1021.002": "SMB/Windows Admin Shares",
                         "T1021.006": "Windows Remote Management", "T1550.002": "Pass the Hash"},
    "collection": {"T1560": "Archive Collected Data", "T1113": "Screen Capture",
                   "T1005": "Data from Local System"},
    "exfiltration": {"T1041": "Exfiltration Over C2 Channel", "T1048": "Exfiltration Over Alternative Protocol",
                     "T1567": "Exfiltration Over Web Service"},
    "command-and-control": {"T1071.001": "Web Protocols", "T1573": "Encrypted Channel",
                            "T1095": "Non-Application Layer Protocol"},
    "impact": {"T1486": "Data Encrypted for Impact", "T1489": "Service Stop",
               "T1490": "Inhibit System Recovery"},
}

NOTES = """\
# Rule development checklist:
#   [ ] Replace the placeholder selection with real detection logic
#   [ ] Add filters for known false positives
#   [ ] Test against known-good and known-bad samples
#   [ ] Validate: scripts/sigma_validate.py <file>
#   [ ] Convert: scripts/sigma_convert.py <file> --backend <siem> --pipeline <pipeline>
#   [ ] Set status to 'test' after tuning, 'stable' after production use
"""


def generate_rule_template(title, description, author, log_category="process_creation",
                           product="windows", level="medium", status="experimental",
                           tactic=None, technique=None, references=None) -> str:
    tags = []
    if tactic:
        tags.append(f"attack.{tactic}")
    if technique:
        tags.append(f"attack.{technique.lower()}")

    rule = {
        "title": title,
        "id": str(uuid.uuid4()),
        "status": status,
        "description": description,
        "references": references or ["https://attack.mitre.org/"],
        "author": author,
        "date": date.today().isoformat(),
        "tags": tags,
        "logsource": {"category": log_category, "product": product},
        "detection": {
            "selection": {"CommandLine|contains": "REPLACE-WITH-DETECTION-LOGIC"},
            "condition": "selection",
        },
        "falsepositives": ["Legitimate administrative activity"],
        "level": level,
    }
    if not tags:
        del rule["tags"]
    body = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, default_flow_style=False)
    return NOTES + body


def list_techniques(tactic=None) -> int:
    if tactic and tactic not in ATTACK_TECHNIQUES:
        print(f"Unknown tactic: {tactic}. Available: {', '.join(ATTACK_TECHNIQUES)}", file=sys.stderr)
        return 1
    for name, techniques in ATTACK_TECHNIQUES.items():
        if tactic and name != tactic:
            continue
        print(f"\n{name}:")
        for tech_id, tech_name in techniques.items():
            print(f"  {tech_id}: {tech_name}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate a Sigma rule template with MITRE ATT&CK tags",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --title "Suspicious PowerShell" --author "Jane Doe"
  %(prog)s --title "PowerShell Execution" --author "Jane Doe" --tactic execution --technique T1059.001
  %(prog)s --list-techniques --tactic execution
  %(prog)s --title "Lateral Movement" --author "Jane Doe" --output lateral-movement.yml
""",
    )
    parser.add_argument("--title", "-t", help="Rule title")
    parser.add_argument("--description", "-d", default="Detects <describe the behaviour>",
                        help="Rule description")
    parser.add_argument("--author", "-a", help="Rule author (required for generation)")
    parser.add_argument("--log-category", default="process_creation",
                        choices=["process_creation", "network_connection", "file_event", "registry_event",
                                 "image_load", "dns_query", "ps_script", "file_access"])
    parser.add_argument("--product", default="windows", choices=["windows", "linux", "macos", "azure", "aws", "gcp"])
    parser.add_argument("--level", default="medium", choices=["informational", "low", "medium", "high", "critical"])
    parser.add_argument("--status", default="experimental", choices=["stable", "test", "experimental", "deprecated"])
    parser.add_argument("--tactic", choices=list(ATTACK_TECHNIQUES), help="ATT&CK tactic")
    parser.add_argument("--technique", help="ATT&CK technique ID, e.g. T1059.001")
    parser.add_argument("--reference", action="append", help="Reference URL (repeatable)")
    parser.add_argument("--output", "-o", type=Path, help="Output file (refuses to overwrite)")
    parser.add_argument("--list-techniques", action="store_true", help="List techniques")
    args = parser.parse_args()

    if args.list_techniques:
        return list_techniques(args.tactic)
    if not args.title or not args.author:
        parser.error("--title and --author are required for template generation")
    if args.technique and not re.fullmatch(r"[Tt]\d{4}(\.\d{3})?", args.technique):
        parser.error("--technique must look like T1059 or T1059.001")

    template = generate_rule_template(args.title, args.description, args.author, args.log_category,
                                      args.product, args.level, args.status, args.tactic,
                                      args.technique, args.reference)
    if args.output:
        if args.output.exists():
            print(f"Error: {args.output} already exists", file=sys.stderr)
            return 1
        args.output.write_text(template)
        print(f"Rule template generated: {args.output}", file=sys.stderr)
    else:
        print(template, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
