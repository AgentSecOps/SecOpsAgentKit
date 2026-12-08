#!/usr/bin/env python3
"""
Generate compliance reports from OPA policy evaluation results.

This script generates HTML or JSON compliance reports from policy evaluation
results and audit logs, mapping violations to compliance frameworks.
"""

import argparse
import html as html_lib
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any


# Compliance framework control mappings
FRAMEWORK_CONTROLS = {
    "SOC2": {
        "CC6.1": "Logical and Physical Access Controls",
        "CC6.6": "Encryption in Transit",
        "CC6.7": "Encryption at Rest",
        "CC7.2": "System Monitoring",
    },
    "PCI-DSS": {
        "1.2": "Firewall Configuration",
        "2.2": "System Hardening",
        "8.2.1": "Authentication Controls",
        "10.2": "Audit Logging",
    },
    "GDPR": {
        "Art25": "Data Protection by Design",
        "Art32": "Security of Processing",
        "Art33": "Breach Notification",
    },
    "HIPAA": {
        "164.308": "Administrative Safeguards",
        "164.310": "Physical Safeguards",
        "164.312": "Technical Safeguards",
    }
}


def load_violations(policy_dir: Path, audit_logs: Path) -> List[Dict[str, Any]]:
    """
    Load violations from policy evaluation or audit logs.

    Args:
        policy_dir: Directory containing policy files
        audit_logs: Audit log file with violations

    Returns:
        List of violations
    """
    try:
        data = json.loads(audit_logs.read_text())
    except (OSError, json.JSONDecodeError) as e:
        # An unreadable input must never produce a "no violations" report
        print(f"Error: cannot read violations from {audit_logs}: {e}", file=sys.stderr)
        sys.exit(2)

    if isinstance(data, list):
        raw = data
    elif isinstance(data, dict) and "violations" in data:
        raw = data["violations"]
    elif isinstance(data, dict):
        # evaluate_policy.py directory output: {"file": [violations...]}
        raw = []
        for source, items in data.items():
            if not isinstance(items, list):
                print(f"Error: unrecognised input format in {audit_logs}", file=sys.stderr)
                sys.exit(2)
            raw.extend({"msg": message_of(v), "source": source} for v in items)
    else:
        print(f"Error: unrecognised input format in {audit_logs}", file=sys.stderr)
        sys.exit(2)
    return [v if isinstance(v, dict) else {"msg": str(v)} for v in raw]


def message_of(violation: Any) -> str:
    if isinstance(violation, dict):
        return str(violation.get("msg", violation.get("message", violation)))
    return str(violation)


def map_to_frameworks(violation: Dict[str, Any]) -> Dict[str, List[str]]:
    """
    Map violation to compliance framework controls.

    Args:
        violation: Violation dictionary

    Returns:
        Dictionary mapping framework names to control IDs
    """
    mappings = {}

    msg_lower = message_of(violation).lower()

    # SOC2 mappings
    soc2_controls = []
    if "access control" in msg_lower or "authorization" in msg_lower:
        soc2_controls.append("CC6.1")
    if "encryption" in msg_lower and "transit" in msg_lower:
        soc2_controls.append("CC6.6")
    if "encryption" in msg_lower and "rest" in msg_lower:
        soc2_controls.append("CC6.7")
    if "logging" in msg_lower or "monitoring" in msg_lower:
        soc2_controls.append("CC7.2")
    if soc2_controls:
        mappings["SOC2"] = soc2_controls

    # PCI-DSS mappings
    pci_controls = []
    if "firewall" in msg_lower or "network" in msg_lower:
        pci_controls.append("1.2")
    if "hardening" in msg_lower or "configuration" in msg_lower:
        pci_controls.append("2.2")
    if "authentication" in msg_lower or "password" in msg_lower:
        pci_controls.append("8.2.1")
    if "audit" in msg_lower or "logging" in msg_lower:
        pci_controls.append("10.2")
    if pci_controls:
        mappings["PCI-DSS"] = pci_controls

    # GDPR mappings
    gdpr_controls = []
    if "data protection" in msg_lower or "privacy" in msg_lower:
        gdpr_controls.append("Art25")
    if "security" in msg_lower or "encryption" in msg_lower:
        gdpr_controls.append("Art32")
    if "breach" in msg_lower or "incident" in msg_lower:
        gdpr_controls.append("Art33")
    if gdpr_controls:
        mappings["GDPR"] = gdpr_controls

    # HIPAA mappings
    hipaa_controls = []
    if "administrative" in msg_lower or "policy" in msg_lower:
        hipaa_controls.append("164.308")
    if "physical" in msg_lower:
        hipaa_controls.append("164.310")
    if "technical" in msg_lower or "encryption" in msg_lower or "authentication" in msg_lower:
        hipaa_controls.append("164.312")
    if hipaa_controls:
        mappings["HIPAA"] = hipaa_controls

    return mappings


def generate_html_report(violations: List[Dict[str, Any]], output_file: Path):
    """
    Generate HTML compliance report.

    Args:
        violations: List of violations
        output_file: Output HTML file path
    """
    # Calculate statistics
    total_violations = len(violations)
    framework_stats = {}

    for violation in violations:
        frameworks = map_to_frameworks(violation)
        for framework in frameworks:
            framework_stats[framework] = framework_stats.get(framework, 0) + 1

    # Generate HTML
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OPA Compliance Report</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            margin: 0 0 10px 0;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .stat-number {{
            font-size: 36px;
            font-weight: bold;
            color: #667eea;
        }}
        .stat-label {{
            color: #666;
            margin-top: 5px;
        }}
        .violations {{
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .violation {{
            border-left: 4px solid #e74c3c;
            padding: 15px;
            margin-bottom: 15px;
            background: #fff5f5;
            border-radius: 4px;
        }}
        .violation-msg {{
            font-weight: 600;
            margin-bottom: 10px;
        }}
        .framework-tags {{
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
            margin-top: 10px;
        }}
        .framework-tag {{
            background: #667eea;
            color: white;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 500;
        }}
        .no-violations {{
            text-align: center;
            padding: 40px;
            color: #27ae60;
            font-size: 24px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>OPA Policy Compliance Report</h1>
        <p>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
    </div>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-number">{total_violations}</div>
            <div class="stat-label">Total Violations</div>
        </div>
"""

    for framework, count in sorted(framework_stats.items()):
        html += f"""
        <div class="stat-card">
            <div class="stat-number">{count}</div>
            <div class="stat-label">{framework} Issues</div>
        </div>
"""

    html += """
    </div>

    <div class="violations">
        <h2>Policy Violations</h2>
        <p>Framework tags are keyword-based suggestions; confirm each mapping before using it as audit evidence.</p>
"""

    if not violations:
        html += """
        <div class="no-violations">
            ✓ No policy violations detected
        </div>
"""
    else:
        for i, violation in enumerate(violations, 1):
            msg = html_lib.escape(message_of(violation))
            source = violation.get("source")
            frameworks = map_to_frameworks(violation)

            html += f"""
        <div class="violation">
            <div class="violation-msg">{i}. {msg}</div>
"""
            if source:
                html += f"""            <div>{html_lib.escape(str(source))}</div>
"""

            if frameworks:
                html += """
            <div class="framework-tags">
"""
                for framework, controls in frameworks.items():
                    for control in controls:
                        control_desc = FRAMEWORK_CONTROLS.get(framework, {}).get(control, control)
                        html += f"""
                <span class="framework-tag">{framework} {control}: {control_desc}</span>
"""

                html += """
            </div>
"""

            html += """
        </div>
"""

    html += """
    </div>
</body>
</html>
"""

    output_file.write_text(html)


def generate_json_report(violations: List[Dict[str, Any]], output_file: Path):
    """
    Generate JSON compliance report.

    Args:
        violations: List of violations
        output_file: Output JSON file path
    """
    report = {
        "generated": datetime.now().isoformat(),
        "total_violations": len(violations),
        "violations": []
    }

    for violation in violations:
        frameworks = map_to_frameworks(violation)
        report["violations"].append({
            "message": message_of(violation),
            "frameworks": frameworks,
            "mapping": "keyword-based",
            "details": violation
        })

    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)


def main():
    parser = argparse.ArgumentParser(
        description="Generate compliance reports from OPA policy evaluation"
    )
    parser.add_argument(
        "--policy",
        type=Path,
        required=True,
        help="Directory containing policy files (recorded for context)"
    )
    parser.add_argument(
        "--audit-logs",
        type=Path,
        required=True,
        help="Violations JSON: a list, {\"violations\": [...]}, or evaluate_policy.py --format json output"
    )
    parser.add_argument(
        "--format",
        choices=["html", "json"],
        default="html",
        help="Report format (default: html)"
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Output file path"
    )

    args = parser.parse_args()

    # Validate inputs
    if not args.policy.exists():
        print(f"Error: Policy directory not found: {args.policy}", file=sys.stderr)
        return 1

    if not args.audit_logs.exists():
        print(f"Error: Audit logs not found: {args.audit_logs}", file=sys.stderr)
        return 1

    # Load violations
    violations = load_violations(args.policy, args.audit_logs)

    # Generate report
    if args.format == "html":
        generate_html_report(violations, args.output)
    else:
        generate_json_report(violations, args.output)

    print(f"Report generated: {args.output}")
    print(f"Total violations: {len(violations)}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
