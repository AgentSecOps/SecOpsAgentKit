#!/usr/bin/env python3
"""
Nuclei Results Parser
Parses Nuclei JSONL output and generates structured reports with severity grouping
"""

import argparse
import html
import json
import sys
from pathlib import Path
from collections import defaultdict
from datetime import datetime


def esc(value):
    """HTML-escape values that come from scanned targets or templates."""
    return html.escape(str(value), quote=True)


def csv_safe(value):
    """Neutralize spreadsheet formulas in target-controlled values (CWE-1236)."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def parse_jsonl(file_path):
    """Parse JSONL file and return list of findings"""
    findings = []
    try:
        with open(file_path, 'r') as f:
            for line in f:
                if line.strip():
                    findings.append(json.loads(line))
    except FileNotFoundError:
        print(f"Error: File not found: {file_path}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in file: {e}", file=sys.stderr)
        sys.exit(1)
    return findings


def group_by_severity(findings):
    """Group findings by severity level"""
    grouped = defaultdict(list)
    for finding in findings:
        severity = finding.get('info', {}).get('severity', 'unknown').lower()
        grouped[severity].append(finding)
    return grouped


def group_by_template(findings):
    """Group findings by template ID"""
    grouped = defaultdict(list)
    for finding in findings:
        template_id = finding.get('template-id', 'unknown')
        grouped[template_id].append(finding)
    return grouped


def generate_html_report(findings, output_path, group_by='severity'):
    """Generate HTML report from findings"""
    if group_by == 'severity':
        grouped = group_by_severity(findings)
        severity_order = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
    else:
        grouped = group_by_template(findings)
        severity_order = sorted(grouped.keys())

    # Count findings by severity for all findings
    severity_counts = defaultdict(int)
    for finding in findings:
        severity = finding.get('info', {}).get('severity', 'unknown').lower()
        severity_counts[severity] += 1

    html_out = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Nuclei Security Scan Report</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            margin: 0 0 10px 0;
        }}
        .stats {{
            display: flex;
            gap: 20px;
            margin-bottom: 30px;
            flex-wrap: wrap;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            flex: 1;
            min-width: 150px;
        }}
        .stat-value {{
            font-size: 32px;
            font-weight: bold;
            margin: 10px 0;
        }}
        .stat-label {{
            color: #666;
            font-size: 14px;
        }}
        .critical {{ color: #d32f2f; }}
        .high {{ color: #f57c00; }}
        .medium {{ color: #fbc02d; }}
        .low {{ color: #388e3c; }}
        .info {{ color: #1976d2; }}
        .severity-section {{
            background: white;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        .severity-header {{
            padding: 15px 20px;
            font-weight: bold;
            font-size: 18px;
            cursor: pointer;
            user-select: none;
        }}
        .severity-header:hover {{
            opacity: 0.9;
        }}
        .critical-header {{ background-color: #ffebee; color: #d32f2f; }}
        .high-header {{ background-color: #fff3e0; color: #f57c00; }}
        .medium-header {{ background-color: #fffde7; color: #f9a825; }}
        .low-header {{ background-color: #e8f5e9; color: #388e3c; }}
        .info-header {{ background-color: #e3f2fd; color: #1976d2; }}
        .findings {{
            padding: 0 20px 20px 20px;
        }}
        .finding {{
            border-left: 4px solid #ccc;
            padding: 15px;
            margin: 15px 0;
            background-color: #fafafa;
            border-radius: 4px;
        }}
        .finding-title {{
            font-weight: bold;
            font-size: 16px;
            margin-bottom: 8px;
        }}
        .finding-info {{
            color: #666;
            font-size: 14px;
            margin: 5px 0;
        }}
        .finding-url {{
            color: #1976d2;
            word-break: break-all;
            margin: 10px 0;
            font-family: monospace;
            font-size: 13px;
        }}
        .finding-description {{
            margin: 10px 0;
            line-height: 1.5;
        }}
        .tags {{
            margin: 10px 0;
        }}
        .tag {{
            display: inline-block;
            background-color: #e0e0e0;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 12px;
            margin-right: 5px;
            margin-top: 5px;
        }}
        .cwe {{
            background-color: #bbdefb;
            color: #0d47a1;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 14px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Nuclei Security Scan Report</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p>Total Findings: {len(findings)}</p>
    </div>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-label">Critical</div>
            <div class="stat-value critical">{severity_counts.get('critical', 0)}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">High</div>
            <div class="stat-value high">{severity_counts.get('high', 0)}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Medium</div>
            <div class="stat-value medium">{severity_counts.get('medium', 0)}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Low</div>
            <div class="stat-value low">{severity_counts.get('low', 0)}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Info</div>
            <div class="stat-value info">{severity_counts.get('info', 0)}</div>
        </div>
    </div>
"""

    for severity in severity_order:
        if severity not in grouped or not grouped[severity]:
            continue

        findings_list = grouped[severity]
        count = len(findings_list)

        css = severity if severity in ('critical', 'high', 'medium', 'low', 'info') else 'unknown'
        html_out += f"""
    <div class="severity-section">
        <div class="severity-header {css}-header">
            {esc(severity.upper())} ({count})
        </div>
        <div class="findings">
"""

        for finding in findings_list:
            info = finding.get('info', {})
            name = info.get('name', 'Unknown')
            description = info.get('description', 'No description available')
            template_id = finding.get('template-id', 'unknown')
            matched_at = finding.get('matched-at', finding.get('host', 'Unknown'))
            tags = info.get('tags', [])
            classification = info.get('classification') or {}
            cwe_ids = classification.get('cwe-id') or []
            if isinstance(cwe_ids, str):
                cwe_ids = [cwe_ids]

            html_out += f"""
            <div class="finding">
                <div class="finding-title">{esc(name)}</div>
                <div class="finding-info">Template: {esc(template_id)}</div>
                <div class="finding-url">{esc(matched_at)}</div>
                <div class="finding-description">{esc(description)}</div>
                <div class="tags">
"""
            for tag in tags if isinstance(tags, list) else []:
                html_out += f'<span class="tag">{esc(tag)}</span>'

            for cwe in cwe_ids or []:
                html_out += f'<span class="tag cwe">{esc(cwe)}</span>'

            html_out += """
                </div>
            </div>
"""

        html_out += """
        </div>
    </div>
"""

    html_out += """
    <div class="footer">
        <p>Nuclei Security Scanner | Generated by parse_nuclei_results.py</p>
    </div>
</body>
</html>
"""

    with open(output_path, 'w') as f:
        f.write(html_out)

    print(f"HTML report generated: {output_path}")


def generate_csv_report(findings, output_path):
    """Generate CSV report from findings"""
    import csv

    with open(output_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Severity', 'Name', 'Template ID', 'URL', 'Description', 'Tags', 'CWE'])

        for finding in findings:
            info = finding.get('info', {})
            severity = info.get('severity', 'unknown')
            name = info.get('name', 'Unknown')
            template_id = finding.get('template-id', 'unknown')
            matched_at = finding.get('matched-at', finding.get('host', 'Unknown'))
            description = info.get('description', '')
            tags = ','.join(info.get('tags', []) if isinstance(info.get('tags'), list) else [])

            classification = info.get('classification') or {}
            cwe_ids = classification.get('cwe-id') or []
            if isinstance(cwe_ids, str):
                cwe_ids = [cwe_ids]
            cwe = ','.join(cwe_ids)

            writer.writerow([csv_safe(v) for v in (severity, name, template_id, matched_at, description, tags, cwe)])

    print(f"CSV report generated: {output_path}")


def print_summary(findings):
    """Print summary statistics to console"""
    total = len(findings)
    grouped = group_by_severity(findings)

    print("\n=== Nuclei Scan Summary ===")
    print(f"Total Findings: {total}")
    print(f"  Critical: {len(grouped.get('critical', []))}")
    print(f"  High: {len(grouped.get('high', []))}")
    print(f"  Medium: {len(grouped.get('medium', []))}")
    print(f"  Low: {len(grouped.get('low', []))}")
    print(f"  Info: {len(grouped.get('info', []))}")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Parse Nuclei JSONL results and generate reports"
    )
    parser.add_argument(
        '--input', '-i',
        required=True,
        type=Path,
        help='Input JSONL file from Nuclei scan'
    )
    parser.add_argument(
        '--output', '-o',
        type=Path,
        help='Output report file path'
    )
    parser.add_argument(
        '--format', '-f',
        choices=['html', 'csv', 'json'],
        default='html',
        help='Output format (default: html)'
    )
    parser.add_argument(
        '--group-by', '-g',
        choices=['severity', 'template'],
        default='severity',
        help='Group findings by severity or template (default: severity)'
    )

    args = parser.parse_args()

    # Parse findings
    findings = parse_jsonl(args.input)

    if not findings:
        print("No findings in input file")
        return 0

    # Print summary
    print_summary(findings)

    # Generate report if output specified
    if args.output:
        if args.format == 'html':
            generate_html_report(findings, args.output, args.group_by)
        elif args.format == 'csv':
            generate_csv_report(findings, args.output)
        elif args.format == 'json':
            with open(args.output, 'w') as f:
                json.dump(findings, f, indent=2)
            print(f"JSON report generated: {args.output}")

    return 0


if __name__ == '__main__':
    sys.exit(main())
