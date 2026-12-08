#!/usr/bin/env python3
"""
Enhanced Bandit SAST analyzer with OWASP mapping and report generation.

This script wraps Bandit to provide:
- JSON output parsing and enrichment
- OWASP Top 10 mapping
- HTML report generation
- Finding prioritization by severity and confidence
- Summary statistics
"""

import argparse
import html
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime


# Bandit test to OWASP Top 10 mapping
BANDIT_TO_OWASP = {
    'B104': 'A05:2021-Security Misconfiguration',
    'B105': 'A07:2021-Identification and Authentication Failures',
    'B106': 'A07:2021-Identification and Authentication Failures',
    'B107': 'A07:2021-Identification and Authentication Failures',
    'B108': 'A01:2021-Broken Access Control',
    'B201': 'A05:2021-Security Misconfiguration',
    'B301': 'A08:2021-Software and Data Integrity Failures',
    'B302': 'A02:2021-Cryptographic Failures',
    'B303': 'A02:2021-Cryptographic Failures',
    'B304': 'A02:2021-Cryptographic Failures',
    'B305': 'A02:2021-Cryptographic Failures',
    'B306': 'A02:2021-Cryptographic Failures',
    'B307': 'A02:2021-Cryptographic Failures',
    'B308': 'A03:2021-Injection',
    'B310': 'A10:2021-Server-Side Request Forgery',
    'B311': 'A02:2021-Cryptographic Failures',
    'B313': 'A05:2021-Security Misconfiguration',
    'B314': 'A05:2021-Security Misconfiguration',
    'B315': 'A05:2021-Security Misconfiguration',
    'B316': 'A05:2021-Security Misconfiguration',
    'B317': 'A05:2021-Security Misconfiguration',
    'B318': 'A05:2021-Security Misconfiguration',
    'B319': 'A05:2021-Security Misconfiguration',
    'B320': 'A05:2021-Security Misconfiguration',
    'B321': 'A02:2021-Cryptographic Failures',
    'B323': 'A02:2021-Cryptographic Failures',
    'B324': 'A02:2021-Cryptographic Failures',
    'B401': 'A02:2021-Cryptographic Failures',
    'B402': 'A02:2021-Cryptographic Failures',
    'B403': 'A08:2021-Software and Data Integrity Failures',
    'B404': 'A03:2021-Injection',
    'B405': 'A05:2021-Security Misconfiguration',
    'B406': 'A05:2021-Security Misconfiguration',
    'B407': 'A05:2021-Security Misconfiguration',
    'B408': 'A05:2021-Security Misconfiguration',
    'B410': 'A05:2021-Security Misconfiguration',
    'B411': 'A05:2021-Security Misconfiguration',
    'B412': 'A03:2021-Injection',
    'B413': 'A06:2021-Vulnerable and Outdated Components',
    'B501': 'A02:2021-Cryptographic Failures',
    'B502': 'A02:2021-Cryptographic Failures',
    'B503': 'A02:2021-Cryptographic Failures',
    'B504': 'A02:2021-Cryptographic Failures',
    'B505': 'A02:2021-Cryptographic Failures',
    'B506': 'A08:2021-Software and Data Integrity Failures',
    'B507': 'A07:2021-Identification and Authentication Failures',
    'B601': 'A03:2021-Injection',
    'B602': 'A03:2021-Injection',
    'B603': 'A03:2021-Injection',
    'B604': 'A03:2021-Injection',
    'B605': 'A03:2021-Injection',
    'B606': 'A03:2021-Injection',
    'B607': 'A03:2021-Injection',
    'B608': 'A03:2021-Injection',
    'B609': 'A03:2021-Injection',
    'B610': 'A03:2021-Injection',
    'B611': 'A03:2021-Injection',
    'B701': 'A05:2021-Security Misconfiguration',
    'B702': 'A05:2021-Security Misconfiguration',
    'B703': 'A05:2021-Security Misconfiguration',
}


PRIORITY_LABELS = {5: 'CRITICAL', 4: 'HIGH', 3: 'MEDIUM', 2: 'LOW', 1: 'INFORMATIONAL'}


def run_bandit(target: Path, config: Path = None, output_format: str = 'json') -> Dict[str, Any]:
    """
    Execute Bandit scan and return results.

    Args:
        target: Path to file or directory to scan
        config: Optional path to Bandit configuration file
        output_format: Output format (json, txt, csv)

    Returns:
        Parsed Bandit results as dictionary
    """
    cmd = ['bandit', '-r', str(target), '-f', output_format]

    if config:
        cmd.extend(['-c', str(config)])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        print("Error: Bandit is not installed. Install with: pip install bandit", file=sys.stderr)
        sys.exit(2)

    # Bandit exits 0 (no issues) or 1 (issues); anything else is a failed scan.
    if result.returncode not in (0, 1) or not result.stdout.strip():
        print(result.stderr.strip() or "Bandit produced no output", file=sys.stderr)
        print(f"Error: Bandit exited {result.returncode}", file=sys.stderr)
        sys.exit(2)

    if output_format != 'json':
        return {'raw_output': result.stdout, 'errors': result.stderr}
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as e:
        print(f"Error parsing Bandit JSON output: {e}", file=sys.stderr)
        sys.exit(2)


def enrich_findings(results: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Enrich Bandit findings with OWASP mapping and priority scores.

    Args:
        results: Raw Bandit JSON results

    Returns:
        List of enriched findings
    """
    enriched = []

    for finding in results.get('results', []):
        test_id = finding.get('test_id', '')
        severity = finding.get('issue_severity', 'UNKNOWN')
        confidence = finding.get('issue_confidence', 'UNKNOWN')

        # Calculate priority score (1-5, 5 being highest)
        priority_map = {
            ('HIGH', 'HIGH'): 5,
            ('HIGH', 'MEDIUM'): 4,
            ('MEDIUM', 'HIGH'): 4,
            ('HIGH', 'LOW'): 3,
            ('MEDIUM', 'MEDIUM'): 3,
            ('LOW', 'HIGH'): 3,
            ('MEDIUM', 'LOW'): 2,
            ('LOW', 'MEDIUM'): 2,
            ('LOW', 'LOW'): 1,
        }
        priority = priority_map.get((severity, confidence), 1)

        enriched_finding = {
            **finding,
            'owasp_category': BANDIT_TO_OWASP.get(test_id, 'Unknown'),
            'priority': priority,
            'priority_label': PRIORITY_LABELS[priority]
        }

        enriched.append(enriched_finding)

    # Sort by priority (highest first)
    enriched.sort(key=lambda x: x['priority'], reverse=True)

    return enriched


def generate_summary(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Generate summary statistics from findings.

    Args:
        findings: List of enriched findings

    Returns:
        Dictionary with summary statistics
    """
    summary = {
        'total_findings': len(findings),
        'by_severity': {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
        'by_confidence': {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
        'by_priority': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFORMATIONAL': 0},
        'by_owasp': {},
        'unique_issues': set()
    }

    for finding in findings:
        severity = finding.get('issue_severity', 'UNKNOWN')
        confidence = finding.get('issue_confidence', 'UNKNOWN')
        priority = finding.get('priority_label', 'UNKNOWN')
        owasp = finding.get('owasp_category', 'Unknown')
        issue_type = finding.get('test_id', 'Unknown')

        if severity in summary['by_severity']:
            summary['by_severity'][severity] += 1
        if confidence in summary['by_confidence']:
            summary['by_confidence'][confidence] += 1
        if priority in summary['by_priority']:
            summary['by_priority'][priority] += 1

        summary['by_owasp'][owasp] = summary['by_owasp'].get(owasp, 0) + 1
        summary['unique_issues'].add(issue_type)

    summary['unique_issue_count'] = len(summary['unique_issues'])
    del summary['unique_issues']  # Remove set for JSON serialization

    return summary


def generate_html_report(findings: List[Dict[str, Any]], summary: Dict[str, Any], output_path: Path):
    """
    Generate HTML report from findings.

    Args:
        findings: List of enriched findings
        summary: Summary statistics
        output_path: Path to output HTML file
    """
    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Bandit Security Scan Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 3px solid #e74c3c; padding-bottom: 10px; }}
        h2 {{ color: #555; margin-top: 30px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
        .summary-card {{ background: #ecf0f1; padding: 15px; border-radius: 6px; border-left: 4px solid #3498db; }}
        .summary-card h3 {{ margin: 0 0 10px 0; font-size: 14px; color: #7f8c8d; }}
        .summary-card .value {{ font-size: 28px; font-weight: bold; color: #2c3e50; }}
        .finding {{ background: #fff; border: 1px solid #ddd; margin: 15px 0; padding: 20px; border-radius: 6px; border-left: 4px solid #95a5a6; }}
        .finding.critical {{ border-left-color: #c0392b; background: #fdeaea; }}
        .finding.high {{ border-left-color: #e74c3c; background: #fef5e7; }}
        .finding.medium {{ border-left-color: #f39c12; background: #fef9e7; }}
        .finding.low {{ border-left-color: #f1c40f; background: #fefdf5; }}
        .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .finding-title {{ font-size: 16px; font-weight: bold; color: #2c3e50; }}
        .badge {{ display: inline-block; padding: 4px 12px; border-radius: 12px; font-size: 12px; font-weight: bold; text-transform: uppercase; }}
        .badge.critical {{ background: #c0392b; color: white; }}
        .badge.high {{ background: #e74c3c; color: white; }}
        .badge.medium {{ background: #f39c12; color: white; }}
        .badge.low {{ background: #f1c40f; color: #333; }}
        .badge.info {{ background: #3498db; color: white; }}
        .code {{ background: #2c3e50; color: #ecf0f1; padding: 15px; border-radius: 4px; overflow-x: auto; font-family: 'Monaco', 'Courier New', monospace; font-size: 13px; }}
        .meta {{ color: #7f8c8d; font-size: 13px; margin: 5px 0; }}
        .timestamp {{ text-align: right; color: #95a5a6; font-size: 12px; margin-top: 30px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Bandit Security Scan Report</h1>
        <div class="timestamp">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>

        <h2>Summary</h2>
        <div class="summary">
            <div class="summary-card">
                <h3>Total Findings</h3>
                <div class="value">{summary['total_findings']}</div>
            </div>
            <div class="summary-card">
                <h3>Critical</h3>
                <div class="value" style="color: #c0392b;">{summary['by_priority']['CRITICAL']}</div>
            </div>
            <div class="summary-card">
                <h3>High Priority</h3>
                <div class="value" style="color: #e74c3c;">{summary['by_priority']['HIGH']}</div>
            </div>
            <div class="summary-card">
                <h3>Medium Priority</h3>
                <div class="value" style="color: #f39c12;">{summary['by_priority']['MEDIUM']}</div>
            </div>
            <div class="summary-card">
                <h3>Low Priority</h3>
                <div class="value" style="color: #f1c40f;">{summary['by_priority']['LOW']}</div>
            </div>
            <div class="summary-card">
                <h3>Unique Issues</h3>
                <div class="value">{summary['unique_issue_count']}</div>
            </div>
        </div>

        <h2>Findings ({len(findings)} total)</h2>
"""

    for finding in findings:
        # Escape everything taken from scanned code or scanner output
        esc = lambda v: html.escape(str(v), quote=True)
        priority = esc(finding.get('priority_label', 'INFORMATIONAL').lower())
        test_id = esc(finding.get('test_id', 'Unknown'))
        issue_text = esc(finding.get('issue_text', 'No description'))
        filename = esc(finding.get('filename', 'Unknown'))
        line_number = esc(finding.get('line_number', 0))
        code = esc(finding.get('code', ''))
        owasp = esc(finding.get('owasp_category', 'Unknown'))
        cwe = esc((finding.get('issue_cwe') or {}).get('id', 'N/A'))

        html_template += f"""
        <div class="finding {priority}">
            <div class="finding-header">
                <div class="finding-title">[{test_id}] {issue_text}</div>
                <span class="badge {priority}">{priority}</span>
            </div>
            <div class="meta">📁 {filename}:{line_number}</div>
            <div class="meta">🏷️ OWASP: {owasp}</div>
            <div class="meta">🔗 CWE: {cwe}</div>
            {f'<div class="code">{code}</div>' if code else ''}
        </div>
"""

    html_template += """
    </div>
</body>
</html>
"""

    output_path.write_text(html_template)
    print(f"✅ HTML report generated: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Enhanced Bandit SAST analyzer with OWASP mapping and reporting"
    )
    parser.add_argument(
        'target',
        type=Path,
        help='Target file or directory to scan'
    )
    parser.add_argument(
        '--config',
        type=Path,
        help='Path to Bandit configuration file'
    )
    parser.add_argument(
        '--output',
        type=Path,
        default=Path('bandit_report.json'),
        help='Output path for JSON report (default: bandit_report.json)'
    )
    parser.add_argument(
        '--html',
        type=Path,
        help='Generate HTML report at specified path'
    )
    parser.add_argument(
        '--min-priority',
        type=int,
        choices=[1, 2, 3, 4, 5],
        default=1,
        help='Minimum priority level to report (1=INFORMATIONAL, 2=LOW, 3=MEDIUM, 4=HIGH, 5=CRITICAL)'
    )
    parser.add_argument(
        '--summary',
        action='store_true',
        help='Print summary statistics only'
    )
    parser.add_argument(
        '--allow-scan-errors',
        action='store_true',
        help='Do not fail when Bandit could not scan some files'
    )

    args = parser.parse_args()

    if not args.target.exists():
        print(f"Error: Target path does not exist: {args.target}", file=sys.stderr)
        return 1

    # Run Bandit scan
    print(f"🔍 Running Bandit scan on: {args.target}")
    results = run_bandit(args.target, args.config)

    # Files Bandit failed to parse are unscanned code, not clean code
    scan_errors = results.get('errors', [])
    for err in scan_errors:
        print(f"⚠️  Bandit could not scan {err.get('filename')}: {err.get('reason')}", file=sys.stderr)

    # Enrich findings
    findings = enrich_findings(results)

    # Filter by minimum priority
    findings = [f for f in findings if f['priority'] >= args.min_priority]

    # Generate summary
    summary = generate_summary(findings)

    # Print summary
    print(f"\n📊 Summary:")
    print(f"   Total findings: {summary['total_findings']}")
    print(f"   Critical: {summary['by_priority']['CRITICAL']}")
    print(f"   High: {summary['by_priority']['HIGH']}")
    print(f"   Medium: {summary['by_priority']['MEDIUM']}")
    print(f"   Low: {summary['by_priority']['LOW']}")
    print(f"   Unique issues: {summary['unique_issue_count']}")

    if not args.summary:
        # Save JSON report
        output_data = {
            'scan_info': {
                'target': str(args.target),
                'timestamp': datetime.now().isoformat(),
                'bandit_generated_at': results.get('generated_at'),
                'scan_errors': results.get('errors', [])
            },
            'summary': summary,
            'findings': findings
        }

        args.output.write_text(json.dumps(output_data, indent=2))
        print(f"✅ JSON report saved: {args.output}")

        # Generate HTML report if requested
        if args.html:
            generate_html_report(findings, summary, args.html)

    # Exit with error code if critical or high priority findings exist
    critical_high_count = summary['by_priority']['CRITICAL'] + summary['by_priority']['HIGH']
    if critical_high_count > 0:
        print(f"\n⚠️  Found {critical_high_count} CRITICAL/HIGH priority issues")
        return 1

    if scan_errors and not args.allow_scan_errors:
        print(f"\n❌ {len(scan_errors)} file(s) could not be scanned; failing (use --allow-scan-errors to override)",
              file=sys.stderr)
        return 2

    return 0


if __name__ == '__main__':
    sys.exit(main())
