#!/usr/bin/env python3
"""
Parse Spectral JSON output and generate security reports with OWASP mapping.

This script processes Spectral lint results, categorizes findings by severity,
maps them to OWASP API Security Top 10, and generates various output formats.
"""

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Dict, List, Any
from collections import defaultdict
from datetime import datetime


class SpectralResultParser:
    """Parser for Spectral JSON results with OWASP mapping."""

    # OWASP API Security Top 10 2023 mapping keywords
    OWASP_MAPPINGS = {
        'API1:2023': ['authorization', 'object-level', 'idor', 'access-control'],
        'API2:2023': ['authentication', 'auth', 'credential', 'token', 'jwt'],
        'API3:2023': ['property-level', 'data-exposure', 'additional-properties'],
        'API4:2023': ['resource-consumption', 'rate-limit', 'throttle'],
        'API5:2023': ['function-level', 'privilege', 'role', 'permission'],
        'API6:2023': ['server-side-request', 'ssrf', 'redirect'],
        'API7:2023': ['injection', 'sql', 'xss', 'command'],
        'API8:2023': ['misconfiguration', 'security-headers', 'cors', 'https'],
        'API9:2023': ['inventory', 'version', 'documentation', 'lifecycle'],
        'API10:2023': ['logging', 'monitoring', 'audit']
    }

    SEVERITY_LEVELS = {
        0: 'error',
        1: 'warn',
        2: 'info',
        3: 'hint'
    }

    def __init__(self, results_file: Path, map_owasp: bool = False, min_severity: str = 'hint'):
        """Initialize parser with results file, keeping findings at or above min_severity."""
        self.results_file = results_file
        self.map_owasp = map_owasp
        severity_order = {'error': 0, 'warn': 1, 'info': 2, 'hint': 3}
        max_level = severity_order.get(min_severity, 3)
        self.results = [r for r in self._load_results() if r.get('severity', 2) <= max_level]

    def _load_results(self) -> List[Dict[str, Any]]:
        """Load Spectral JSON results."""
        try:
            with open(self.results_file, 'r') as f:
                data = json.load(f)
            if not isinstance(data, list):
                print(f"Error: {self.results_file} is not Spectral JSON output (expected a list)", file=sys.stderr)
                sys.exit(1)
            return data
        except json.JSONDecodeError as e:
            print(f"Error: Invalid JSON in {self.results_file}: {e}", file=sys.stderr)
            sys.exit(1)
        except FileNotFoundError:
            print(f"Error: File not found: {self.results_file}", file=sys.stderr)
            sys.exit(1)

    def _map_to_owasp(self, finding: Dict[str, Any]) -> List[str]:
        """Map finding to OWASP API Security categories."""
        if not self.map_owasp:
            return []

        matched_categories = []
        message = finding.get('message', '').lower()
        code = finding.get('code', '').lower()

        for category, keywords in self.OWASP_MAPPINGS.items():
            if any(keyword in message or keyword in code for keyword in keywords):
                matched_categories.append(category)

        return matched_categories

    def categorize_by_severity(self) -> Dict[str, List[Dict[str, Any]]]:
        """Categorize findings by severity level."""
        categorized = defaultdict(list)

        for finding in self.results:
            severity_num = finding.get('severity', 2)
            severity = self.SEVERITY_LEVELS.get(severity_num, 'info')

            enriched_finding = finding.copy()
            enriched_finding['owasp_categories'] = self._map_to_owasp(finding)
            enriched_finding['severity_name'] = severity

            categorized[severity].append(enriched_finding)

        return dict(categorized)

    def filter_by_severity(self, min_severity: str) -> List[Dict[str, Any]]:
        """Filter findings by minimum severity threshold."""
        severity_order = {'error': 0, 'warn': 1, 'info': 2, 'hint': 3}
        min_level = severity_order.get(min_severity, 2)

        filtered = []
        for finding in self.results:
            severity_num = finding.get('severity', 2)
            if severity_num <= min_level:
                enriched_finding = finding.copy()
                enriched_finding['owasp_categories'] = self._map_to_owasp(finding)
                enriched_finding['severity_name'] = self.SEVERITY_LEVELS.get(severity_num, 'info')
                filtered.append(enriched_finding)

        return filtered

    def generate_summary(self) -> Dict[str, Any]:
        """Generate summary statistics."""
        categorized = self.categorize_by_severity()

        summary = {
            'total_findings': len(self.results),
            'by_severity': {
                severity: len(findings)
                for severity, findings in categorized.items()
            },
            'scan_timestamp': datetime.now().isoformat(),
            'source_file': str(self.results_file)
        }

        if self.map_owasp:
            owasp_counts = defaultdict(int)
            for finding in self.results:
                for category in self._map_to_owasp(finding):
                    owasp_counts[category] += 1
            summary['owasp_distribution'] = dict(owasp_counts)

        return summary

    def generate_html_report(self, output_file: Path):
        """Generate HTML security report."""
        categorized = self.categorize_by_severity()
        summary = self.generate_summary()

        esc = lambda v: html.escape(str(v), quote=True)
        out = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Spectral API Security Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 3px solid #007bff; padding-bottom: 10px; }}
        .summary {{ background: #f8f9fa; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .severity-error {{ color: #dc3545; font-weight: bold; }}
        .severity-warn {{ color: #ffc107; font-weight: bold; }}
        .severity-info {{ color: #17a2b8; font-weight: bold; }}
        .finding {{ margin: 15px 0; padding: 15px; border-left: 4px solid #ddd; background: #f9f9f9; }}
        .finding-error {{ border-left-color: #dc3545; }}
        .finding-warn {{ border-left-color: #ffc107; }}
        .finding-info {{ border-left-color: #17a2b8; }}
        .code {{ background: #e9ecef; padding: 2px 6px; border-radius: 3px; font-family: monospace; }}
        .owasp-tag {{ display: inline-block; background: #007bff; color: white; padding: 3px 8px; border-radius: 3px; font-size: 0.85em; margin: 5px 5px 0 0; }}
        .stats {{ display: flex; gap: 20px; flex-wrap: wrap; }}
        .stat-card {{ flex: 1; min-width: 200px; background: #007bff; color: white; padding: 20px; border-radius: 5px; text-align: center; }}
        .stat-card.error {{ background: #dc3545; }}
        .stat-card.warn {{ background: #ffc107; color: #333; }}
        .stat-card.info {{ background: #17a2b8; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Spectral API Security Report</h1>
        <div class="summary">
            <h2>Summary</h2>
            <p><strong>Total Findings:</strong> {summary['total_findings']}</p>
            <p><strong>Scan Time:</strong> {summary['scan_timestamp']}</p>
            <div class="stats">
"""

        for severity in ['error', 'warn', 'info']:
            count = summary['by_severity'].get(severity, 0)
            out += f'                <div class="stat-card {severity}"><h3>{count}</h3><p>{severity.upper()}</p></div>\n'

        out += '            </div>\n'

        if self.map_owasp and 'owasp_distribution' in summary:
            out += '            <h3>OWASP API Security Distribution (keyword-based, verify)</h3>\n'
            out += '            <ul>\n'
            for category, count in sorted(summary['owasp_distribution'].items()):
                out += f'                <li><strong>{esc(category)}:</strong> {count} findings</li>\n'
            out += '            </ul>\n'

        out += '        </div>\n'

        # Add findings by severity
        for severity in ['error', 'warn', 'info', 'hint']:
            findings = categorized.get(severity, [])
            if findings:
                out += f'        <h2 class="severity-{severity}">{severity.upper()} ({len(findings)})</h2>\n'

                for finding in findings:
                    code = esc(finding.get('code', 'unknown'))
                    message = esc(finding.get('message', 'No message'))
                    path = esc(" > ".join(str(p) for p in finding.get('path', [])))
                    source = esc(finding.get('source', ''))
                    range_info = finding.get('range', {})

                    out += f'        <div class="finding finding-{severity}">\n'
                    out += f'            <p><strong>Rule:</strong> <span class="code">{code}</span></p>\n'
                    out += f'            <p><strong>Message:</strong> {message}</p>\n'
                    if source:
                        out += f'            <p><strong>File:</strong> {source}</p>\n'
                    out += f'            <p><strong>Location:</strong> {path}</p>\n'

                    if range_info:
                        start = range_info.get('start', {})
                        # Spectral line numbers are zero-based
                        line = start.get("line")
                        out += f'            <p><strong>Line:</strong> {esc(line + 1 if isinstance(line, int) else "N/A")}</p>\n'

                    owasp_cats = finding.get('owasp_categories', [])
                    if owasp_cats:
                        out += '            <p><strong>OWASP Categories:</strong> '
                        for cat in owasp_cats:
                            out += f'<span class="owasp-tag">{esc(cat)}</span>'
                        out += '</p>\n'

                    out += '        </div>\n'

        out += """    </div>
</body>
</html>"""

        with open(output_file, 'w') as f:
            f.write(out)

        print(f"HTML report generated: {output_file}")

    def generate_markdown_report(self, output_file: Path):
        """Generate Markdown security report."""
        categorized = self.categorize_by_severity()
        summary = self.generate_summary()

        md = f"""# Spectral API Security Report

## Summary

- **Total Findings:** {summary['total_findings']}
- **Scan Time:** {summary['scan_timestamp']}

### Findings by Severity

"""
        for severity in ['error', 'warn', 'info']:
            count = summary['by_severity'].get(severity, 0)
            md += f"- **{severity.upper()}:** {count}\n"

        if self.map_owasp and 'owasp_distribution' in summary:
            md += "\n### OWASP API Security Distribution\n\n"
            for category, count in sorted(summary['owasp_distribution'].items()):
                md += f"- **{category}:** {count} findings\n"

        # Add findings by severity
        for severity in ['error', 'warn', 'info', 'hint']:
            findings = categorized.get(severity, [])
            if findings:
                md += f"\n## {severity.upper()} Findings ({len(findings)})\n\n"

                for i, finding in enumerate(findings, 1):
                    code = finding.get('code', 'unknown')
                    message = finding.get('message', 'No message')
                    path = finding.get('path', [])
                    range_info = finding.get('range', {})

                    md += f"### {i}. {code}\n\n"
                    md += f"**Message:** {message}\n\n"
                    md += f"**Location:** {' > '.join(str(p) for p in path)}\n\n"

                    if range_info:
                        start = range_info.get('start', {})
                        md += f"**Line:** {start.get('line', 'N/A')}\n\n"

                    owasp_cats = finding.get('owasp_categories', [])
                    if owasp_cats:
                        md += "**OWASP Categories:** " + ", ".join(owasp_cats) + "\n\n"

                    md += "---\n\n"

        with open(output_file, 'w') as f:
            f.write(md)

        print(f"Markdown report generated: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="Parse Spectral JSON results and generate security reports"
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Input Spectral JSON results file"
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Output report file"
    )
    parser.add_argument(
        "--format",
        choices=['html', 'markdown', 'json'],
        default='html',
        help="Output format (default: html)"
    )
    parser.add_argument(
        "--map-owasp",
        action='store_true',
        help="Map findings to OWASP API Security Top 10"
    )
    parser.add_argument(
        "--severity-threshold",
        choices=['error', 'warn', 'info', 'hint'],
        default='hint',
        help="Minimum severity level to include (default: hint, i.e. everything)"
    )

    args = parser.parse_args()

    # Validate input file exists
    if not args.input.exists():
        print(f"Error: Input file not found: {args.input}", file=sys.stderr)
        return 1

    # Parse results
    parser_instance = SpectralResultParser(args.input, args.map_owasp, args.severity_threshold)

    # Generate report based on format
    if args.format == 'html':
        parser_instance.generate_html_report(args.output)
    elif args.format == 'markdown':
        parser_instance.generate_markdown_report(args.output)
    elif args.format == 'json':
        categorized = parser_instance.categorize_by_severity()
        summary = parser_instance.generate_summary()

        output_data = {
            'summary': summary,
            'findings_by_severity': categorized
        }

        with open(args.output, 'w') as f:
            json.dump(output_data, f, indent=2)

        print(f"JSON report generated: {args.output}")

    # Print summary to stdout
    summary = parser_instance.generate_summary()
    print(f"\n✓ Total findings: {summary['total_findings']}")
    for severity, count in summary['by_severity'].items():
        print(f"  - {severity.upper()}: {count}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
