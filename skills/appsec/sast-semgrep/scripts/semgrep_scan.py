#!/usr/bin/env python3
"""
Comprehensive Semgrep security scanning with OWASP/CWE mapping and reporting.

This script provides full-featured SAST scanning with:
- Multiple ruleset support
- Severity-based filtering
- OWASP Top 10 and CWE mapping
- JSON/SARIF output formats
- Detailed reporting
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Any
from collections import defaultdict


def _as_list(value) -> List[str]:
    if not value:
        return []
    return [str(v) for v in value] if isinstance(value, list) else [str(value)]


class SemgrepScanner:
    """Semgrep security scanner with enhanced reporting."""

    SEVERITY_LEVELS = ['ERROR', 'WARNING', 'INFO']
    OUTPUT_FORMATS = ['text', 'json', 'sarif', 'gitlab-sast']

    RULESET_CONFIGS = {
        'auto': 'auto',
        'security-audit': 'p/security-audit',
        'owasp-top-ten': 'p/owasp-top-ten',
        'cwe-top-25': 'p/cwe-top-25',
        'default': 'p/default',
        'ci': 'p/ci',
    }

    def __init__(self, target: Path, config: str = 'security-audit', output_format: str = 'text',
                 output_file: Path = None):
        self.target = target
        self.config = self.RULESET_CONFIGS.get(config, config)
        self.output_format = output_format
        self.output_file = output_file
        self.results: Dict[str, Any] = {}

    def scan(self, severity_filter: List[str] = None, exclude_patterns: List[str] = None) -> int:
        """Run Semgrep and return 0 (no findings), 1 (findings) or 2 (error)."""
        # Telemetry off: --disable-version-check stops the semgrep.dev version call on every run.
        cmd = ['semgrep', 'scan', '--config', self.config, '--error', '--disable-version-check']

        # Metrics off unless the user explicitly chose 'auto': Semgrep refuses 'auto' with metrics off
        # because it sends project metadata (including the repository URL) to semgrep.dev.
        if self.config != 'auto':
            cmd.append('--metrics=off')
        else:
            print("Warning: --config auto sends usage metrics and project metadata (repository URL) "
                  "to Semgrep; use a named ruleset to keep metrics off.", file=sys.stderr)

        # Add severity filtering
        if severity_filter:
            for severity in severity_filter:
                cmd.extend(['--severity', severity])

        # Add exclude patterns
        if exclude_patterns:
            for pattern in exclude_patterns:
                cmd.extend(['--exclude', pattern])

        # Set output format
        if self.output_format == 'json':
            cmd.append('--json')
        elif self.output_format == 'sarif':
            cmd.append('--sarif')
        elif self.output_format == 'gitlab-sast':
            cmd.append('--gitlab-sast')

        # Let Semgrep write SARIF/GitLab reports itself so nothing is lost in translation.
        if self.output_file and self.output_format in ('sarif', 'gitlab-sast'):
            cmd.extend(['--output', str(self.output_file)])

        # Add target
        cmd.append(str(self.target))

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            print("Error: semgrep is not installed", file=sys.stderr)
            return 2

        if result.returncode not in (0, 1):
            print(result.stderr or result.stdout, file=sys.stderr)
            print(f"Error: Semgrep exited {result.returncode}", file=sys.stderr)
            return 2

        if self.output_format == 'json':
            try:
                self.results = json.loads(result.stdout)
            except json.JSONDecodeError as e:
                print(f"Error parsing Semgrep output: {e}", file=sys.stderr)
                return 2
        elif result.stdout:
            print(result.stdout)
        return result.returncode

    def generate_report(self) -> Dict[str, Any]:
        """Generate detailed security report with OWASP/CWE mapping."""
        if not self.results:
            return {}

        findings = self.results.get('results', [])

        report = {
            'summary': {
                'total_findings': len(findings),
                'by_severity': defaultdict(int),
                'by_category': defaultdict(int),
                'files_scanned': len(set(f['path'] for f in findings)),
            },
            'owasp_mapping': defaultdict(list),
            'cwe_mapping': defaultdict(list),
            'high_priority': [],
            'findings': findings
        }

        for finding in findings:
            severity = finding.get('extra', {}).get('severity', 'INFO')
            report['summary']['by_severity'][severity] += 1

            # Registry rules store OWASP/CWE metadata as a string or a list of strings
            metadata = finding.get('extra', {}).get('metadata', {})
            owasp = _as_list(metadata.get('owasp', metadata.get('owasp-category')))
            cwe = _as_list(metadata.get('cwe', metadata.get('cwe-id')))

            for category in owasp:
                report['owasp_mapping'][category].append(finding)
            for weakness in cwe:
                report['cwe_mapping'][weakness].append(finding)

            # Flag high priority findings
            if severity in ['ERROR', 'WARNING']:
                report['high_priority'].append({
                    'file': finding['path'],
                    'line': finding['start']['line'],
                    'rule': finding['check_id'],
                    'message': finding['extra']['message'],
                    'severity': severity,
                    'owasp': owasp,
                    'cwe': cwe
                })

        return report

    def print_summary(self, report: Dict[str, Any]):
        """Print human-readable summary."""
        summary = report['summary']

        print("\n" + "="*60)
        print("SEMGREP SECURITY SCAN SUMMARY")
        print("="*60)
        print(f"\nTotal Findings: {summary['total_findings']}")
        print(f"Files Scanned: {summary['files_scanned']}")

        print("\nBy Severity:")
        for severity in ['ERROR', 'WARNING', 'INFO']:
            count = summary['by_severity'].get(severity, 0)
            if count > 0:
                print(f"  {severity}: {count}")

        if report['owasp_mapping']:
            print("\nOWASP Top 10 Coverage:")
            for owasp, findings in sorted(report['owasp_mapping'].items()):
                print(f"  {owasp}: {len(findings)} findings")

        if report['cwe_mapping']:
            print("\nCWE Categories:")
            for cwe, findings in sorted(report['cwe_mapping'].items())[:5]:
                print(f"  {cwe}: {len(findings)} findings")

        if report['high_priority']:
            print("\n" + "="*60)
            print(f"HIGH PRIORITY FINDINGS ({len(report['high_priority'])})")
            print("="*60)
            for i, finding in enumerate(report['high_priority'][:10], 1):
                print(f"\n{i}. [{finding['severity']}] {finding['rule']}")
                print(f"   File: {finding['file']}:{finding['line']}")
                print(f"   Message: {finding['message']}")
                if finding['owasp']:
                    print(f"   OWASP: {', '.join(finding['owasp'])}")
                if finding['cwe']:
                    print(f"   CWE: {', '.join(finding['cwe'])}")

            if len(report['high_priority']) > 10:
                print(f"\n... and {len(report['high_priority']) - 10} more")

        print("\n" + "="*60)


def main():
    parser = argparse.ArgumentParser(
        description="Comprehensive Semgrep security scanning with OWASP/CWE mapping"
    )
    parser.add_argument(
        "target",
        type=Path,
        help="Target directory or file to scan"
    )
    parser.add_argument(
        "--config",
        choices=list(SemgrepScanner.RULESET_CONFIGS.keys()) + ['custom'],
        default='security-audit',
        help="Semgrep ruleset configuration (default: security-audit; 'auto' sends metrics to Semgrep)"
    )
    parser.add_argument(
        "--custom-config",
        type=str,
        help="Custom Semgrep config path (use with --config=custom)"
    )
    parser.add_argument(
        "--format",
        choices=SemgrepScanner.OUTPUT_FORMATS,
        default='text',
        help="Output format (default: text)"
    )
    parser.add_argument(
        "--severity",
        nargs='+',
        choices=SemgrepScanner.SEVERITY_LEVELS,
        help="Filter by severity (can specify multiple)"
    )
    parser.add_argument(
        "--exclude",
        nargs='+',
        help="Exclude patterns (e.g., 'vendor/', 'test/')"
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output file for results (json, sarif, or gitlab-sast)"
    )
    parser.add_argument(
        "--report",
        action='store_true',
        help="Generate detailed security report (requires JSON format)"
    )

    args = parser.parse_args()

    # Validate target
    if not args.target.exists():
        print(f"Error: Target does not exist: {args.target}", file=sys.stderr)
        return 2

    # Handle custom config
    if args.config == 'custom' and not args.custom_config:
        print("Error: --config custom requires --custom-config PATH", file=sys.stderr)
        return 2
    config = args.custom_config if args.config == 'custom' else args.config

    # Create scanner
    scanner = SemgrepScanner(
        target=args.target,
        config=config,
        output_format=args.format,
        output_file=args.output
    )

    # Run scan
    print(f"Scanning {args.target} with config '{config}'...")
    result_code = scanner.scan(
        severity_filter=args.severity,
        exclude_patterns=args.exclude
    )

    # Generate report if requested
    if args.report and args.format == 'json':
        report = scanner.generate_report()

        if args.output:
            with open(args.output, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\nDetailed report saved to: {args.output}")

        scanner.print_summary(report)
    elif args.output and args.format == 'json':
        with open(args.output, 'w') as f:
            json.dump(scanner.results, f, indent=2)
        print(f"\nResults saved to: {args.output}")
    elif args.output and args.format in ('sarif', 'gitlab-sast') and result_code in (0, 1):
        print(f"\nResults saved to: {args.output}")

    # 0 = no findings, 1 = findings, 2 = scan error
    return result_code


if __name__ == "__main__":
    sys.exit(main())
