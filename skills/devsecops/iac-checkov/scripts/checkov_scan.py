#!/usr/bin/env python3
"""
Comprehensive Checkov IaC Security Scanner
Scans multiple IaC frameworks with configurable output and compliance reporting.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Dict, Optional


def run_checkov_scan(
    directory: Path,
    frameworks: List[str],
    output_dir: Path,
    output_formats: List[str] = None,
    checks: List[str] = None,
    severity: List[str] = None,
    soft_fail: bool = False,
    baseline_file: Optional[Path] = None
) -> Dict:
    """Execute Checkov scan with specified parameters."""

    if output_formats is None:
        output_formats = ['cli', 'json']

    # Build checkov command
    # --skip-download: telemetry/third-party off; without it Checkov fetches its run config and
    # guidelines from Prisma Cloud on every run, even with no API key.
    cmd = ['checkov', '-d', str(directory), '--skip-download']

    # Add framework filters
    if frameworks:
        cmd.extend(['--framework', ','.join(frameworks)])

    # Add output formats
    for fmt in output_formats:
        cmd.extend(['-o', fmt])

    # Add output directory
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        cmd.extend(['--output-file-path', str(output_dir)])

    # --check takes check IDs and, with a Prisma Cloud API key, severities.
    # All values go into one --check flag.
    selected = list(checks or []) + list(severity or [])
    if selected:
        cmd.extend(['--check', ','.join(selected)])

    # Add baseline comparison
    if baseline_file and baseline_file.exists():
        cmd.extend(['--baseline', str(baseline_file)])

    # Add failure mode
    if soft_fail:
        cmd.append('--soft-fail')

    cmd.append('--compact')

    print("=" * 70)
    print("Checkov IaC Security Scan")
    print("=" * 70)
    print(f"Directory:    {directory}")
    print(f"Frameworks:   {', '.join(frameworks) if frameworks else 'all'}")
    print(f"Output Dir:   {output_dir}")
    print(f"Checks:       {', '.join(selected) if selected else 'all'}")
    print("=" * 70)
    print()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        print("Error: checkov is not installed (pip install checkov)", file=sys.stderr)
        return {'exit_code': 2, 'error': 'checkov not found'}

    print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)

    json_report = output_dir / 'results_json.json'
    if json_report.exists():
        with open(json_report) as f:
            return {'exit_code': result.returncode, 'report': json.load(f)}
    return {'exit_code': result.returncode}


def print_summary(report_data):
    """Print scan summary; results_json.json is a list when several frameworks ran."""
    reports = report_data if isinstance(report_data, list) else [report_data]
    summary = {}
    for report in reports:
        for key, value in (report.get('summary') or {}).items():
            if isinstance(value, int):
                summary[key] = summary.get(key, 0) + value
    try:

        print()
        print("=" * 70)
        print("Scan Summary")
        print("=" * 70)
        print(f"Passed:          {summary.get('passed', 0)}")
        print(f"Failed:          {summary.get('failed', 0)}")
        print(f"Skipped:         {summary.get('skipped', 0)}")
        print(f"Total Checks:    {summary.get('passed', 0) + summary.get('failed', 0) + summary.get('skipped', 0)}")
        print("=" * 70)

    except Exception as e:
        print(f"Warning: Could not parse summary: {e}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(
        description="Comprehensive Checkov IaC Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan Terraform infrastructure
  %(prog)s --infrastructure-dir ./terraform --frameworks terraform

  # Scan multiple frameworks, only selected checks
  %(prog)s --infrastructure-dir ./infra --frameworks terraform,kubernetes \
           --checks CKV_AWS_19,CKV_K8S_16 --output-dir ./reports

  # Severity filtering (requires a Prisma Cloud API key: --bc-api-key / BC_API_KEY)
  %(prog)s --infrastructure-dir ./terraform --severity CRITICAL,HIGH

  # Progressive adoption with baseline
  %(prog)s --infrastructure-dir ./terraform --baseline .checkov.baseline
        """
    )

    parser.add_argument(
        '-d', '--infrastructure-dir',
        type=Path,
        required=True,
        help='Infrastructure directory to scan'
    )

    parser.add_argument(
        '--frameworks',
        help='Comma-separated list of frameworks (terraform,kubernetes,cloudformation,dockerfile,helm)'
    )

    parser.add_argument(
        '--output-dir',
        type=Path,
        default=Path('./checkov-reports'),
        help='Output directory for reports (default: ./checkov-reports)'
    )

    parser.add_argument(
        '--output-formats',
        default='cli,json,sarif',
        help='Comma-separated output formats (default: cli,json,sarif)'
    )

    parser.add_argument(
        '--checks',
        help='Comma-separated check IDs to run (e.g. CKV_AWS_19,CKV_K8S_16)'
    )
    parser.add_argument(
        '--compliance',
        help=argparse.SUPPRESS
    )

    parser.add_argument(
        '--severity',
        help='Comma-separated severities (CRITICAL,HIGH,MEDIUM,LOW); needs a Prisma Cloud API key'
    )

    parser.add_argument(
        '--baseline',
        type=Path,
        help='Baseline file for drift detection'
    )

    parser.add_argument(
        '--soft-fail',
        action='store_true',
        help='Always exit with code 0 (for progressive adoption)'
    )

    args = parser.parse_args()

    # Validate infrastructure directory
    if not args.infrastructure_dir.exists():
        print(f"Error: Directory not found: {args.infrastructure_dir}", file=sys.stderr)
        return 1

    # Parse comma-separated arguments
    frameworks = args.frameworks.split(',') if args.frameworks else []
    output_formats = args.output_formats.split(',')
    if args.compliance:
        print("Error: --compliance is not a Checkov filter (names like CIS_AWS are not check IDs and "
              "would silently run zero checks). Use --checks with check IDs, or Prisma Cloud "
              "policy metadata filters.", file=sys.stderr)
        return 2
    checks = args.checks.split(',') if args.checks else None
    severity = args.severity.split(',') if args.severity else None
    if severity and not os.getenv('BC_API_KEY'):
        print("Warning: Checkov ignores severities without a Prisma Cloud API key (BC_API_KEY); "
              "the scan may run no checks", file=sys.stderr)

    # Run scan
    result = run_checkov_scan(
        directory=args.infrastructure_dir,
        frameworks=frameworks,
        output_dir=args.output_dir,
        output_formats=output_formats,
        checks=checks,
        severity=severity,
        soft_fail=args.soft_fail,
        baseline_file=args.baseline
    )

    # Print summary if report available
    if 'report' in result:
        print_summary(result['report'])

    print()
    print(f"Reports saved to: {args.output_dir}")

    return result['exit_code']


if __name__ == "__main__":
    sys.exit(main())
