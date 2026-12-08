#!/usr/bin/env python3
"""
Analyze detection coverage for compliance frameworks.

Analyzes Sigma rules tagged with compliance controls and reports which of the
logging/monitoring controls tracked here have detection coverage.

Tag convention (custom, not part of the Sigma tag namespace): <framework>.<control>,
e.g. pci-dss.10.2.1.4, nist-800-53.ac-2, iso27001.8.15

Control sets: PCI DSS v4.0.1 Requirement 10.2.1.x, NIST SP 800-53 Rev. 5,
ISO/IEC 27001:2022 Annex A. Coverage is relative to these tracked controls only,
not to the whole framework.
"""

import argparse
import sys
import json
from pathlib import Path
from typing import List, Dict, Set
from collections import defaultdict
import yaml


# Compliance framework control mappings
FRAMEWORK_CONTROLS = {
    'pci-dss': {  # PCI DSS v4.0.1
        '10.2.1.1': 'Individual user access to cardholder data',
        '10.2.1.2': 'Actions by individuals with administrative access',
        '10.2.1.3': 'Access to audit logs',
        '10.2.1.4': 'Invalid logical access attempts',
        '10.2.1.5': 'Changes to identification and authentication credentials',
        '10.2.1.6': 'Initialization, stopping, or pausing of audit logs',
        '10.2.1.7': 'Creation and deletion of system-level objects',
    },
    'nist-800-53': {
        'AU-2': 'Audit Events',
        'AU-3': 'Content of Audit Records',
        'AU-6': 'Audit Review, Analysis, and Reporting',
        'AU-12': 'Audit Generation',
        'SI-4': 'Information System Monitoring',
        'AC-2': 'Account Management',
        'AC-6': 'Least Privilege',
        'IA-2': 'Identification and Authentication',
    },
    'iso27001': {  # ISO/IEC 27001:2022 Annex A
        '5.17': 'Authentication information',
        '5.18': 'Access rights',
        '8.2': 'Privileged access rights',
        '8.3': 'Information access restriction',
        '8.5': 'Secure authentication',
        '8.15': 'Logging',
        '8.16': 'Monitoring activities',
        '8.17': 'Clock synchronization',
    }
}


class ComplianceCoverageAnalyzer:
    """Analyze Sigma rule coverage for compliance frameworks."""

    def __init__(self, framework: str):
        """Initialize analyzer for specific framework."""
        self.framework = framework.lower()

        if self.framework not in FRAMEWORK_CONTROLS:
            raise ValueError(f"Unsupported framework: {framework}. Supported: {', '.join(FRAMEWORK_CONTROLS.keys())}")

        self.controls = FRAMEWORK_CONTROLS[self.framework]
        self.coverage = defaultdict(list)

    def analyze_rule(self, rule_path: Path) -> Dict:
        """Analyze a single rule for compliance coverage."""
        try:
            with open(rule_path, 'r') as f:
                rule = yaml.safe_load(f)

            if not isinstance(rule, dict):
                return None

            # Extract compliance tags
            tags = rule.get('tags', [])
            matched_controls = []

            for tag in tags:
                # Look for framework-specific tags (e.g., pci-dss.10.2.5)
                tag_lower = str(tag).lower()

                if tag_lower.startswith(f'{self.framework}.'):
                    control_id = tag_lower[len(self.framework) + 1:]
                    # NIST control IDs are written upper-case (AC-2)
                    if self.framework == 'nist-800-53':
                        control_id = control_id.upper()

                    # Map to known control
                    if control_id in self.controls:
                        matched_controls.append(control_id)
                        self.coverage[control_id].append({
                            'title': rule.get('title', 'Unknown'),
                            'id': rule.get('id', 'Unknown'),
                            'level': rule.get('level', 'Unknown'),
                            'file': str(rule_path)
                        })

            return {
                'file': str(rule_path),
                'title': rule.get('title'),
                'matched_controls': matched_controls
            }

        except Exception as e:
            print(f"Error analyzing {rule_path}: {e}", file=sys.stderr)
            return None

    def analyze_directory(self, directory: Path) -> List[Dict]:
        """Analyze all Sigma rules in directory."""
        results = []

        rule_files = sorted(set(directory.rglob('*.yml')) | set(directory.rglob('*.yaml')))

        if not rule_files:
            print(f"Warning: No Sigma rules found in {directory}", file=sys.stderr)
            return results

        print(f"Analyzing {len(rule_files)} rules for {self.framework.upper()} coverage...\n")

        for rule_file in rule_files:
            result = self.analyze_rule(rule_file)
            if result:
                results.append(result)

        return results

    def generate_coverage_report(self, output_file: Path = None) -> str:
        """Generate compliance coverage report."""
        covered_controls = set(self.coverage.keys())
        all_controls = set(self.controls.keys())
        uncovered_controls = all_controls - covered_controls

        coverage_pct = len(covered_controls) / len(all_controls) * 100 if all_controls else 0

        report = f"""# {self.framework.upper()} Detection Coverage Report

## Summary

- **Framework**: {self.framework.upper()}
- **Total Controls**: {len(all_controls)}
- **Covered Controls**: {len(covered_controls)}
- **Uncovered Controls**: {len(uncovered_controls)}
- **Coverage**: {coverage_pct:.1f}% of the {len(all_controls)} controls tracked by this script (not the whole framework)

## Covered Controls

"""

        for control_id in sorted(covered_controls):
            control_desc = self.controls[control_id]
            rules = self.coverage[control_id]

            report += f"### {control_id}: {control_desc}\n\n"
            report += f"**Detection Rules**: {len(rules)}\n\n"

            for rule in rules:
                report += f"- **{rule['title']}** [{rule['level']}]\n"
                report += f"  - Rule ID: `{rule['id']}`\n"
                report += f"  - File: `{Path(rule['file']).name}`\n"

            report += "\n"

        if uncovered_controls:
            report += "## Uncovered Controls (Coverage Gaps)\n\n"
            for control_id in sorted(uncovered_controls):
                control_desc = self.controls[control_id]
                report += f"- **{control_id}**: {control_desc}\n"

        report += "\n## Recommendations\n\n"

        if uncovered_controls:
            report += "1. Create detection rules for uncovered controls listed above\n"
            report += "2. Tag existing rules with appropriate compliance control IDs\n"
            report += f"3. Prioritize high-risk controls for detection coverage\n"
        else:
            report += "✓ All controls have detection coverage. Continue monitoring and tuning rules.\n"

        if output_file:
            with open(output_file, 'w') as f:
                f.write(report)
            print(f"\nCoverage report written to: {output_file}")

        return report


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Sigma rule coverage for compliance frameworks",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze PCI-DSS coverage
  %(prog)s --directory rules/ --framework pci-dss

  # Generate coverage report
  %(prog)s --directory rules/ --framework nist-800-53 --report coverage.md

  # JSON output
  %(prog)s --directory rules/ --framework iso27001 --json

Supported frameworks:
  - pci-dss: Payment Card Industry Data Security Standard
  - nist-800-53: NIST Special Publication 800-53
  - iso27001: ISO/IEC 27001 Information Security Management
        """
    )

    parser.add_argument('--directory', '-d', type=Path, required=True,
                       help='Directory containing Sigma rules')
    parser.add_argument('--framework', '-f', required=True,
                       choices=['pci-dss', 'nist-800-53', 'iso27001'],
                       help='Compliance framework to analyze')
    parser.add_argument('--report', '-r', type=Path,
                       help='Generate coverage report (markdown format)')
    parser.add_argument('--json', action='store_true',
                       help='Output results as JSON')

    args = parser.parse_args()

    try:
        analyzer = ComplianceCoverageAnalyzer(args.framework)
        results = analyzer.analyze_directory(args.directory)

        # Generate coverage report
        if args.report or not args.json:
            report = analyzer.generate_coverage_report(args.report)
            if not args.report:
                print("\n" + report)

        if args.json:
            output = {
                'framework': args.framework,
                'coverage': dict(analyzer.coverage),
                'summary': {
                    'total_controls': len(analyzer.controls),
                    'covered_controls': len(analyzer.coverage),
                    'coverage_percentage': len(analyzer.coverage) / len(analyzer.controls) * 100,
                    'scope': 'tracked controls only'
                }
            }
            print(json.dumps(output, indent=2))

        return 0

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
