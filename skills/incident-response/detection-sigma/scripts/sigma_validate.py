#!/usr/bin/env python3
"""
Validate Sigma rule syntax and detect common errors.

Checks for:
- YAML syntax errors
- Required field presence
- Valid field values
- Detection logic issues
- MITRE ATT&CK tag format
"""

import argparse
import sys
import json
from pathlib import Path
from typing import List, Dict, Optional
import yaml
import uuid
import re
import fnmatch
from datetime import date, datetime


class SigmaValidator:
    """Validate Sigma rule files for syntax and semantic errors."""

    REQUIRED_FIELDS = ['title', 'id', 'status', 'description', 'author', 'date', 'logsource', 'detection', 'level']
    VALID_STATUSES = ['stable', 'test', 'experimental', 'deprecated', 'unsupported']
    VALID_LEVELS = ['informational', 'low', 'medium', 'high', 'critical']
    VALID_LOG_CATEGORIES = [
        'process_creation', 'network_connection', 'file_event', 'file_access', 'file_change',
        'file_delete', 'file_rename', 'registry_event', 'registry_add', 'registry_set',
        'registry_delete', 'image_load', 'dns_query', 'dns', 'ps_script', 'ps_module',
        'ps_classic_start', 'pipe_created', 'driver_load', 'create_remote_thread',
        'process_access', 'wmi_event', 'webserver', 'web_request', 'firewall', 'proxy', 'antivirus'
    ]

    def __init__(self, strict: bool = False):
        """Initialize validator."""
        self.strict = strict
        self.errors = []
        self.warnings = []

    def validate_file(self, rule_path: Path) -> Dict:
        """Validate a single Sigma rule file."""
        self.errors = []
        self.warnings = []

        result = {
            'file': str(rule_path),
            'valid': False,
            'errors': [],
            'warnings': []
        }

        try:
            # Parse YAML
            with open(rule_path, 'r') as f:
                rule = yaml.safe_load(f)

            if not isinstance(rule, dict):
                self.errors.append("Rule file must contain a YAML dictionary")
                result['errors'] = self.errors
                return result

            # Validate required fields
            self._validate_required_fields(rule)

            # Validate field values
            self._validate_field_values(rule)

            # Validate detection logic
            self._validate_detection(rule)

            # Validate MITRE ATT&CK tags
            self._validate_tags(rule)

            # Validate metadata
            self._validate_metadata(rule)

            result['errors'] = self.errors
            result['warnings'] = self.warnings
            result['valid'] = len(self.errors) == 0

            if result['valid']:
                result['rule_info'] = {
                    'title': rule.get('title'),
                    'id': rule.get('id'),
                    'level': rule.get('level'),
                    'status': rule.get('status')
                }

        except yaml.YAMLError as e:
            self.errors.append(f"YAML syntax error: {e}")
            result['errors'] = self.errors

        except Exception as e:
            self.errors.append(f"Unexpected error: {e}")
            result['errors'] = self.errors

        return result

    def _validate_required_fields(self, rule: Dict):
        """Check for required fields."""
        for field in self.REQUIRED_FIELDS:
            if field not in rule:
                self.errors.append(f"Missing required field: '{field}'")
            elif not rule[field]:
                self.errors.append(f"Required field '{field}' is empty")

    def _validate_field_values(self, rule: Dict):
        """Validate field value formats and constraints."""

        # Validate status
        if 'status' in rule and rule['status'] not in self.VALID_STATUSES:
            self.errors.append(f"Invalid status '{rule['status']}'. Must be one of: {', '.join(self.VALID_STATUSES)}")

        # Validate level
        if 'level' in rule and rule['level'] not in self.VALID_LEVELS:
            self.errors.append(f"Invalid level '{rule['level']}'. Must be one of: {', '.join(self.VALID_LEVELS)}")

        # Validate UUID format
        if 'id' in rule:
            try:
                uuid.UUID(str(rule['id']))
            except ValueError:
                self.errors.append(f"Invalid UUID format for 'id': {rule['id']}")

        # Validate date format
        if 'date' in rule:
            self._validate_date_format(rule['date'], 'date')

        if 'modified' in rule:
            self._validate_date_format(rule['modified'], 'modified')

        # Validate log source
        if 'logsource' in rule:
            logsource = rule['logsource']
            if not isinstance(logsource, dict):
                self.errors.append("'logsource' must be a dictionary")
            elif 'category' in logsource and logsource['category'] not in self.VALID_LOG_CATEGORIES:
                self.warnings.append(f"Unknown log category '{logsource['category']}'. Common categories: {', '.join(self.VALID_LOG_CATEGORIES[:5])}")

    def _validate_date_format(self, value, field_name: str):
        """Sigma spec v2 uses ISO dates (YYYY-MM-DD); YAML may already parse them into dates."""
        if isinstance(value, (date, datetime)):
            return
        text = str(value)
        if re.match(r'^\d{4}-\d{2}-\d{2}$', text):
            return
        if re.match(r'^\d{4}/\d{2}/\d{2}$', text):
            self.warnings.append(f"'{field_name}' uses the legacy YYYY/MM/DD format; Sigma v2 uses YYYY-MM-DD")
            return
        self.errors.append(f"Invalid date format for '{field_name}': {value}. Expected: YYYY-MM-DD")

    def _validate_detection(self, rule: Dict):
        """Validate detection logic."""
        if 'detection' not in rule:
            return

        detection = rule['detection']

        if not isinstance(detection, dict):
            self.errors.append("'detection' must be a dictionary")
            return

        # Must have condition
        if 'condition' not in detection:
            self.errors.append("Detection must contain a 'condition' field")
            return

        conditions = detection['condition']
        if isinstance(conditions, str):
            conditions = [conditions]
        elif isinstance(conditions, list):
            self.warnings.append("List-valued 'condition' is deprecated; combine with 'or'")
        else:
            self.errors.append("'condition' must be a string")
            return

        defined_selections = set(k for k in detection.keys() if k not in ('condition', 'timeframe'))
        keywords = {'and', 'or', 'not', 'all', 'of', 'them', '1'}

        for condition in conditions:
            # Identifiers may contain wildcards, e.g. "1 of selection_*" or "not filter_*"
            for ref in re.findall(r'[A-Za-z_][A-Za-z0-9_*]*', str(condition)):
                if ref.lower() in keywords:
                    continue
                if '*' in ref:
                    if not fnmatch.filter(defined_selections, ref):
                        self.errors.append(f"Condition pattern '{ref}' matches no defined selection")
                elif ref not in defined_selections:
                    self.errors.append(f"Condition references undefined selection: '{ref}'")

        # Warn about empty selections
        for sel_name, sel_value in detection.items():
            if sel_name == 'condition':
                continue

            if not sel_value:
                self.warnings.append(f"Empty selection: '{sel_name}'")

    def _validate_tags(self, rule: Dict):
        """Validate MITRE ATT&CK tags."""
        if 'tags' not in rule:
            return

        tags = rule['tags']

        if not isinstance(tags, list):
            self.errors.append("'tags' must be a list")
            return

        # ATT&CK tags: tactics use hyphens (attack.defense-evasion); techniques,
        # groups and software use IDs (attack.t1059.001, attack.g0016, attack.s0002)
        attack_tactic_pattern = r'^attack\.[a-z]+(-[a-z]+)*$'
        attack_technique_pattern = r'^attack\.t\d{4}(\.\d{3})?$'
        attack_object_pattern = r'^attack\.[gs]\d{4}$'

        has_tactic = False
        has_technique = False

        for tag in tags:
            if not isinstance(tag, str):
                self.warnings.append(f"Tag should be string, got: {type(tag)}")
                continue

            if tag.startswith('attack.'):
                if re.match(attack_technique_pattern, tag):
                    has_technique = True
                elif re.match(attack_object_pattern, tag):
                    pass
                elif re.match(attack_tactic_pattern, tag):
                    has_tactic = True
                elif re.match(r'^attack\.[a-z_]+$', tag):
                    has_tactic = True
                    self.warnings.append(f"Tactic tag '{tag}' uses underscores; Sigma v2 uses hyphens")
                else:
                    self.warnings.append(f"Invalid MITRE ATT&CK tag format: '{tag}'")

        if has_technique and not has_tactic:
            self.warnings.append("Rule has ATT&CK technique tags but no tactic tag")

    def _validate_metadata(self, rule: Dict):
        """Validate metadata fields."""

        # Check for placeholder values
        if 'author' in rule:
            author = str(rule['author']).lower()
            if author in ['your name', 'author', 'unknown', 'todo']:
                self.warnings.append(f"Author contains placeholder value: '{rule['author']}'")

        # Check description length
        if isinstance(rule.get('description'), str):
            desc = rule['description']
            if len(desc) < 20:
                self.warnings.append("Description is very short (< 20 characters)")
            elif len(desc) > 500:
                self.warnings.append("Description is very long (> 500 characters)")

        # Warn if no references
        if 'references' not in rule or not rule['references']:
            self.warnings.append("No references provided. Consider adding threat intel or documentation links")

        # Warn if no false positives documented
        if 'falsepositives' not in rule or not rule['falsepositives']:
            self.warnings.append("No false positives documented. Consider adding known false positive scenarios")


def validate_directory(directory: Path, validator: SigmaValidator) -> List[Dict]:
    """Validate all Sigma rules in a directory."""
    results = []

    rule_files = sorted(set(directory.rglob('*.yml')) | set(directory.rglob('*.yaml')))

    if not rule_files:
        print(f"Warning: No Sigma rules found in {directory}", file=sys.stderr)
        return results

    print(f"Found {len(rule_files)} Sigma rule(s) to validate\n")

    for rule_file in rule_files:
        result = validator.validate_file(rule_file)
        results.append(result)

        # Print immediate feedback
        status = "✓" if result['valid'] else "✗"
        print(f"{status} {rule_file.name}")

        for error in result.get('errors', []):
            print(f"  ERROR: {error}")

        if result.get('warnings'):
            for warning in result['warnings']:
                print(f"  WARNING: {warning}")

    return results


def generate_report(results: List[Dict], output_file: Optional[Path] = None) -> str:
    """Generate validation report."""
    valid_rules = [r for r in results if r['valid']]
    invalid_rules = [r for r in results if not r['valid']]
    rules_with_warnings = [r for r in results if r.get('warnings')]

    report = f"""# Sigma Rule Validation Report

## Summary

- **Total Rules**: {len(results)}
- **Valid**: {len(valid_rules)}
- **Invalid**: {len(invalid_rules)}
- **Rules with Warnings**: {len(rules_with_warnings)}
- **Success Rate**: {(len(valid_rules) / len(results) * 100) if results else 0:.1f}%

"""

    if invalid_rules:
        report += "## Invalid Rules\n\n"
        for result in invalid_rules:
            report += f"### {Path(result['file']).name}\n\n"
            for error in result['errors']:
                report += f"- ✗ {error}\n"
            report += "\n"

    if rules_with_warnings:
        report += "## Warnings\n\n"
        for result in rules_with_warnings:
            if result['warnings']:
                report += f"### {Path(result['file']).name}\n\n"
                for warning in result['warnings']:
                    report += f"- ⚠ {warning}\n"
                report += "\n"

    if valid_rules:
        report += "## Valid Rules\n\n"
        for result in valid_rules:
            info = result.get('rule_info', {})
            report += f"- ✓ {info.get('title', Path(result['file']).name)} "
            report += f"[{info.get('level', 'N/A')}] ({info.get('status', 'N/A')})\n"

    if output_file:
        with open(output_file, 'w') as f:
            f.write(report)
        print(f"\nReport written to: {output_file}")

    return report


def main():
    parser = argparse.ArgumentParser(
        description="Validate Sigma rule syntax and detect common errors",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Validate single rule
  %(prog)s rule.yml

  # Validate directory of rules
  %(prog)s --directory rules/

  # Generate validation report
  %(prog)s --directory rules/ --report validation-report.md

  # Strict mode (warnings treated as errors)
  %(prog)s rule.yml --strict

  # JSON output
  %(prog)s --directory rules/ --json
        """
    )

    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument('rule_file', nargs='?', type=Path,
                            help='Single Sigma rule file to validate')
    input_group.add_argument('--directory', '-d', type=Path,
                            help='Directory containing Sigma rules')

    parser.add_argument('--strict', '-s', action='store_true',
                       help='Treat warnings as errors')
    parser.add_argument('--report', '-r', type=Path,
                       help='Generate validation report (markdown format)')
    parser.add_argument('--json', action='store_true',
                       help='Output results as JSON')

    args = parser.parse_args()

    validator = SigmaValidator(strict=args.strict)

    # Validate rule(s)
    if args.rule_file:
        result = validator.validate_file(args.rule_file)

        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            status = "✓ Valid" if result['valid'] else "✗ Invalid"
            print(f"\n{status}: {args.rule_file}\n")

            if result['errors']:
                print("Errors:")
                for error in result['errors']:
                    print(f"  - {error}")

            if result['warnings']:
                print("\nWarnings:")
                for warning in result['warnings']:
                    print(f"  - {warning}")

        return 0 if result['valid'] and (not args.strict or not result['warnings']) else 1

    elif args.directory:
        results = validate_directory(args.directory, validator)

        # Generate report
        if args.report or not args.json:
            report = generate_report(results, args.report)
            if not args.report:
                print("\n" + report)

        if args.json:
            print(json.dumps(results, indent=2, default=str))

        if not results:
            return 1

        # Exit with error if any rules are invalid
        has_errors = any(not r['valid'] for r in results)
        has_warnings = any(r.get('warnings') for r in results)

        return 1 if has_errors or (args.strict and has_warnings) else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
