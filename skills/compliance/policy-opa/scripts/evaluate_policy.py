#!/usr/bin/env python3
"""
Evaluate OPA policies against configuration files.

This script evaluates Open Policy Agent (OPA) policies against input configuration
files and provides formatted output for CI/CD integration and compliance reporting.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Any


def run_opa_eval(policy_dir: Path, input_file: Path, query: str = "data") -> Dict[str, Any]:
    """
    Run OPA evaluation against input file.

    Args:
        policy_dir: Directory containing OPA policies
        input_file: Input configuration file to evaluate
        query: OPA query to execute (default: "data")

    Returns:
        Dictionary containing evaluation results
    """
    cmd = [
        "opa", "eval",
        "--data", str(policy_dir),
        "--input", str(input_file),
        "--format", "json",
        query
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True
        )
        return json.loads(result.stdout)
    except subprocess.CalledProcessError as e:
        print(f"Error running OPA on {input_file}: {e.stderr}", file=sys.stderr)
        sys.exit(2)
    except json.JSONDecodeError as e:
        print(f"Error parsing OPA output: {e}", file=sys.stderr)
        sys.exit(2)


VIOLATION_RULES = ("deny", "violation", "violations", "errors")


def _collect(value: Any, violations: List[Any]) -> None:
    """Walk the result tree; rules live under package paths (e.g. data.k8s.admission.deny)."""
    if isinstance(value, dict):
        for key, val in value.items():
            if key in VIOLATION_RULES or key.startswith("deny_") or key.startswith("violation_"):
                if isinstance(val, list):
                    violations.extend(val)
                elif isinstance(val, dict) and val:
                    # partial-set rules with object keys, e.g. deny[msg] = true
                    violations.extend(val.keys() if all(v is True for v in val.values()) else [val])
                elif isinstance(val, str):
                    violations.append(val)
            else:
                _collect(val, violations)
    elif isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        # querying a rule directly (e.g. --query data.pkg.deny) yields the set itself
        violations.extend(value)


def extract_violations(opa_result: Dict[str, Any]) -> List[Any]:
    """Extract deny/violation rule results from an `opa eval --format json` result."""
    violations: List[Any] = []
    for result in opa_result.get("result") or []:
        for expr in result.get("expressions", []):
            _collect(expr.get("value"), violations)
    return violations


def format_output(violations: List[Dict[str, Any]], format_type: str) -> str:
    """
    Format violations for output.

    Args:
        violations: List of violations
        format_type: Output format (json, text, or pretty)

    Returns:
        Formatted output string
    """
    if format_type == "json":
        return json.dumps(violations, indent=2)

    elif format_type == "pretty":
        if not violations:
            return "✓ No policy violations detected"

        output = [f"✗ Found {len(violations)} policy violation(s):\n"]
        for i, violation in enumerate(violations, 1):
            if isinstance(violation, str):
                output.append(f"{i}. {violation}")
            elif isinstance(violation, dict):
                msg = violation.get("msg", violation.get("message", str(violation)))
                output.append(f"{i}. {msg}")
        return "\n".join(output)

    else:  # text format
        if not violations:
            return "No violations"

        output = []
        for violation in violations:
            if isinstance(violation, str):
                output.append(violation)
            elif isinstance(violation, dict):
                msg = violation.get("msg", violation.get("message", str(violation)))
                output.append(msg)
        return "\n".join(output)


def evaluate_directory(policy_dir: Path, input_dir: Path, recursive: bool = False,
                       query: str = "data") -> Dict[str, List[Any]]:
    """
    Evaluate all files in a directory against policies.

    Args:
        policy_dir: Directory containing OPA policies
        input_dir: Directory containing input files
        recursive: Whether to search recursively

    Returns:
        Dictionary mapping file paths to violations
    """
    results = {}

    pattern = "**/*" if recursive else "*"
    for input_file in input_dir.glob(pattern):
        if input_file.is_file() and input_file.suffix in [".json", ".yaml", ".yml"]:
            # run_opa_eval exits the program on OPA errors: an unevaluated file is not a pass
            opa_result = run_opa_eval(policy_dir, input_file, query)
            violations = extract_violations(opa_result)
            if violations:
                results[str(input_file)] = violations

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate OPA policies against configuration files"
    )
    parser.add_argument(
        "--policy",
        type=Path,
        required=True,
        help="Directory containing OPA policy files"
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Input file or directory to evaluate"
    )
    parser.add_argument(
        "--format",
        choices=["json", "text", "pretty"],
        default="pretty",
        help="Output format (default: pretty)"
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Recursively evaluate files in input directory"
    )
    parser.add_argument(
        "--query",
        default="data",
        help="OPA query to execute (default: data)"
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output file (default: stdout)"
    )

    args = parser.parse_args()

    # Validate inputs
    if not args.policy.exists():
        print(f"Error: Policy directory not found: {args.policy}", file=sys.stderr)
        return 1

    if not args.input.exists():
        print(f"Error: Input not found: {args.input}", file=sys.stderr)
        return 1

    # Check if OPA is installed
    try:
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("Error: OPA is not installed. Install from: https://www.openpolicyagent.org/docs/latest/#running-opa", file=sys.stderr)
        return 2

    # Evaluate policies
    if args.input.is_dir():
        results = evaluate_directory(args.policy, args.input, args.recursive, args.query)

        if args.format == "json":
            output = json.dumps(results, indent=2)
        else:
            output_lines = []
            for file_path, violations in results.items():
                output_lines.append(f"\n{file_path}:")
                output_lines.append(format_output(violations, args.format))
            output = "\n".join(output_lines) if output_lines else "✓ No policy violations detected"

        exit_code = 1 if results else 0
    else:
        opa_result = run_opa_eval(args.policy, args.input, args.query)
        violations = extract_violations(opa_result)
        output = format_output(violations, args.format)
        exit_code = 1 if violations else 0

    # Write output
    if args.output:
        args.output.write_text(output)
        print(f"Results written to: {args.output}")
    else:
        print(output)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
