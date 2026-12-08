#!/usr/bin/env python3
"""
Velociraptor Artifact Validator - Validate custom artifact YAML syntax.

This script validates Velociraptor artifact definitions for syntax errors,
required fields, and best practices compliance.
"""

import argparse
import sys
import yaml
import re
from pathlib import Path
from typing import Dict, List, Tuple

# Required fields for artifacts
REQUIRED_FIELDS = ["name", "description", "sources"]
OPTIONAL_FIELDS = ["author", "type", "parameters", "precondition", "reports", "references", "tools"]

# Valid artifact types
VALID_TYPES = ["CLIENT", "SERVER", "CLIENT_EVENT", "SERVER_EVENT"]

# Valid parameter types
VALID_PARAM_TYPES = [
    "string", "int", "int64", "float", "bool", "regex", "regex_array", "choices", "multichoice",
    "csv", "json", "json_array", "timestamp", "hidden", "upload", "upload_file", "yara",
    "artifactset", "server_metadata", "redacted", "starlark",
]


class ValidationError(Exception):
    """Custom exception for validation errors."""
    pass


def validate_artifact_name(name: str) -> List[str]:
    """Validate artifact name follows convention."""
    warnings = []

    # Check format: Category.Subcategory.Name
    if not re.match(r'^[A-Z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+){1,4}$', name):
        warnings.append(
            "Artifact name should follow convention: Category.Subcategory.Name "
            "(e.g., Windows.System.Pslist or Custom.IR.SuspiciousFiles)"
        )

    # Check for Custom prefix if not built-in
    if not name.startswith(('Windows.', 'Linux.', 'MacOS.', 'Generic.', 'Server.')):
        if not name.startswith('Custom.'):
            warnings.append(
                "Custom artifacts should use 'Custom.' prefix "
                "(e.g., Custom.IR.MyArtifact)"
            )

    return warnings


def validate_description(description: str) -> List[str]:
    """Validate artifact description quality."""
    warnings = []

    if not isinstance(description, str):
        return ["Description should be a string"]
    if len(description) < 50:
        warnings.append("Description is too short. Provide detailed explanation of functionality.")

    if not any(keyword in description.lower() for keyword in ["collect", "detect", "hunt", "analyze", "monitor"]):
        warnings.append("Description should clearly state what the artifact does (collect/detect/hunt/etc.)")

    return warnings


def validate_parameters(parameters: List[Dict]) -> List[str]:
    """Validate artifact parameters."""
    warnings = []

    for i, param in enumerate(parameters):
        param_name = param.get("name", f"Parameter {i+1}")

        # Check required parameter fields
        if "name" not in param:
            warnings.append(f"Parameter {i+1}: Missing 'name' field")
            continue

        if "type" not in param:
            warnings.append(f"Parameter '{param_name}': Missing 'type' field")
        elif param["type"] not in VALID_PARAM_TYPES:
            warnings.append(
                f"Parameter '{param_name}': Invalid type '{param['type']}'. "
                f"Valid types: {', '.join(VALID_PARAM_TYPES)}"
            )

        if "description" not in param:
            warnings.append(f"Parameter '{param_name}': Missing 'description' field")

        # Check for default value
        if "default" not in param:
            warnings.append(f"Parameter '{param_name}': Consider providing a 'default' value")

        # Validate choices parameter
        if param.get("type") == "choices" and "choices" not in param:
            warnings.append(f"Parameter '{param_name}': 'choices' type requires 'choices' field")

    return warnings


def validate_vql_query(query: str, source_name: str) -> List[str]:
    """Basic VQL query validation."""
    warnings = []

    # Check for empty query
    if not query or not query.strip():
        warnings.append(f"Source '{source_name}': Query is empty")
        return warnings

    # Check for SELECT statement
    if "SELECT" not in query.upper():
        warnings.append(f"Source '{source_name}': Query should contain SELECT statement")

    # Check for FROM clause
    if "FROM" not in query.upper():
        warnings.append(f"Source '{source_name}': Query should contain FROM clause")

    # Warn about hardcoded paths
    if re.search(r'C:\\\\Users\\\\[^*]', query):
        warnings.append(
            f"Source '{source_name}': Consider using wildcards for user paths "
            "(e.g., C:/Users/*/... instead of C:/Users/specific_user/...)"
        )

    # Check for proper parameter usage
    param_refs = re.findall(r'\{([^}]+)\}', query)
    if param_refs:
        warnings.append(
            f"Source '{source_name}': Query contains {{param}} references. "
            "Ensure these match defined parameters"
        )

    return warnings


def validate_sources(sources: List[Dict]) -> List[str]:
    """Validate artifact sources."""
    warnings = []

    if not sources:
        warnings.append("Artifact must have at least one source")
        return warnings

    for i, source in enumerate(sources):
        source_name = source.get("name", f"Source {i+1}")

        # Check for query field
        if "query" not in source:
            warnings.append(f"Source '{source_name}': Missing 'query' field")
            continue

        # Validate query
        warnings.extend(validate_vql_query(source["query"], source_name))

        # Check for name field (best practice)
        if "name" not in source and len(sources) > 1:
            warnings.append(f"Source {i+1}: Multiple sources should have 'name' field")

    return warnings


def validate_artifact(artifact: Dict) -> Tuple[List[str], List[str]]:
    """
    Validate artifact structure and content.
    Returns: (errors, warnings)
    """
    errors = []
    warnings = []

    # Check required fields
    for field in REQUIRED_FIELDS:
        if field not in artifact:
            errors.append(f"Missing required field: '{field}'")

    if errors:
        return errors, warnings

    # Validate name
    warnings.extend(validate_artifact_name(artifact["name"]))

    # Validate description
    warnings.extend(validate_description(artifact["description"]))

    # Validate type if present
    if "type" in artifact:
        if artifact["type"] not in VALID_TYPES:
            warnings.append(
                f"Invalid type: '{artifact['type']}'. "
                f"Valid types: {', '.join(VALID_TYPES)}"
            )

    # Validate parameters if present
    if "parameters" in artifact:
        if not isinstance(artifact["parameters"], list):
            errors.append("'parameters' must be a list")
        else:
            warnings.extend(validate_parameters(artifact["parameters"]))

    # Validate sources
    if not isinstance(artifact["sources"], list):
        errors.append("'sources' must be a list")
    else:
        warnings.extend(validate_sources(artifact["sources"]))

    # Check for author field (best practice)
    if "author" not in artifact:
        warnings.append("Consider adding 'author' field for attribution")

    # Check for references (best practice)
    if "references" not in artifact:
        warnings.append("Consider adding 'references' field with documentation links")

    return errors, warnings


def main():
    parser = argparse.ArgumentParser(
        description="Validate Velociraptor artifact YAML files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Validate single artifact
  %(prog)s artifact.yaml

  # Validate multiple artifacts
  %(prog)s artifact1.yaml artifact2.yaml

  # Validate all artifacts in directory
  %(prog)s artifacts/*.yaml

  # Strict mode (warnings become errors)
  %(prog)s --strict artifact.yaml
        """
    )

    parser.add_argument("files", nargs="+", type=Path, help="Artifact YAML file(s)")
    parser.add_argument("--strict", action="store_true",
                       help="Treat warnings as errors")
    parser.add_argument("--verbose", "-v", action="store_true",
                       help="Verbose output")

    args = parser.parse_args()

    total_errors = 0
    total_warnings = 0
    failed_files = []

    for file_path in args.files:
        if not file_path.exists():
            print(f"❌ File not found: {file_path}", file=sys.stderr)
            failed_files.append(str(file_path))
            continue

        if args.verbose:
            print(f"\nValidating: {file_path}")
            print("=" * 60)

        try:
            # Load YAML
            with open(file_path, 'r') as f:
                artifact = yaml.safe_load(f)

            if not isinstance(artifact, dict):
                print(f"❌ {file_path}: Invalid YAML structure (must be a dictionary)")
                failed_files.append(str(file_path))
                total_errors += 1
                continue

            # Validate artifact
            errors, warnings = validate_artifact(artifact)

            # Report results
            if errors:
                print(f"\n❌ {file_path}: FAILED")
                print("\nErrors:")
                for error in errors:
                    print(f"  • {error}")
                total_errors += len(errors)
                failed_files.append(str(file_path))
            elif warnings and args.strict:
                print(f"\n⚠️  {file_path}: FAILED (strict mode)")
                print("\nWarnings (treated as errors):")
                for warning in warnings:
                    print(f"  • {warning}")
                total_errors += len(warnings)
                failed_files.append(str(file_path))
            elif warnings:
                print(f"\n✓ {file_path}: PASSED (with warnings)")
                print("\nWarnings:")
                for warning in warnings:
                    print(f"  • {warning}")
                total_warnings += len(warnings)
            else:
                print(f"\n✅ {file_path}: PASSED")

        except yaml.YAMLError as e:
            print(f"\n❌ {file_path}: YAML parsing error")
            print(f"  {e}")
            failed_files.append(str(file_path))
            total_errors += 1
        except Exception as e:
            print(f"\n❌ {file_path}: Unexpected error")
            print(f"  {e}")
            failed_files.append(str(file_path))
            total_errors += 1

    # Summary
    print("\n" + "=" * 60)
    print("Validation Summary:")
    print(f"  Total files: {len(args.files)}")
    print(f"  Passed: {len(args.files) - len(failed_files)}")
    print(f"  Failed: {len(failed_files)}")
    print(f"  Total errors: {total_errors}")
    print(f"  Total warnings: {total_warnings}")

    if failed_files:
        print("\nFailed files:")
        for file_path in failed_files:
            print(f"  • {file_path}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
