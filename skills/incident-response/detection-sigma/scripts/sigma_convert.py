#!/usr/bin/env python3
"""
Convert Sigma rules to SIEM queries with pySigma.

Backends and processing pipelines are discovered from installed pySigma
plugins (the same mechanism sigma-cli uses), e.g.:

    pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch

Field names differ per log source and SIEM: pass a pipeline (for example
splunk_windows or ecs_windows) so rule fields are mapped correctly.

Exit codes: 0 = all rules converted, 1 = some rules failed, 2 = usage error
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

try:
    from sigma.collection import SigmaCollection
    from sigma.plugins import InstalledSigmaPlugins
except ImportError:
    print("Error: pySigma not installed. Install with: pip install pysigma pysigma-backend-splunk",
          file=sys.stderr)
    sys.exit(2)


class SigmaConverter:
    """Convert Sigma rules with an installed backend and optional pipelines."""

    def __init__(self, backend_name: str, pipelines: Optional[List[str]] = None, debug: bool = False):
        self.plugins = InstalledSigmaPlugins.autodiscover()
        self.backend_name = backend_name.lower()
        self.debug = debug
        if self.backend_name not in self.plugins.backends:
            installed = ", ".join(sorted(self.plugins.backends)) or "none"
            raise ValueError(f"Backend '{backend_name}' not installed. Installed backends: {installed}")
        pipeline = None
        if pipelines:
            unknown = [p for p in pipelines if p not in self.plugins.pipelines]
            if unknown:
                available = ", ".join(sorted(self.plugins.pipelines)) or "none"
                raise ValueError(f"Unknown pipeline(s): {', '.join(unknown)}. Installed pipelines: {available}")
            pipeline = self.plugins.get_pipeline_resolver().resolve(pipelines)
        backend_class = self.plugins.backends[self.backend_name]
        self.backend = backend_class(processing_pipeline=pipeline) if pipeline else backend_class()

    def convert_file(self, rule_path: Path) -> Dict:
        try:
            collection = SigmaCollection.from_yaml(rule_path.read_text())
            queries = self.backend.convert(collection)
            rule = collection.rules[0] if collection.rules else None
            return {
                "success": True,
                "rule_id": str(rule.id) if rule else None,
                "title": rule.title if rule else rule_path.name,
                "query": "\n".join(str(q) for q in queries),
                "backend": self.backend_name,
                "source_file": str(rule_path),
            }
        except Exception as e:  # pySigma raises many error types; report them per rule
            if self.debug:
                import traceback
                traceback.print_exc()
            return {"success": False, "error": str(e), "source_file": str(rule_path)}

    def convert_directory(self, directory: Path, output_dir: Optional[Path] = None) -> List[Dict]:
        rule_files = sorted(set(directory.rglob("*.yml")) | set(directory.rglob("*.yaml")))
        if not rule_files:
            print(f"Warning: no Sigma rules found in {directory}", file=sys.stderr)
            return []
        print(f"Found {len(rule_files)} Sigma rule(s) to convert", file=sys.stderr)

        results = []
        for rule_file in rule_files:
            result = self.convert_file(rule_file)
            results.append(result)
            if output_dir and result["success"]:
                # keep the source layout so rules with the same name do not overwrite each other
                out = output_dir / rule_file.relative_to(directory).with_suffix(".txt")
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(result["query"] + "\n")
        return results

    def generate_report(self, results: List[Dict], output_file: Optional[Path] = None) -> str:
        ok = [r for r in results if r.get("success")]
        failed = [r for r in results if not r.get("success")]
        rate = len(ok) / len(results) * 100 if results else 0.0
        lines = ["# Sigma Rule Conversion Report", "", "## Summary", "",
                 f"- **Backend**: {self.backend_name}",
                 f"- **Total Rules**: {len(results)}",
                 f"- **Successful**: {len(ok)}",
                 f"- **Failed**: {len(failed)}",
                 f"- **Success Rate**: {rate:.1f}%", ""]
        if ok:
            lines += ["## Successful Conversions", ""]
            lines += [f"- {r['title']} (`{r['source_file']}`)" for r in ok]
        if failed:
            lines += ["", "## Failed Conversions", ""]
            lines += [f"- `{r['source_file']}`: {r['error']}" for r in failed]
        report = "\n".join(lines) + "\n"
        if output_file:
            output_file.write_text(report)
            print(f"Report written to: {output_file}", file=sys.stderr)
        return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Convert Sigma rules to SIEM queries with installed pySigma backends",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s rule.yml --backend splunk --pipeline splunk_windows
  %(prog)s --directory rules/ --backend lucene --pipeline ecs_windows --output converted/
  %(prog)s --list
""",
    )
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("rule_file", nargs="?", type=Path, help="Single Sigma rule file")
    inputs.add_argument("--directory", "-d", type=Path, help="Directory of Sigma rules")
    parser.add_argument("--backend", "-b", help="Target backend (see --list)")
    parser.add_argument("--pipeline", "-p", action="append",
                        help="Processing pipeline for field mapping (repeatable, see --list)")
    parser.add_argument("--output", "-o", type=Path, help="Directory for converted queries")
    parser.add_argument("--report", "-r", type=Path, help="Write a Markdown conversion report")
    parser.add_argument("--json", action="store_true", help="Print results as JSON")
    parser.add_argument("--list", action="store_true", help="List installed backends and pipelines")
    parser.add_argument("--debug", action="store_true", help="Print tracebacks for failed rules")
    args = parser.parse_args()

    if args.list:
        plugins = InstalledSigmaPlugins.autodiscover()
        print("Backends: " + (", ".join(sorted(plugins.backends)) or "none"))
        print("Pipelines: " + (", ".join(sorted(plugins.pipelines)) or "none"))
        return 0
    if not args.backend or not (args.rule_file or args.directory):
        parser.error("a rule file or --directory, and --backend, are required (or use --list)")

    try:
        converter = SigmaConverter(args.backend, args.pipeline, debug=args.debug)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    if args.rule_file:
        results = [converter.convert_file(args.rule_file)]
        if not args.json:
            r = results[0]
            if r["success"]:
                print(r["query"])
            else:
                print(f"Conversion failed: {r['error']}", file=sys.stderr)
    else:
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
        results = converter.convert_directory(args.directory, args.output)
        if args.report or not args.json:
            report = converter.generate_report(results, args.report)
            if not args.report:
                print(report)

    if args.json:
        print(json.dumps(results, indent=2))
    if not results:
        return 1
    return 1 if any(not r.get("success") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
