#!/usr/bin/env python3
"""
Hadolint scanner with multiple Dockerfile support and comprehensive reporting.

This script scans multiple Dockerfiles using Hadolint and generates reports
in various formats (JSON, HTML, Markdown) with severity categorization.
"""

import argparse
import html as html_lib
import json
import subprocess
import sys
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime


def find_dockerfiles(directory: Path) -> List[Path]:
    """Find all Dockerfile* files in directory recursively."""
    dockerfiles = []
    for pattern in ["Dockerfile", "Dockerfile.*", "*.dockerfile"]:
        dockerfiles.extend(directory.rglob(pattern))
    return sorted(set(dockerfiles))


def run_hadolint(dockerfile: Path, format_type: str = "json") -> Dict[str, Any]:
    """Run hadolint on a single Dockerfile and return results."""
    try:
        result = subprocess.run(
            ["hadolint", "-f", format_type, str(dockerfile)],
            capture_output=True,
            text=True,
            check=False
        )

        # hadolint exits 0 (clean) or 1 (findings); anything else, or stderr without
        # output, means the Dockerfile was not analysed
        if result.returncode not in (0, 1) or (result.stderr and not result.stdout):
            return {
                "dockerfile": str(dockerfile),
                "findings": [],
                "exit_code": result.returncode,
                "error": result.stderr.strip() or f"hadolint exited {result.returncode}",
            }

        if format_type == "json":
            findings = json.loads(result.stdout) if result.stdout else []
            return {
                "dockerfile": str(dockerfile),
                "findings": findings,
                "exit_code": result.returncode,
                "error": result.stderr if result.stderr else None
            }
        else:
            return {
                "dockerfile": str(dockerfile),
                "output": result.stdout,
                "exit_code": result.returncode,
                "error": result.stderr if result.stderr else None
            }
    except FileNotFoundError:
        return {
            "dockerfile": str(dockerfile),
            "error": "hadolint not found. Install: brew install hadolint",
            "exit_code": 127
        }
    except json.JSONDecodeError as e:
        return {
            "dockerfile": str(dockerfile),
            "error": f"Failed to parse hadolint output: {e}",
            "exit_code": 1
        }


def categorize_findings(scan_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Categorize findings by severity."""
    summary = {
        "total_dockerfiles": len(scan_results),
        "total_findings": 0,
        "by_severity": {"error": 0, "warning": 0, "info": 0, "style": 0},
        "by_rule": {},
        "dockerfiles_with_issues": 0,
        "scan_errors": [r["dockerfile"] for r in scan_results if r.get("error")]
    }

    for result in scan_results:
        findings = result.get("findings", [])
        if findings:
            summary["dockerfiles_with_issues"] += 1

        for finding in findings:
            summary["total_findings"] += 1
            level = finding.get("level", "unknown")
            summary["by_severity"][level] = summary["by_severity"].get(level, 0) + 1

            code = finding.get("code", "unknown")
            if code not in summary["by_rule"]:
                summary["by_rule"][code] = {
                    "count": 0,
                    "message": finding.get("message", "")
                }
            summary["by_rule"][code]["count"] += 1

    return summary


def generate_markdown_report(scan_results: List[Dict[str, Any]], summary: Dict[str, Any]) -> str:
    """Generate a Markdown report."""
    report = ["# Hadolint Security Scan Report\n"]
    report.append(f"**Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # Summary
    report.append("## Summary\n")
    report.append(f"- **Total Dockerfiles Scanned**: {summary['total_dockerfiles']}")
    report.append(f"- **Dockerfiles with Issues**: {summary['dockerfiles_with_issues']}")
    report.append(f"- **Total Findings**: {summary['total_findings']}\n")

    # Severity breakdown
    report.append("### Findings by Severity\n")
    report.append("| Severity | Count |")
    report.append("|----------|-------|")
    for severity in ["error", "warning", "info", "style"]:
        count = summary["by_severity"].get(severity, 0)
        report.append(f"| {severity.upper()} | {count} |")
    report.append("")

    # Top issues
    if summary["by_rule"]:
        report.append("### Top Issues by Rule\n")
        report.append("| Rule | Count | Description |")
        report.append("|------|-------|-------------|")
        sorted_rules = sorted(
            summary["by_rule"].items(),
            key=lambda x: x[1]["count"],
            reverse=True
        )[:10]
        for rule, data in sorted_rules:
            report.append(f"| {rule} | {data['count']} | {data['message'][:80]} |")
        report.append("")

    # Detailed findings
    report.append("## Detailed Findings\n")
    for result in scan_results:
        dockerfile = result["dockerfile"]
        findings = result.get("findings", [])

        if findings:
            report.append(f"### {dockerfile}\n")
            report.append("| Line | Level | Rule | Message |")
            report.append("|------|-------|------|---------|")
            for finding in findings:
                line = finding.get("line", "-")
                level = finding.get("level", "unknown")
                code = finding.get("code", "-")
                message = finding.get("message", "")[:100].replace("|", "\\|")
                report.append(f"| {line} | {level} | {code} | {message} |")
            report.append("")
        else:
            report.append(f"### {dockerfile}\n")
            report.append("✅ No issues found\n")

    return "\n".join(report)


def generate_html_report(scan_results: List[Dict[str, Any]], summary: Dict[str, Any]) -> str:
    """Generate an HTML report."""
    html = """<!DOCTYPE html>
<html>
<head>
    <title>Hadolint Security Scan Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; }
        h1 { color: #333; border-bottom: 2px solid #007bff; padding-bottom: 10px; }
        h2 { color: #555; margin-top: 30px; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }
        .stat-box { background: #f8f9fa; padding: 15px; border-left: 4px solid #007bff; }
        .stat-box h3 { margin: 0 0 10px 0; font-size: 14px; color: #666; }
        .stat-box .value { font-size: 24px; font-weight: bold; color: #007bff; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #007bff; color: white; }
        tr:hover { background-color: #f5f5f5; }
        .error { color: #dc3545; font-weight: bold; }
        .warning { color: #ffc107; font-weight: bold; }
        .info { color: #17a2b8; }
        .style { color: #6c757d; }
        .dockerfile-section { margin: 30px 0; padding: 20px; border: 1px solid #ddd; border-radius: 5px; }
        .no-issues { color: #28a745; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Hadolint Security Scan Report</h1>
        <p><strong>Generated:</strong> """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>

        <div class="summary">
            <div class="stat-box">
                <h3>Total Dockerfiles</h3>
                <div class="value">""" + str(summary['total_dockerfiles']) + """</div>
            </div>
            <div class="stat-box">
                <h3>Dockerfiles with Issues</h3>
                <div class="value">""" + str(summary['dockerfiles_with_issues']) + """</div>
            </div>
            <div class="stat-box">
                <h3>Total Findings</h3>
                <div class="value">""" + str(summary['total_findings']) + """</div>
            </div>
        </div>

        <h2>Findings by Severity</h2>
        <table>
            <tr><th>Severity</th><th>Count</th></tr>
"""

    for severity in ["error", "warning", "info", "style"]:
        count = summary["by_severity"].get(severity, 0)
        html += f'            <tr><td class="{severity}">{severity.upper()}</td><td>{count}</td></tr>\n'

    html += """        </table>

        <h2>Detailed Findings</h2>
"""

    esc = lambda v: html_lib.escape(str(v), quote=True)
    for result in scan_results:
        dockerfile = result["dockerfile"]
        findings = result.get("findings", [])

        html += f'        <div class="dockerfile-section">\n'
        html += f'            <h3>{esc(dockerfile)}</h3>\n'
        if result.get("error"):
            html += f'            <p class="error">Scan error: {esc(result["error"])}</p>\n'

        if findings:
            html += """            <table>
                <tr><th>Line</th><th>Level</th><th>Rule</th><th>Message</th></tr>
"""
            for finding in findings:
                line = finding.get("line", "-")
                level = finding.get("level", "unknown")
                code = finding.get("code", "-")
                message = finding.get("message", "")
                css = level if level in ("error", "warning", "info", "style") else ""
                html += (f'                <tr><td>{esc(line)}</td><td class="{css}">{esc(level)}</td>'
                         f'<td>{esc(code)}</td><td>{esc(message)}</td></tr>\n')
            html += "            </table>\n"
        else:
            html += '            <p class="no-issues">✅ No issues found</p>\n'

        html += "        </div>\n"

    html += """    </div>
</body>
</html>"""

    return html


def main():
    parser = argparse.ArgumentParser(
        description="Scan Dockerfiles with Hadolint and generate comprehensive reports"
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        default=Path("."),
        help="Directory to scan for Dockerfiles (default: current directory)"
    )
    parser.add_argument(
        "--dockerfile",
        type=Path,
        help="Specific Dockerfile to scan (overrides --input-dir)"
    )
    parser.add_argument(
        "--format",
        choices=["json", "markdown", "html"],
        default="markdown",
        help="Output format (default: markdown)"
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output file path (default: stdout)"
    )
    parser.add_argument(
        "--severity-threshold",
        choices=["error", "warning", "info", "style"],
        default="info",
        help="Minimum severity to report (default: info)"
    )

    args = parser.parse_args()

    # Find Dockerfiles
    if args.dockerfile:
        dockerfiles = [args.dockerfile] if args.dockerfile.exists() else []
    else:
        dockerfiles = find_dockerfiles(args.input_dir)

    if not dockerfiles:
        print("❌ No Dockerfiles found", file=sys.stderr)
        return 1

    print(f"🔍 Scanning {len(dockerfiles)} Dockerfile(s)...", file=sys.stderr)

    # Scan all Dockerfiles
    scan_results = []
    for dockerfile in dockerfiles:
        print(f"  Scanning {dockerfile}...", file=sys.stderr)
        result = run_hadolint(dockerfile, format_type="json")
        scan_results.append(result)

    # Generate summary
    summary = categorize_findings(scan_results)

    # Generate report
    if args.format == "json":
        output = json.dumps({
            "summary": summary,
            "results": scan_results
        }, indent=2)
    elif args.format == "markdown":
        output = generate_markdown_report(scan_results, summary)
    elif args.format == "html":
        output = generate_html_report(scan_results, summary)

    # Write output
    if args.output:
        args.output.write_text(output)
        print(f"✅ Report saved to {args.output}", file=sys.stderr)
    else:
        print(output)

    if summary["scan_errors"]:
        for path in summary["scan_errors"]:
            print(f"❌ hadolint could not analyse {path}", file=sys.stderr)
        return 2

    # Exit with non-zero if findings at or above the threshold
    severity_levels = {"error": 3, "warning": 2, "info": 1, "style": 0}
    threshold = severity_levels[args.severity_threshold]

    for severity, count in summary["by_severity"].items():
        if count > 0 and severity_levels.get(severity, 0) >= threshold:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
