#!/usr/bin/env python3
"""
scan_and_report.py - Gitleaks scanning with severity, CWE mapping and reports.

Secrets are never written to reports: Gitleaks runs with --redact, and the
Secret/Match fields of any input are masked again before reporting.
Commit author names and e-mail addresses (personal data) are omitted unless
--include-author is given.

Exit codes: 0 = no leaks, 1 = leaks found, 2 = Gitleaks or input error
"""

import argparse
import csv
import json
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

LEAKS_EXIT_CODE = 2  # passed to gitleaks so "leaks found" differs from "error" (1)
REDACTED = "REDACTED"
PII_FIELDS = ("Author", "Email")

CWE_MAPPINGS = {
    "api-key": "CWE-798",
    "password": "CWE-259",
    "token": "CWE-798",
    "private-key": "CWE-321",
    "credentials": "CWE-798",
    "secret": "CWE-798",
}


def run_gitleaks_scan(source: Path, config: Optional[Path] = None,
                      baseline: Optional[Path] = None, no_git: bool = False) -> List[Dict]:
    """Run a redacted gitleaks scan; exit the program on scanner errors."""
    mode = "dir" if no_git or not (source / ".git").exists() else "git"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        cmd = ["gitleaks", mode, str(source), "--redact", "--no-banner",
               "--report-format", "json", "--report-path", str(report),
               "--exit-code", str(LEAKS_EXIT_CODE)]
        if config:
            cmd += ["--config", str(config)]
        if baseline:
            cmd += ["--baseline-path", str(baseline)]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            print("Error: gitleaks is not installed", file=sys.stderr)
            sys.exit(2)
        if result.returncode not in (0, LEAKS_EXIT_CODE):
            print(result.stderr.strip()[-2000:], file=sys.stderr)
            print(f"Error: gitleaks exited {result.returncode}", file=sys.stderr)
            sys.exit(2)
        try:
            findings = json.loads(report.read_text() or "[]")
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error: could not read gitleaks report: {e}", file=sys.stderr)
            sys.exit(2)
    return findings if isinstance(findings, list) else []


def sanitize(findings: List[Dict], include_author: bool) -> List[Dict]:
    """Mask secrets (and optionally PII) regardless of how the input was produced."""
    clean = []
    for finding in findings:
        item = dict(finding)
        for field in ("Secret", "Match"):
            if item.get(field):
                item[field] = REDACTED
        if not include_author:
            for field in PII_FIELDS:
                item.pop(field, None)
        clean.append(item)
    return clean


def classify_severity(rule_id: str, description: str) -> str:
    """Heuristic severity from the rule name; review before acting on it."""
    text = f"{rule_id} {description}".lower()
    if "private" in text:
        return "CRITICAL"
    if any(k in text for k in ("key", "token", "password", "secret", "credential")):
        return "HIGH"
    if any(k in text for k in ("api", "auth", "session")):
        return "MEDIUM"
    return "LOW"


def get_cwe_mapping(rule_id: str, tags: List[str]) -> str:
    for tag in tags or []:
        if tag.lower() in CWE_MAPPINGS:
            return CWE_MAPPINGS[tag.lower()]
    rule_lower = rule_id.lower()
    for keyword, cwe in CWE_MAPPINGS.items():
        if keyword in rule_lower:
            return cwe
    return "CWE-798"


def csv_safe(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def generate_markdown_report(findings: List[Dict], output_path: Path):
    lines = ["# Gitleaks Secret Detection Report", "",
             f"**Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "",
             f"**Total Findings**: {len(findings)}", ""]
    if not findings:
        lines.append("No secrets detected.")
        output_path.write_text("\n".join(lines) + "\n")
        return

    by_severity: Dict[str, int] = {}
    for f in findings:
        sev = classify_severity(f.get("RuleID", ""), f.get("Description", ""))
        by_severity[sev] = by_severity.get(sev, 0) + 1
    lines += ["## Summary by Severity", ""]
    lines += [f"- **{s}**: {by_severity[s]}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if s in by_severity]
    lines += ["", "## Findings", ""]

    for idx, f in enumerate(findings, 1):
        rule_id = f.get("RuleID", "unknown")
        lines += [f"### {idx}. {f.get('Description', rule_id)}", "",
                  f"- **Severity**: {classify_severity(rule_id, f.get('Description', ''))}",
                  f"- **CWE**: {get_cwe_mapping(rule_id, f.get('Tags', []))}",
                  f"- **Rule**: {rule_id}",
                  f"- **File**: `{f.get('File', '')}:{f.get('StartLine', '')}`"]
        if f.get("Commit"):
            lines.append(f"- **Commit**: `{f['Commit']}`")
        if f.get("Fingerprint"):
            lines.append(f"- **Fingerprint**: `{f['Fingerprint']}` (use in .gitleaksignore for accepted false positives)")
        lines += ["", "**Remediation**: rotate the credential first, then remove it from code and history "
                  "(git filter-repo), and load it from a secret manager.", "", "---", ""]
    output_path.write_text("\n".join(lines) + "\n")


def generate_csv_report(findings: List[Dict], output_path: Path, include_author: bool):
    header = ["Severity", "CWE", "Rule ID", "Description", "File", "Line", "Commit", "Date", "Fingerprint"]
    if include_author:
        header += ["Author", "Email"]
    with open(output_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        for item in findings:
            rule_id = item.get("RuleID", "")
            row = [classify_severity(rule_id, item.get("Description", "")),
                   get_cwe_mapping(rule_id, item.get("Tags", [])), rule_id, item.get("Description", ""),
                   item.get("File", ""), item.get("StartLine", ""), item.get("Commit", ""),
                   item.get("Date", ""), item.get("Fingerprint", "")]
            if include_author:
                row += [item.get("Author", ""), item.get("Email", "")]
            writer.writerow([csv_safe(v) for v in row])


def generate_json_report(findings: List[Dict], output_path: Path):
    enhanced = []
    for item in findings:
        rule_id = item.get("RuleID", "")
        enhanced.append({**item,
                         "Severity": classify_severity(rule_id, item.get("Description", "")),
                         "CWE": get_cwe_mapping(rule_id, item.get("Tags", []))})
    output_path.write_text(json.dumps(enhanced, indent=2) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Gitleaks with redacted, enhanced reporting")
    parser.add_argument("--source", type=Path, default=Path.cwd(), help="Repository or directory to scan")
    parser.add_argument("--no-git", action="store_true", help="Scan files only (gitleaks dir), not git history")
    parser.add_argument("--config", type=Path, help="Gitleaks configuration file")
    parser.add_argument("--baseline", type=Path, help="Gitleaks JSON report of accepted findings")
    parser.add_argument("--format", choices=["json", "markdown", "csv"], default="markdown")
    parser.add_argument("--output", type=Path, required=True, help="Report file path")
    parser.add_argument("--input", type=Path, help="Use an existing Gitleaks JSON report instead of scanning")
    parser.add_argument("--include-author", action="store_true",
                        help="Include commit author name and e-mail (personal data) in reports")
    args = parser.parse_args()

    if args.input:
        try:
            raw = json.loads(args.input.read_text())
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error: cannot read {args.input}: {e}", file=sys.stderr)
            return 2
        if not isinstance(raw, list):
            print(f"Error: {args.input} is not a Gitleaks JSON report (expected a list)", file=sys.stderr)
            return 2
    else:
        print(f"Scanning {args.source} (redacted)...")
        raw = run_gitleaks_scan(args.source, args.config, args.baseline, args.no_git)

    findings = sanitize(raw, args.include_author)
    if args.format == "markdown":
        generate_markdown_report(findings, args.output)
    elif args.format == "csv":
        generate_csv_report(findings, args.output, args.include_author)
    else:
        generate_json_report(findings, args.output)

    print(f"Report saved to {args.output} ({len(findings)} finding(s), secrets redacted)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
