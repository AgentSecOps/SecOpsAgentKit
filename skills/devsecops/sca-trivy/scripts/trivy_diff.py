#!/usr/bin/env python3
"""
Compare two Trivy JSON reports and keep only vulnerabilities introduced by the head report.

A vulnerability is identified by (Target, PkgName, VulnerabilityID), so a version bump that keeps
the same CVE is not "new", and one that fixes it is listed as fixed. The output is a Trivy-shaped
JSON report (same schema as the input, filtered), so `trivy convert --format sarif` and the
DefectDojo "Trivy Scan" parser accept it.

Usage:
  trivy_diff.py --base base.json --head head.json --output new-vulns.json
  trivy_diff.py --base base.json --head head.json --severity HIGH,CRITICAL --summary-only

Exit codes: 0 = no new vulnerabilities at the selected severities, 1 = new vulnerabilities,
            2 = input error
"""

import argparse
import json
import sys
from pathlib import Path


def load(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)
    if not isinstance(data, dict) or "Results" not in data and "SchemaVersion" not in data:
        print(f"Error: {path} is not a Trivy JSON report (--format json)", file=sys.stderr)
        sys.exit(2)
    return data


def keys(report):
    return {(r.get("Target"), v.get("PkgName"), v.get("VulnerabilityID"))
            for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []}


def main() -> int:
    ap = argparse.ArgumentParser(description="New vulnerabilities between two Trivy JSON reports",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--base", type=Path, required=True, help="Report of the base branch")
    ap.add_argument("--head", type=Path, required=True, help="Report of the change")
    ap.add_argument("--severity", default="UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
                    help="Comma-separated severities to report (default: all)")
    ap.add_argument("--output", type=Path, help="Write the filtered Trivy JSON report here")
    ap.add_argument("--summary-only", action="store_true", help="Print counts only")
    args = ap.parse_args()

    base, head = load(args.base), load(args.head)
    wanted = {s.strip().upper() for s in args.severity.split(",") if s.strip()}
    before = keys(base)

    new = []
    filtered = {**head, "Results": []}
    for result in head.get("Results") or []:
        vulns = [v for v in result.get("Vulnerabilities") or []
                 if (result.get("Target"), v.get("PkgName"), v.get("VulnerabilityID")) not in before
                 and v.get("Severity", "UNKNOWN") in wanted]
        if vulns:
            filtered["Results"].append({**result, "Vulnerabilities": vulns})
            new += [(result.get("Target"), v) for v in vulns]
    fixed = before - keys(head)

    if args.output:
        args.output.write_text(json.dumps(filtered, indent=2) + "\n", encoding="utf-8")
    print(f"New vulnerabilities ({','.join(sorted(wanted))}): {len(new)} | fixed: {len(fixed)}")
    if not args.summary_only:
        for target, v in sorted(new, key=lambda x: (x[1].get("Severity", ""), x[1].get("PkgName", ""))):
            fix = v.get("FixedVersion") or "no fix"
            print(f"  [{v.get('Severity', 'UNKNOWN'):<8}] {v.get('VulnerabilityID')} {v.get('PkgName')} "
                  f"{v.get('InstalledVersion')} -> {fix}  ({target})")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
