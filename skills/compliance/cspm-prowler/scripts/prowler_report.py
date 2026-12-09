#!/usr/bin/env python3
"""
Summarize Prowler OCSF JSON output and gate on severity.

Reads one or more `*.ocsf.json` files written by `prowler <provider> --output-formats json-ocsf`
and reports failed, non-muted findings by severity, check, account/region and compliance
framework. Optionally fails when findings at or above a severity remain.

Field mapping follows prowler/lib/outputs/ocsf/ocsf.py: status_code (PASS/FAIL/MANUAL),
severity, metadata.event_code (check ID), finding_info.title, resources[].uid/region,
cloud.account.uid, unmapped.compliance, status ("Suppressed" when muted).

Usage:
  prowler_report.py output/*.ocsf.json [--fail-on high] [--framework CIS-6.0] [--format markdown|json]

Exit codes: 0 = no failed findings at/above --fail-on (or no gate), 1 = gate failed, 2 = input error
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational", "unknown"]


def load(paths):
    findings = []
    for path in paths:
        try:
            data = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error: cannot read {path}: {e}", file=sys.stderr)
            sys.exit(2)
        if not isinstance(data, list):
            print(f"Error: {path} is not Prowler OCSF output (expected a JSON array)", file=sys.stderr)
            sys.exit(2)
        findings.extend(data)
    return findings


def is_open_failure(f):
    return f.get("status_code") == "FAIL" and str(f.get("status", "")).lower() != "suppressed"


def severity(f):
    sev = str(f.get("severity", "unknown")).lower()
    return sev if sev in SEVERITY_ORDER else "unknown"


def summarize(findings, framework=None):
    failed = [f for f in findings if is_open_failure(f)]
    by_sev = Counter(severity(f) for f in failed)
    by_check = Counter((f.get("metadata", {}).get("event_code", "?"), severity(f),
                        f.get("finding_info", {}).get("title", "")) for f in failed)
    by_account = Counter((f.get("cloud", {}).get("account", {}).get("uid", "?"),
                          (f.get("resources") or [{}])[0].get("region", "?")) for f in failed)
    by_framework = Counter()
    requirements = defaultdict(set)
    for f in failed:
        for fw, reqs in (f.get("unmapped", {}).get("compliance") or {}).items():
            by_framework[fw] += 1
            if framework and fw.lower() == framework.lower():
                requirements[fw].update(reqs if isinstance(reqs, list) else [reqs])
    return {
        "total_findings": len(findings),
        "passed": sum(1 for f in findings if f.get("status_code") == "PASS"),
        "failed_open": len(failed),
        "muted": sum(1 for f in findings if f.get("status_code") == "FAIL" and not is_open_failure(f)),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_ORDER if by_sev.get(s)},
        "top_checks": [{"check": c, "severity": s, "title": t, "count": n}
                       for (c, s, t), n in sorted(by_check.items(),
                                                  key=lambda kv: (SEVERITY_ORDER.index(kv[0][1]), -kv[1]))[:20]],
        "by_account_region": [{"account": a, "region": r, "count": n} for (a, r), n in by_account.most_common(10)],
        "by_framework": dict(by_framework.most_common()),
        "framework_requirements_failing": {fw: sorted(r) for fw, r in requirements.items()},
    }


def to_markdown(s, framework):
    lines = ["# Prowler findings summary", "",
             f"- Findings: {s['total_findings']} (passed {s['passed']}, open failures {s['failed_open']}, "
             f"muted {s['muted']})", "", "## Open failures by severity", ""]
    lines += [f"- **{k.capitalize()}**: {v}" for k, v in s["by_severity"].items()] or ["- none"]
    lines += ["", "## Top failing checks", "", "| Check | Severity | Count | Title |", "|---|---|---|---|"]
    lines += [f"| `{c['check']}` | {c['severity']} | {c['count']} | {c['title']} |" for c in s["top_checks"]]
    lines += ["", "## Accounts and regions", ""]
    lines += [f"- {a['account']} / {a['region']}: {a['count']}" for a in s["by_account_region"]]
    if s["by_framework"]:
        lines += ["", "## Compliance frameworks touched by failures", ""]
        lines += [f"- {fw}: {n}" for fw, n in list(s["by_framework"].items())[:15]]
    if framework:
        reqs = next(iter(s["framework_requirements_failing"].values()), [])
        lines += ["", f"## {framework} requirements with failures", "", ", ".join(reqs) or "none"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Summarize Prowler OCSF output and gate on severity")
    parser.add_argument("files", nargs="+", help="Prowler *.ocsf.json files")
    parser.add_argument("--fail-on", choices=SEVERITY_ORDER[:5],
                        help="Exit 1 if open failures at or above this severity exist")
    parser.add_argument("--framework", help="List failing requirements for this framework key (e.g. CIS-6.0)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--output", type=Path, help="Write the report to a file")
    args = parser.parse_args()

    summary = summarize(load(args.files), args.framework)
    text = json.dumps(summary, indent=2) + "\n" if args.format == "json" else to_markdown(summary, args.framework)
    if args.output:
        args.output.write_text(text)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(text, end="")

    if args.fail_on:
        blocking = SEVERITY_ORDER[:SEVERITY_ORDER.index(args.fail_on) + 1]
        count = sum(summary["by_severity"].get(s, 0) for s in blocking)
        if count:
            print(f"Gate failed: {count} open finding(s) at or above {args.fail_on}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
