#!/usr/bin/env python3
"""
Summarize kube-bench JSON results and gate on failures.

Input: output of `kube-bench --json` (one or more files, e.g. one per node), shaped as
{"Controls": [{"id", "version", "text", "node_type", "tests": [{"section", "desc",
"results": [{"test_number", "test_desc", "status", "scored", "remediation"}]}]}], "Totals": {...}}
(see check/controls.go and check/check.go in aquasecurity/kube-bench).

Usage:
  kube_bench_report.py node1.json node2.json [--fail-on fail|warn] [--scored-only] [--format markdown|json]

Exit codes: 0 = gate passed (or no gate), 1 = gate failed, 2 = input error
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

RANK = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}


def load(path):
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)
    controls = data.get("Controls") if isinstance(data, dict) else data if isinstance(data, list) else None
    if not isinstance(controls, list):
        print(f"Error: {path} is not kube-bench --json output", file=sys.stderr)
        sys.exit(2)
    return controls


def collect(paths, scored_only):
    rows = []
    for path in paths:
        for control in load(path):
            for group in control.get("tests") or []:
                for check in group.get("results") or []:
                    if scored_only and not check.get("scored"):
                        continue
                    rows.append({
                        "source": str(path),
                        "benchmark": control.get("version", ""),
                        "node_type": control.get("node_type", ""),
                        "id": check.get("test_number", ""),
                        "desc": check.get("test_desc", ""),
                        "status": check.get("status", ""),
                        "scored": bool(check.get("scored")),
                        "remediation": (check.get("remediation") or "").strip(),
                    })
    return rows


def to_markdown(rows, counts):
    lines = ["# kube-bench summary", "",
             "| Status | Count |", "|---|---|"]
    lines += [f"| {s} | {counts.get(s, 0)} |" for s in ("FAIL", "WARN", "INFO", "PASS")]
    failing = sorted((r for r in rows if r["status"] in ("FAIL", "WARN")),
                     key=lambda r: (RANK[r["status"]], r["node_type"], r["id"]))
    if failing:
        lines += ["", "## Failures and warnings", "",
                  "| Status | Node type | Check | Scored | Description |", "|---|---|---|---|---|"]
        lines += [f"| {r['status']} | {r['node_type']} | {r['id']} | {'yes' if r['scored'] else 'no'} | {r['desc']} |"
                  for r in failing]
        lines += ["", "## Remediation (failed checks)", ""]
        for r in failing:
            if r["status"] == "FAIL" and r["remediation"]:
                first = r["remediation"].splitlines()[0]
                lines.append(f"- **{r['id']}** ({r['node_type']}): {first}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Summarize kube-bench JSON and gate on failures")
    parser.add_argument("files", nargs="+", help="kube-bench --json output files")
    parser.add_argument("--fail-on", choices=["fail", "warn"], help="Exit 1 on FAIL (or FAIL and WARN) results")
    parser.add_argument("--scored-only", action="store_true", help="Ignore unscored (manual) checks")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--output", type=Path, help="Write the report to a file")
    args = parser.parse_args()

    rows = collect(args.files, args.scored_only)
    counts = Counter(r["status"] for r in rows)
    if args.format == "json":
        text = json.dumps({"totals": dict(counts), "results": rows}, indent=2) + "\n"
    else:
        text = to_markdown(rows, counts)
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")

    if args.fail_on:
        blocking = counts.get("FAIL", 0) + (counts.get("WARN", 0) if args.fail_on == "warn" else 0)
        if blocking:
            print(f"Gate failed: {blocking} blocking result(s)", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
