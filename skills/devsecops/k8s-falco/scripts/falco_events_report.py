#!/usr/bin/env python3
"""
Summarize Falco JSON alerts and gate on priority.

Input: Falco output with `json_output: true`, one JSON object per line (falco stdout, `kubectl logs`,
or the file output). Each alert has time, rule, priority, source, hostname, output, tags and
output_fields (see userspace/falco/outputs.cpp in falcosecurity/falco). Lines that are not JSON
alerts (startup logs, blank lines) are skipped and counted.

Usage:
  kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco | falco_events_report.py -
  falco_events_report.py events.jsonl [--fail-on critical] [--format markdown|json] [--output report.md]

Exit codes: 0 = no alerts at/above --fail-on (or no gate), 1 = gate failed, 2 = input error
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

PRIORITIES = ["emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"]
ATTACK_ID = re.compile(r"^TA?\d{4}(\.\d{3})?$")  # techniques (T1059.004) and tactics (TA0003)


def read_lines(paths):
    for path in paths:
        if path == "-":
            yield from sys.stdin
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                yield from fh
        except OSError as e:
            print(f"Error: cannot read {path}: {e}", file=sys.stderr)
            sys.exit(2)


def parse(paths):
    alerts, skipped = [], 0
    for line in read_lines(paths):
        line = line.strip()
        if not line.startswith("{"):
            skipped += bool(line)
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if isinstance(event, dict) and "rule" in event and "priority" in event:
            alerts.append(event)
        else:
            skipped += 1
    return alerts, skipped


def priority(event):
    p = str(event.get("priority", "")).lower()
    if p == "info":
        p = "informational"
    return p if p in PRIORITIES else "debug"


def cell(value, limit=120):
    """Make attacker-influenced strings (command lines, file names) safe for a Markdown table."""
    text = " ".join(str(value).split())
    text = text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;")
    return text if len(text) <= limit else text[:limit - 3] + "..."


def summarize(alerts, skipped):
    by_priority = Counter(priority(a) for a in alerts)
    by_rule = Counter((a["rule"], priority(a)) for a in alerts)
    tactics, techniques = Counter(), Counter()
    workloads, commands = Counter(), Counter()
    for a in alerts:
        for tag in a.get("tags") or []:
            if tag.startswith("mitre_"):
                tactics[tag] += 1
            elif ATTACK_ID.match(tag):
                techniques[tag] += 1
        fields = a.get("output_fields") or {}
        ns = fields.get("k8s.ns.name") or "-"
        pod = fields.get("k8s.pod.name") or fields.get("container.name") or a.get("hostname") or "-"
        workloads[(ns, pod)] += 1
        if fields.get("proc.cmdline"):
            commands[(a["rule"], fields["proc.cmdline"])] += 1
    times = sorted(a["time"] for a in alerts if a.get("time"))
    return {
        "alerts": len(alerts),
        "skipped_lines": skipped,
        "first_seen": times[0] if times else None,
        "last_seen": times[-1] if times else None,
        "by_priority": {p: by_priority[p] for p in PRIORITIES if by_priority[p]},
        "by_rule": [{"rule": r, "priority": p, "count": n}
                    for (r, p), n in sorted(by_rule.items(), key=lambda kv: (PRIORITIES.index(kv[0][1]), -kv[1]))],
        "mitre_tactics": dict(tactics.most_common()),
        "mitre_techniques": dict(techniques.most_common()),
        "top_workloads": [{"namespace": ns, "workload": w, "count": n} for (ns, w), n in workloads.most_common(15)],
        "top_commands": [{"rule": r, "cmdline": c, "count": n} for (r, c), n in commands.most_common(15)],
    }


def to_markdown(s):
    lines = ["# Falco alert summary", "",
             f"- Alerts: {s['alerts']} (non-alert lines skipped: {s['skipped_lines']})",
             f"- Window: {s['first_seen'] or '-'} to {s['last_seen'] or '-'}", "",
             "## By priority", ""]
    lines += [f"- **{p.capitalize()}**: {n}" for p, n in s["by_priority"].items()] or ["- none"]
    if s["by_rule"]:
        lines += ["", "## By rule", "", "| Priority | Count | Rule |", "|---|---|---|"]
        lines += [f"| {r['priority']} | {r['count']} | {cell(r['rule'])} |" for r in s["by_rule"]]
    if s["mitre_tactics"] or s["mitre_techniques"]:
        lines += ["", "## MITRE ATT&CK", ""]
        lines += [f"- {t}: {n}" for t, n in s["mitre_tactics"].items()]
        lines += [f"- {t}: {n}" for t, n in s["mitre_techniques"].items()]
    if s["top_workloads"]:
        lines += ["", "## Top workloads", "", "| Namespace | Pod / container | Count |", "|---|---|---|"]
        lines += [f"| {cell(w['namespace'])} | {cell(w['workload'])} | {w['count']} |" for w in s["top_workloads"]]
    if s["top_commands"]:
        lines += ["", "## Top command lines", "", "| Rule | Command line | Count |", "|---|---|---|"]
        lines += [f"| {cell(c['rule'], 60)} | {cell(c['cmdline'])} | {c['count']} |" for c in s["top_commands"]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Summarize Falco JSON alerts and gate on priority")
    parser.add_argument("files", nargs="+", help="Falco JSON-lines files, or - for stdin")
    parser.add_argument("--fail-on", choices=PRIORITIES[:7], help="Exit 1 if alerts at or above this priority exist")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--output", type=Path, help="Write the report to a file")
    args = parser.parse_args()

    alerts, skipped = parse(args.files)
    summary = summarize(alerts, skipped)
    text = json.dumps(summary, indent=2) + "\n" if args.format == "json" else to_markdown(summary)
    if args.output:
        args.output.write_text(text)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(text, end="")

    if args.fail_on:
        blocking = PRIORITIES[:PRIORITIES.index(args.fail_on) + 1]
        count = sum(summary["by_priority"].get(p, 0) for p in blocking)
        if count:
            print(f"Gate failed: {count} alert(s) at or above {args.fail_on}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
