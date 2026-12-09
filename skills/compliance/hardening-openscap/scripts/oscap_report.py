#!/usr/bin/env python3
"""
Summarize OpenSCAP XCCDF/ARF results, gate on score or severity, and diff against a baseline.

Input: `oscap xccdf eval --results results.xml` (XCCDF 1.2 Benchmark with TestResult) or
`--results-arf arf.xml` (ARF report collection). The most recent TestResult in the file is used.
Rule titles and severities come from the Benchmark rules and from the rule-result attributes.

Usage:
  oscap_report.py results.xml [--fail-on high] [--min-score 85] [--format markdown|json]
  oscap_report.py after.xml --baseline before.xml        # new failures, fixed rules, score change

Exit codes: 0 = gate passed (or no gate), 1 = gate failed, 2 = input error
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

try:
    import defusedxml.ElementTree as ET  # preferred when installed
except ImportError:
    import xml.etree.ElementTree as ET

SEVERITIES = ["high", "medium", "low", "unknown"]
FAILING = {"fail", "error", "unknown"}


def local(tag):
    return tag.rsplit("}", 1)[-1]


def parse(path):
    try:
        head = Path(path).read_bytes()[:65536]
    except OSError as e:
        print(f"Error: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        print(f"Error: {path} contains a DTD; OpenSCAP results never do, refusing to parse", file=sys.stderr)
        sys.exit(2)
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        print(f"Error: {path} is not valid XML: {e}", file=sys.stderr)
        sys.exit(2)

    rules = {}
    test_results = []
    for el in root.iter():
        name = local(el.tag)
        if name == "Rule":
            title = next((c.text for c in el if local(c.tag) == "title"), None)
            rules[el.get("id")] = {"title": (title or "").strip(), "severity": el.get("severity", "unknown")}
        elif name == "TestResult":
            test_results.append(el)
    if not test_results:
        print(f"Error: {path} has no XCCDF TestResult (use --results or --results-arf output)", file=sys.stderr)
        sys.exit(2)
    tr = max(test_results, key=lambda t: t.get("end-time", ""))

    score, profile, target = None, None, None
    results = {}
    for el in tr:
        name = local(el.tag)
        if name == "score" and (score is None or el.get("system") == "urn:xccdf:scoring:default"):
            score = float(el.text) if el.text else None
        elif name == "profile":
            profile = el.get("idref")
        elif name == "target":
            target = (el.text or "").strip()
        elif name == "rule-result":
            rule_id = el.get("idref")
            outcome = next((c.text for c in el if local(c.tag) == "result"), "unknown")
            idents = [c.text for c in el if local(c.tag) == "ident" and c.text]
            meta = rules.get(rule_id, {})
            results[rule_id] = {
                "result": outcome,
                "severity": el.get("severity") or meta.get("severity", "unknown"),
                "title": meta.get("title") or rule_id,
                "idents": idents,
            }
    return {"file": str(path), "test_result": tr.get("id"), "profile": profile, "target": target,
            "start": tr.get("start-time"), "end": tr.get("end-time"), "score": score, "rules": results}


def summarize(scan):
    counts = Counter(r["result"] for r in scan["rules"].values())
    failed = {rid: r for rid, r in scan["rules"].items() if r["result"] in FAILING}
    by_sev = Counter(r["severity"] if r["severity"] in SEVERITIES else "unknown" for r in failed.values())
    return counts, failed, by_sev


def rank(rule):
    sev = rule.get("severity")
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES) - 1


def diff(after, before):
    a = {rid for rid, r in after["rules"].items() if r["result"] in FAILING}
    b = {rid for rid, r in before["rules"].items() if r["result"] in FAILING}

    def order(rid):
        return rank(after["rules"].get(rid) or before["rules"].get(rid, {})), rid

    return {"new_failures": sorted(a - b, key=order), "fixed": sorted(b - a, key=order),
            "still_failing": len(a & b),
            "score_change": None if after["score"] is None or before["score"] is None
            else round(after["score"] - before["score"], 2)}


def cell(text, limit=110):
    text = " ".join(str(text).split()).replace("|", "\\|").replace("<", "&lt;")
    return text if len(text) <= limit else text[:limit - 3] + "..."


def to_markdown(scan, counts, failed, by_sev, delta, before):
    short = lambda rid: rid.replace("xccdf_org.ssgproject.content_rule_", "")
    lines = ["# OpenSCAP results", "",
             f"- Profile: `{scan['profile'] or '-'}`", f"- Target: {scan['target'] or '-'}",
             f"- Scan: {scan['start'] or '-'} to {scan['end'] or '-'}",
             f"- Score: {scan['score'] if scan['score'] is not None else '-'}", "",
             "| Result | Rules |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])]
    lines += ["", "## Failing rules by severity", ""]
    lines += [f"- **{s}**: {by_sev[s]}" for s in SEVERITIES if by_sev[s]] or ["- none"]
    if failed:
        lines += ["", "| Severity | Result | Rule | Title | CCE |", "|---|---|---|---|---|"]
        for rid, r in sorted(failed.items(), key=lambda kv: (rank(kv[1]), kv[0])):
            cce = next((i for i in r["idents"] if i.startswith("CCE-")), "")
            lines.append(f"| {r['severity']} | {r['result']} | `{short(rid)}` | {cell(r['title'])} | {cce} |")
    if delta:
        lines += ["", f"## Change since baseline ({before['end'] or before['file']})", "",
                  f"- Score change: {delta['score_change'] if delta['score_change'] is not None else '-'}",
                  f"- New failures: {len(delta['new_failures'])}", f"- No longer failing: {len(delta['fixed'])}",
                  f"- Still failing: {delta['still_failing']}"]
        for label, key in (("New failures", "new_failures"), ("No longer failing (fixed or not applicable)", "fixed")):
            if delta[key]:
                lines += ["", f"### {label}", ""]
                for rid in delta[key]:
                    r = scan["rules"].get(rid) or before["rules"].get(rid, {})
                    lines.append(f"- `{short(rid)}` ({r.get('severity', 'unknown')}): {cell(r.get('title', ''))}")
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description="Summarize, gate and diff OpenSCAP XCCDF/ARF results")
    p.add_argument("results", help="XCCDF results or ARF file")
    p.add_argument("--baseline", help="Earlier results file to compare against")
    p.add_argument("--fail-on", choices=SEVERITIES[:3], help="Exit 1 if failing rules at or above this severity exist")
    p.add_argument("--min-score", type=float, help="Exit 1 if the XCCDF score is below this value")
    p.add_argument("--fail-on-new", action="store_true", help="With --baseline: exit 1 if any rule newly fails")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--output", type=Path, help="Write the report to a file")
    args = p.parse_args()

    scan = parse(args.results)
    counts, failed, by_sev = summarize(scan)
    before = parse(args.baseline) if args.baseline else None
    delta = diff(scan, before) if before else None

    if args.format == "json":
        text = json.dumps({k: v for k, v in scan.items() if k != "rules"} |
                          {"counts": dict(counts), "failed_by_severity": dict(by_sev),
                           "failed": failed, "delta": delta}, indent=2) + "\n"
    else:
        text = to_markdown(scan, counts, failed, by_sev, delta, before)
    if args.output:
        args.output.write_text(text)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(text, end="")

    reasons = []
    if args.fail_on:
        blocking = sum(by_sev[s] for s in SEVERITIES[:SEVERITIES.index(args.fail_on) + 1])
        if blocking:
            reasons.append(f"{blocking} failing rule(s) at or above {args.fail_on}")
    if args.min_score is not None and (scan["score"] is None or scan["score"] < args.min_score):
        reasons.append(f"score {scan['score']} below {args.min_score}")
    if args.fail_on_new and delta and delta["new_failures"]:
        reasons.append(f"{len(delta['new_failures'])} new failure(s) since baseline")
    for reason in reasons:
        print(f"Gate failed: {reason}", file=sys.stderr)
    return 1 if reasons else 0


if __name__ == "__main__":
    sys.exit(main())
