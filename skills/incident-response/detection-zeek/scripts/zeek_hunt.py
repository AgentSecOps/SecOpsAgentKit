#!/usr/bin/env python3
"""
Threat-hunt Zeek conn.log and dns.log for C2 beaconing, long connections, large outbound
transfers, scanning, DNS tunnelling and DGA-like NXDOMAIN bursts.

Reads Zeek ASCII (TSV, with #fields header) or JSON logs (`policy/tuning/json-logs`), plain or
gzip-compressed (rotated logs). The log type is taken from the TSV #path header or inferred from
the fields. Field names follow scripts/base/protocols/{conn,dns}/main.zeek in zeek/zeek.

Usage:
  zeek_hunt.py conn.log dns.log [--format markdown|json] [--output report.md] [--fail-on-findings]
  zeek_hunt.py /opt/zeek/logs/2026-12-01/conn.*.log.gz --min-connections 30 --max-jitter 0.1

Exit codes: 0 = done (no findings, or no gate), 1 = findings and --fail-on-findings, 2 = input error
"""

import argparse
import gzip
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

SCAN_STATES = {"S0", "REJ", "RSTOS0", "RSTR", "SH"}


def open_log(path):
    try:
        with open(path, "rb") as fh:
            magic = fh.read(2)
        if magic == b"\x1f\x8b":
            return gzip.open(path, "rt", encoding="utf-8", errors="replace")
        return open(path, encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"Error: cannot read {path}: {e}", file=sys.stderr)
        sys.exit(2)


def flatten(record, prefix=""):
    out = {}
    for key, value in record.items():
        if isinstance(value, dict):
            out.update(flatten(value, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = value
    return out


def read_log(path):
    """Yield (log_path, record) pairs from a Zeek TSV or JSON log."""
    fields, sep, unset, log_path = None, "\t", "-", None
    with open_log(path) as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                try:
                    yield None, flatten(json.loads(line))
                except json.JSONDecodeError:
                    continue
            elif line.startswith("#"):
                if line.startswith("#separator"):
                    sep = line.split(" ", 1)[1].encode().decode("unicode_escape")
                elif line.startswith("#unset_field"):
                    unset = line.split(sep, 1)[1]
                elif line.startswith("#path"):
                    log_path = line.split(sep, 1)[1]
                elif line.startswith("#fields"):
                    fields = line.split(sep)[1:]
            elif fields:
                values = line.split(sep)
                yield log_path, {k: v for k, v in zip(fields, values) if v != unset}


def kind(log_path, record):
    if log_path in ("conn", "dns"):
        return log_path
    if "conn_state" in record:
        return "conn"
    if "query" in record and "qtype_name" in record:
        return "dns"
    return None


def num(value, default=0.0):
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return default


def truthy(value):
    return value in (True, "T", "true", "True")


def base_domain(query):
    labels = query.rstrip(".").lower().split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else query


def entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def hunt(paths, args):
    conns, dns = [], []
    for path in paths:
        for log_path, rec in read_log(path):
            k = kind(log_path, rec)
            if k == "conn":
                conns.append(rec)
            elif k == "dns":
                dns.append(rec)
    if not conns and not dns:
        print("Error: no conn.log or dns.log records found", file=sys.stderr)
        sys.exit(2)

    findings = {}
    # Long-lived connections (interactive C2, tunnels, exfiltration)
    long_conns = [c for c in conns if num(c.get("duration")) >= args.long_duration]
    findings["long_connections"] = [
        {"orig_h": c.get("id.orig_h"), "resp_h": c.get("id.resp_h"), "resp_p": c.get("id.resp_p"),
         "service": c.get("service", "-"), "duration_s": round(num(c.get("duration"))),
         "orig_bytes": int(num(c.get("orig_bytes"))), "resp_bytes": int(num(c.get("resp_bytes"))),
         "uid": c.get("uid")}
        for c in sorted(long_conns, key=lambda c: -num(c.get("duration")))[:args.top]]

    # Beaconing: many connections to the same destination at regular intervals
    flows = defaultdict(list)
    for c in conns:
        flows[(c.get("id.orig_h"), c.get("id.resp_h"), c.get("id.resp_p"), c.get("proto"))].append(c)
    beacons = []
    for (orig, resp, port, proto), group in flows.items():
        if len(group) < args.min_connections:
            continue
        times = sorted(num(c.get("ts")) for c in group)
        gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
        if len(gaps) < 2:
            continue
        mean = statistics.mean(gaps)
        jitter = statistics.pstdev(gaps) / mean if mean else 1.0
        if jitter <= args.max_jitter:
            sizes = [num(c.get("orig_bytes")) for c in group]
            beacons.append({"orig_h": orig, "resp_h": resp, "resp_p": port, "proto": proto,
                            "connections": len(group), "interval_s": round(mean, 1),
                            "jitter": round(jitter, 3), "median_orig_bytes": int(statistics.median(sizes))})
    findings["beacons"] = sorted(beacons, key=lambda b: (b["jitter"], -b["connections"]))[:args.top]

    # Outbound volume (exfiltration candidates); uses local_orig/local_resp when Site::local_nets is set
    volume = Counter()
    for c in conns:
        if "local_orig" in c and not (truthy(c.get("local_orig")) and not truthy(c.get("local_resp"))):
            continue
        volume[(c.get("id.orig_h"), c.get("id.resp_h"))] += int(num(c.get("orig_bytes")))
    findings["top_outbound"] = [{"orig_h": o, "resp_h": r, "orig_bytes": b}
                                for (o, r), b in volume.most_common(args.top) if b >= args.min_bytes]

    # Scanning: many distinct targets with failed or unanswered handshakes
    targets = defaultdict(set)
    for c in conns:
        if c.get("conn_state") in SCAN_STATES:
            targets[c.get("id.orig_h")].add((c.get("id.resp_h"), c.get("id.resp_p")))
    findings["scanners"] = [{"orig_h": o, "failed_targets": len(t),
                             "distinct_hosts": len({h for h, _ in t}), "distinct_ports": len({p for _, p in t})}
                            for o, t in sorted(targets.items(), key=lambda kv: -len(kv[1]))
                            if len(t) >= args.scan_threshold][:args.top]

    # DNS tunnelling: long names and many unique high-entropy subdomains under one domain
    subdomains = defaultdict(set)
    long_queries = []
    nxdomain = Counter()
    for d in dns:
        query = str(d.get("query", ""))
        if not query:
            continue
        domain = base_domain(query)
        sub = query[: -len(domain)].rstrip(".") if query.lower().endswith(domain) else ""
        if sub:
            subdomains[domain].add(sub)
        if len(query) >= args.long_query:
            long_queries.append({"orig_h": d.get("id.orig_h"), "query": query, "length": len(query),
                                 "qtype": d.get("qtype_name", "-")})
        if d.get("rcode_name") == "NXDOMAIN":
            nxdomain[d.get("id.orig_h")] += 1
    findings["dns_tunnel_candidates"] = sorted(
        ({"domain": dom, "unique_subdomains": len(subs),
          "mean_entropy": round(statistics.mean(entropy(s) for s in subs), 2)}
         for dom, subs in subdomains.items() if len(subs) >= args.unique_subdomains),
        key=lambda x: -x["unique_subdomains"])[:args.top]
    findings["long_dns_queries"] = sorted(long_queries, key=lambda q: -q["length"])[:args.top]
    findings["nxdomain_clients"] = [{"orig_h": h, "nxdomain": n}
                                    for h, n in nxdomain.most_common(args.top) if n >= args.nxdomain_threshold]
    return {"records": {"conn": len(conns), "dns": len(dns)}, "findings": findings}


def cell(value, limit=100):
    text = " ".join(str(value).split()).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("<", "&lt;")
    return text if len(text) <= limit else text[:limit - 3] + "..."


TITLES = {
    "beacons": "Beaconing candidates (regular intervals) - T1071 / T1573",
    "long_connections": "Long-lived connections - T1071 / T1572",
    "top_outbound": "Largest outbound transfers - T1041 / T1048",
    "scanners": "Scanning sources - T1046",
    "dns_tunnel_candidates": "DNS tunnelling candidates - T1071.004 / T1048",
    "long_dns_queries": "Long DNS queries - T1071.004",
    "nxdomain_clients": "NXDOMAIN-heavy clients (DGA) - T1568.002",
}


def to_markdown(result):
    rec = result["records"]
    lines = ["# Zeek hunt summary", "", f"- Records: conn {rec['conn']}, dns {rec['dns']}"]
    for key, title in TITLES.items():
        rows = result["findings"].get(key) or []
        lines += ["", f"## {title}", ""]
        if not rows:
            lines.append("- none")
            continue
        cols = list(rows[0])
        lines += ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
        lines += ["| " + " | ".join(cell(r.get(c, "")) for c in cols) + " |" for r in rows]
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description="Hunt Zeek conn.log and dns.log for C2, exfiltration and scanning")
    p.add_argument("files", nargs="+", help="Zeek conn/dns logs (TSV or JSON, optionally .gz)")
    p.add_argument("--long-duration", type=float, default=3600, help="Seconds (default 3600)")
    p.add_argument("--min-connections", type=int, default=20, help="Beacon: minimum connections per flow")
    p.add_argument("--max-jitter", type=float, default=0.2, help="Beacon: max stdev/mean of intervals")
    p.add_argument("--min-bytes", type=int, default=50_000_000, help="Outbound: minimum bytes to report")
    p.add_argument("--scan-threshold", type=int, default=100, help="Scan: minimum failed targets")
    p.add_argument("--long-query", type=int, default=60, help="DNS: query length to report")
    p.add_argument("--unique-subdomains", type=int, default=100, help="DNS: unique subdomains per domain")
    p.add_argument("--nxdomain-threshold", type=int, default=50, help="DNS: NXDOMAIN responses per client")
    p.add_argument("--top", type=int, default=20, help="Rows per section")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--output", type=Path, help="Write the report to a file")
    p.add_argument("--fail-on-findings", action="store_true", help="Exit 1 if any section has findings")
    args = p.parse_args()

    result = hunt(args.files, args)
    text = json.dumps(result, indent=2) + "\n" if args.format == "json" else to_markdown(result)
    if args.output:
        args.output.write_text(text)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(text, end="")
    total = sum(len(v) for v in result["findings"].values())
    return 1 if args.fail_on_findings and total else 0


if __name__ == "__main__":
    sys.exit(main())
