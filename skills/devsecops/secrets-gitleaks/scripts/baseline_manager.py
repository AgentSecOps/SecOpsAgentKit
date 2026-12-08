#!/usr/bin/env python3
"""
baseline_manager.py - Gitleaks baseline creation and management.

A baseline is a redacted Gitleaks JSON report (a plain list of findings), the
format `gitleaks --baseline-path` expects. Metadata is kept next to it in
<baseline>.meta.json. Gitleaks skips Secret/Match when comparing redacted
scans (detect/baseline.go), so redacted baselines still suppress known findings.

Review a baseline before committing it: every entry is an accepted leak that
must already have been rotated.

Exit codes: 0 = ok / no new findings, 1 = new findings, 2 = error
"""

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

LEAKS_EXIT_CODE = 2


def load_findings(path: Path) -> List[Dict]:
    """Load a baseline or report; accepts the legacy {"findings": [...]} wrapper."""
    data = json.loads(path.read_text())
    if isinstance(data, dict):
        data = data.get("findings", [])
    if not isinstance(data, list):
        raise ValueError(f"{path} is not a list of Gitleaks findings")
    return data


def redact(findings: List[Dict]) -> List[Dict]:
    return [{**f, **{k: "REDACTED" for k in ("Secret", "Match") if f.get(k)}} for f in findings]


def run_gitleaks(source: Path, config: Optional[Path], baseline: Optional[Path]) -> List[Dict]:
    mode = "git" if (source / ".git").exists() else "dir"
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        cmd = ["gitleaks", mode, str(source), "--redact", "--no-banner",
               "--report-format", "json", "--report-path", str(report),
               "--exit-code", str(LEAKS_EXIT_CODE)]
        if config:
            cmd += ["--config", str(config)]
        if baseline:
            # gitleaks needs the raw list; convert legacy wrapped baselines on the fly
            raw = Path(tmp) / "baseline.json"
            raw.write_text(json.dumps(load_findings(baseline)))
            cmd += ["--baseline-path", str(raw)]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except FileNotFoundError:
            print("Error: gitleaks is not installed", file=sys.stderr)
            sys.exit(2)
        if result.returncode not in (0, LEAKS_EXIT_CODE):
            print(result.stderr.strip()[-2000:], file=sys.stderr)
            print(f"Error: gitleaks exited {result.returncode}", file=sys.stderr)
            sys.exit(2)
        return redact(json.loads(report.read_text() or "[]"))


def fingerprint(finding: Dict) -> str:
    return finding.get("Fingerprint") or \
        f"{finding.get('Commit', '')}:{finding.get('File')}:{finding.get('RuleID')}:{finding.get('StartLine')}"


def write_baseline(findings: List[Dict], output: Path, source: str, config: Optional[Path]):
    output.write_text(json.dumps(redact(findings), indent=2) + "\n")
    meta = output.with_name(output.name + ".meta.json")
    meta.write_text(json.dumps({
        "updated": datetime.now().isoformat(),
        "source": source,
        "config": str(config) if config else None,
        "findings_count": len(findings),
    }, indent=2) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Gitleaks baseline creation and management")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create", help="Create a baseline from the current state")
    p.add_argument("--source", type=Path, default=Path.cwd())
    p.add_argument("--config", type=Path)
    p.add_argument("--output", type=Path, required=True)

    p = sub.add_parser("compare", help="Compare two baselines")
    p.add_argument("baseline1", type=Path)
    p.add_argument("baseline2", type=Path)
    p.add_argument("--output", type=Path, help="Save the comparison as JSON")

    p = sub.add_parser("scan", help="Scan and report only findings not in the baseline")
    p.add_argument("--source", type=Path, default=Path.cwd())
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--config", type=Path)
    p.add_argument("--output", type=Path, required=True)

    p = sub.add_parser("update", help="Merge reviewed new findings into a baseline")
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--new-findings", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    try:
        if args.command == "create":
            findings = run_gitleaks(args.source, args.config, None)
            write_baseline(findings, args.output, str(args.source), args.config)
            print(f"Baseline created: {args.output} ({len(findings)} finding(s), redacted)")
            return 0

        if args.command == "compare":
            old, new = load_findings(args.baseline1), load_findings(args.baseline2)
            old_fp, new_fp = {fingerprint(f) for f in old}, {fingerprint(f) for f in new}
            comparison = {
                "new": redact([f for f in new if fingerprint(f) not in old_fp]),
                "resolved": redact([f for f in old if fingerprint(f) not in new_fp]),
                "total_baseline1": len(old),
                "total_baseline2": len(new),
            }
            print(f"New: {len(comparison['new'])} | Resolved: {len(comparison['resolved'])}")
            if args.output:
                args.output.write_text(json.dumps(comparison, indent=2) + "\n")
            return 0

        if args.command == "scan":
            new_findings = run_gitleaks(args.source, args.config, args.baseline)
            args.output.write_text(json.dumps(new_findings, indent=2) + "\n")
            print(f"New findings: {len(new_findings)} (written to {args.output})")
            return 1 if new_findings else 0

        if args.command == "update":
            base = load_findings(args.baseline)
            known = {fingerprint(f) for f in base}
            added = [f for f in load_findings(args.new_findings) if fingerprint(f) not in known]
            write_baseline(base + added, args.output, "merged", None)
            print(f"Baseline updated: {args.output} (+{len(added)}, total {len(base) + len(added)})")
            return 0
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
