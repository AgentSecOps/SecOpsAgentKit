#!/usr/bin/env python3
"""
Prioritize CVEs from Grype JSON output based on threat metrics.

Analyzes Grype vulnerability scan results and ranks findings by:
- CISA Known Exploited Vulnerabilities (KEV) presence
- EPSS (Exploit Prediction Scoring System) probability
- CVSS severity scores

Usage:
    ./prioritize_cves.py results.json
    ./prioritize_cves.py results.json --output prioritized.json
    ./prioritize_cves.py results.json --min-severity high
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List


def _records(vuln: Dict) -> List[Dict]:
    """The match's vulnerability plus related records (e.g. the CVE behind a GHSA)."""
    return [vuln.get("vulnerability", {})] + list(vuln.get("relatedVulnerabilities") or [])


def is_kev(vuln: Dict) -> bool:
    """True when grype attached CISA KEV data (vulnerability.knownExploited)."""
    return any(rec.get("knownExploited") for rec in _records(vuln))


def epss_score(vuln: Dict) -> float:
    """Highest EPSS probability grype attached (vulnerability.epss[].epss)."""
    scores = [e.get("epss", 0.0) for rec in _records(vuln) for e in (rec.get("epss") or [])
              if isinstance(e, dict)]
    return max(scores, default=0.0)


def base_score(vuln: Dict) -> float:
    scores = [c.get("metrics", {}).get("baseScore", 0.0) for rec in _records(vuln)
              for c in (rec.get("cvss") or []) if isinstance(c, dict)]
    return max(scores, default=0.0)


def fix_versions(vuln: Dict) -> str:
    fix = vuln.get("vulnerability", {}).get("fix") or {}
    versions = fix.get("versions") or []
    if versions:
        return ", ".join(versions)
    return fix.get("state", "unknown")


def calculate_priority_score(vuln: Dict) -> float:
    """
    Calculate priority score for a vulnerability.

    Scoring:
    - KEV (Known Exploited): +100 points
    - EPSS score: +50 * epss_score (0-50 points)
    - CVSS Critical (9.0-10.0): +40 points
    - CVSS High (7.0-8.9): +30 points
    - CVSS Medium (4.0-6.9): +20 points
    - CVSS Low (0.1-3.9): +10 points

    Returns:
        float: Priority score (higher = more urgent)
    """
    score = 0.0

    if is_kev(vuln):
        score += 100

    score += 50 * float(epss_score(vuln))

    severity = vuln.get("vulnerability", {}).get("severity", "").upper()
    cvss_score = base_score(vuln)

    if severity == "CRITICAL" or cvss_score >= 9.0:
        score += 40
    elif severity == "HIGH" or cvss_score >= 7.0:
        score += 30
    elif severity == "MEDIUM" or cvss_score >= 4.0:
        score += 20
    elif severity == "LOW" or cvss_score > 0:
        score += 10

    # grype's own risk score breaks ties between otherwise equal findings
    score += min(float(vuln.get("vulnerability", {}).get("risk", 0.0) or 0.0), 100.0) / 100

    return score


def filter_by_severity(vulns: List[Dict], min_severity: str) -> List[Dict]:
    """
    Filter vulnerabilities by minimum severity level.

    Args:
        vulns: List of vulnerability dictionaries
        min_severity: Minimum severity (critical, high, medium, low)

    Returns:
        List of vulnerabilities meeting severity threshold
    """
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NEGLIGIBLE": 0}
    min_level = severity_order.get(min_severity.upper(), 0)

    filtered = []
    for vuln in vulns:
        severity = vuln.get("vulnerability", {}).get("severity", "").upper()
        level = severity_order.get(severity, 0)
        if level >= min_level:
            filtered.append(vuln)

    return filtered


def format_summary(vuln: Dict, rank: int) -> str:
    """Format vulnerability as human-readable summary."""
    vuln_data = vuln.get("vulnerability", {})
    artifact = vuln.get("artifact", {})

    cve_id = vuln_data.get("id", "N/A")
    severity = vuln_data.get("severity", "N/A")
    package = artifact.get("name", "N/A")
    version = artifact.get("version", "N/A")
    priority_score = vuln.get("_priority_score", 0.0)
    kev_indicator = " [KEV]" if is_kev(vuln) else ""
    epss = epss_score(vuln)

    return (
        f"\n{rank}. {cve_id}{kev_indicator} - {severity}\n"
        f"   Package: {package}@{version}\n"
        f"   Fix: {fix_versions(vuln)}\n"
        f"   EPSS: {epss:.3f}\n"
        f"   Priority Score: {priority_score:.1f}\n"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Prioritize CVEs from Grype JSON output by threat metrics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ./prioritize_cves.py results.json
  ./prioritize_cves.py results.json --output prioritized.json
  ./prioritize_cves.py results.json --min-severity high --top 20
        """
    )
    parser.add_argument("input_file", type=Path, help="Grype JSON output file")
    parser.add_argument("-o", "--output", type=Path, help="Output JSON file with prioritized CVEs")
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low"],
        default="low",
        help="Minimum severity level to include (default: low)"
    )
    parser.add_argument("--top", type=int, help="Show only top N vulnerabilities")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    args = parser.parse_args()

    # Read Grype JSON output
    try:
        with open(args.input_file, 'r') as f:
            grype_data = json.load(f)
    except FileNotFoundError:
        print(f"Error: File not found: {args.input_file}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in {args.input_file}: {e}", file=sys.stderr)
        return 1

    # Extract vulnerabilities (Grype uses "matches" key)
    matches = grype_data.get("matches", [])
    if not matches:
        print("No vulnerabilities found in scan results.")
        return 0

    # Filter by severity
    filtered = filter_by_severity(matches, args.min_severity)
    if args.verbose:
        print(f"Filtered {len(filtered)} of {len(matches)} vulnerabilities (min severity: {args.min_severity})")

    # Calculate priority scores
    for vuln in filtered:
        vuln["_priority_score"] = calculate_priority_score(vuln)

    # Sort by priority score (descending)
    prioritized = sorted(filtered, key=lambda v: v["_priority_score"], reverse=True)

    # Limit to top N if specified
    if args.top:
        prioritized = prioritized[:args.top]

    # Write output JSON if requested
    if args.output:
        output_data = grype_data.copy()
        output_data["matches"] = prioritized
        with open(args.output, 'w') as f:
            json.dump(output_data, f, indent=2)
        print(f"Wrote prioritized results to: {args.output}")

    # Print summary
    print("\n" + "="*70)
    print("PRIORITIZED VULNERABILITIES")
    print("="*70)

    for i, vuln in enumerate(prioritized, 1):
        print(format_summary(vuln, i))

    # Statistics
    print("="*70)
    print(f"Total vulnerabilities: {len(prioritized)}")

    kev_count = sum(1 for v in prioritized if is_kev(v))
    if kev_count > 0:
        print(f"CISA KEV vulnerabilities: {kev_count} (PRIORITIZE IMMEDIATELY)")

    severity_counts = {}
    for vuln in prioritized:
        severity = vuln.get("vulnerability", {}).get("severity", "UNKNOWN")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    print("\nSeverity breakdown:")
    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE"]:
        if severity in severity_counts:
            print(f"  {severity}: {severity_counts[severity]}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
