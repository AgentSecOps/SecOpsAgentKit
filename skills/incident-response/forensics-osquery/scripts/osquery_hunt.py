#!/usr/bin/env python3
"""
osquery Threat Hunting Query Executor
Executes pre-built threat hunting queries mapped to MITRE ATT&CK techniques
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# MITRE ATT&CK technique queries
ATTACK_QUERIES = {
    "T1003": {
        "name": "Credential Dumping",
        "description": "Detect credential dumping tools and suspicious memory access",
        "query": """
            SELECT p.pid, p.name, p.cmdline, p.path, p.parent
            FROM processes p
            WHERE p.name IN ('mimikatz.exe', 'procdump.exe', 'pwdump.exe', 'gsecdump.exe')
               OR p.cmdline LIKE '%sekurlsa%'
               OR p.cmdline LIKE '%lsadump%'
               OR p.cmdline LIKE '%procdump%lsass%';
        """
    },
    "T1055": {
        "name": "Process Injection",
        "description": "Detect potential process injection techniques",
        "query": """
            SELECT pid, name, path, cmdline, parent
            FROM processes
            WHERE cmdline LIKE '%VirtualAllocEx%'
               OR cmdline LIKE '%WriteProcessMemory%'
               OR cmdline LIKE '%CreateRemoteThread%'
               OR cmdline LIKE '%QueueUserAPC%';
        """
    },
    "T1053": {
        "name": "Scheduled Task/Job",
        "description": "Detect suspicious scheduled tasks and cron jobs",
        "query": """
            SELECT * FROM crontab
            WHERE command LIKE '%curl%'
               OR command LIKE '%wget%'
               OR command LIKE '%/tmp/%'
               OR command LIKE '%base64%';
        """
    },
    "T1059.001": {
        "name": "PowerShell Execution",
        "description": "Detect suspicious PowerShell execution patterns",
        "query": """
            SELECT pid, name, path, cmdline, parent
            FROM processes
            WHERE name LIKE '%powershell%'
               AND (cmdline LIKE '%EncodedCommand%'
                    OR cmdline LIKE '%-enc%'
                    OR cmdline LIKE '%FromBase64String%'
                    OR cmdline LIKE '%Invoke-Expression%'
                    OR cmdline LIKE '%IEX%'
                    OR cmdline LIKE '%DownloadString%'
                    OR cmdline LIKE '%hidden%');
        """
    },
    "T1070.004": {
        "name": "File Deletion",
        "description": "Detect suspicious file deletion activities",
        "query": """
            SELECT pid, name, cmdline, path
            FROM processes
            WHERE (cmdline LIKE '%rm -rf%'
                   OR cmdline LIKE '%del /f%'
                   OR cmdline LIKE '%shred%'
                   OR cmdline LIKE '%wipe%')
               AND (cmdline LIKE '%log%' OR cmdline LIKE '%audit%' OR cmdline LIKE '%history%');
        """
    },
    "T1548.003": {
        "name": "Sudo/Sudo Caching",
        "description": "Detect suspicious sudo usage and privilege escalation",
        "query": """
            SELECT pid, name, cmdline, uid, euid, parent
            FROM processes
            WHERE (name = 'sudo' OR cmdline LIKE '%sudo%')
               AND (cmdline LIKE '%-u root%'
                    OR cmdline LIKE '%NOPASSWD%'
                    OR cmdline LIKE '%visudo%');
        """
    },
    "T1021.001": {
        "name": "Remote Desktop Protocol",
        "description": "Detect RDP connections and sessions",
        "query": """
            SELECT p.pid, p.name, p.path, p.cmdline, ps.remote_address, ps.remote_port
            FROM processes p
            JOIN process_open_sockets ps ON p.pid = ps.pid
            WHERE ps.remote_port = 3389
               OR (p.name LIKE '%mstsc%' OR p.name LIKE '%rdp%');
        """
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "description": "Detect base64 encoding and obfuscation techniques",
        "query": """
            SELECT pid, name, path, cmdline
            FROM processes
            WHERE cmdline LIKE '%base64%'
               OR cmdline LIKE '%certutil%decode%'
               OR cmdline LIKE '%[Convert]::FromBase64String%'
               OR cmdline LIKE '%echo%|%base64%';
        """
    },
    "T1087": {
        "name": "Account Discovery",
        "description": "Detect reconnaissance of user accounts",
        "query": """
            SELECT pid, name, cmdline, parent
            FROM processes
            WHERE cmdline LIKE '%net user%'
               OR cmdline LIKE '%net group%'
               OR cmdline LIKE '%net localgroup%'
               OR cmdline LIKE '%Get-LocalUser%'
               OR cmdline LIKE '%whoami%';
        """
    },
    "T1098": {
        "name": "Account Manipulation",
        "description": "Detect user account modifications",
        "query": """
            SELECT pid, name, cmdline, uid, parent
            FROM processes
            WHERE cmdline LIKE '%useradd%'
               OR cmdline LIKE '%usermod%'
               OR cmdline LIKE '%passwd%'
               OR cmdline LIKE '%net user%add%'
               OR cmdline LIKE '%New-LocalUser%';
        """
    }
}


def execute_osquery(query: str, timeout: int = 30) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Run a query; return (rows, error). An error is never reported as zero findings."""
    try:
        result = subprocess.run(["osqueryi", "--json", query], capture_output=True, text=True,
                                check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], f"query timed out after {timeout}s"
    except FileNotFoundError:
        print("[ERROR] osqueryi not found. Install osquery first.", file=sys.stderr)
        sys.exit(2)
    if result.returncode != 0:
        return [], (result.stderr or result.stdout).strip()[:500] or f"osqueryi exited {result.returncode}"
    try:
        return (json.loads(result.stdout) if result.stdout.strip() else []), None
    except json.JSONDecodeError as e:
        return [], f"invalid JSON from osqueryi: {e}"


def hunt_technique(technique_id: str, verbose: bool = False) -> Dict[str, Any]:
    """Execute hunt query for specific MITRE ATT&CK technique."""
    if technique_id not in ATTACK_QUERIES:
        print(f"[ERROR] Unknown technique: {technique_id}", file=sys.stderr)
        print(f"Available techniques: {', '.join(ATTACK_QUERIES.keys())}", file=sys.stderr)
        return {}

    technique = ATTACK_QUERIES[technique_id]

    if verbose:
        print(f"\n[*] Hunting for {technique_id}: {technique['name']}", file=sys.stderr)
        print(f"[*] Description: {technique['description']}", file=sys.stderr)
        print(f"[*] Executing query...\n", file=sys.stderr)

    results, error = execute_osquery(technique["query"].strip())
    if error:
        print(f"[ERROR] {technique_id}: {error}", file=sys.stderr)

    return {
        "technique_id": technique_id,
        "technique_name": technique["name"],
        "description": technique["description"],
        "findings_count": len(results),
        "findings": results,
        "error": error
    }


def hunt_all(verbose: bool = False) -> List[Dict[str, Any]]:
    """Execute all hunt queries."""
    all_results = []

    for technique_id in ATTACK_QUERIES.keys():
        result = hunt_technique(technique_id, verbose=verbose)
        if result:
            all_results.append(result)

    return all_results


def main():
    parser = argparse.ArgumentParser(
        description="osquery threat hunting with MITRE ATT&CK mapping",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Hunt for specific technique
  %(prog)s -t T1003

  # Hunt for multiple techniques
  %(prog)s -t T1003 -t T1055 -t T1059.001

  # Hunt all techniques
  %(prog)s --all

  # Save results to file
  %(prog)s --all -o hunt_results.json

Available techniques:
""" + "\n".join([f"  {tid}: {info['name']}" for tid, info in ATTACK_QUERIES.items()])
    )

    parser.add_argument("-t", "--technique", action="append",
                       help="MITRE ATT&CK technique ID (can specify multiple)")
    parser.add_argument("--all", action="store_true",
                       help="Hunt for all techniques")
    parser.add_argument("-o", "--output", type=Path,
                       help="Output file for results (JSON)")
    parser.add_argument("-v", "--verbose", action="store_true",
                       help="Verbose output")
    parser.add_argument("--list", action="store_true",
                       help="List available techniques and exit")

    args = parser.parse_args()

    # List techniques
    if args.list:
        print("Available MITRE ATT&CK Techniques:\n")
        for tid, info in ATTACK_QUERIES.items():
            print(f"{tid}: {info['name']}")
            print(f"  {info['description']}\n")
        return 0

    # Validate arguments
    if not args.all and not args.technique:
        parser.print_help()
        return 2
    if args.technique:
        unknown = [t for t in args.technique if t not in ATTACK_QUERIES]
        if unknown:
            print(f"[ERROR] Unknown technique(s): {', '.join(unknown)}", file=sys.stderr)
            return 2

    # Execute hunts
    if args.all:
        results = hunt_all(verbose=args.verbose)
    else:
        results = [hunt_technique(tid, verbose=args.verbose) for tid in args.technique]
        results = [r for r in results if r]  # Filter empty results

    # Output results
    output_data = {
        "hunt_timestamp": datetime.now(timezone.utc).isoformat(),
        "techniques_hunted": len(results),
        "total_findings": sum(r["findings_count"] for r in results),
        "failed_hunts": [r["technique_id"] for r in results if r.get("error")],
        "results": results
    }

    if args.output:
        args.output.write_text(json.dumps(output_data, indent=2))
        print(f"[✓] Results written to {args.output}", file=sys.stderr)
    else:
        print(json.dumps(output_data, indent=2))

    # Summary
    if args.verbose:
        print(f"\n[*] Hunt Summary:", file=sys.stderr)
        print(f"  Techniques hunted: {output_data['techniques_hunted']}", file=sys.stderr)
        print(f"  Total findings: {output_data['total_findings']}", file=sys.stderr)

        for result in results:
            if result["findings_count"] > 0:
                print(f"  - {result['technique_id']}: {result['findings_count']} findings", file=sys.stderr)

    # Hunts that could not run (unsupported table, permissions) are coverage gaps
    if output_data["failed_hunts"]:
        print(f"[!] Hunts that did not run: {', '.join(output_data['failed_hunts'])}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
