#!/usr/bin/env python3
"""
Content safety checks for skills.

Fails on content that should never ship in a skill:
  - GitHub Actions not pinned to a full commit SHA
  - piping downloaded scripts into a shell (curl | sh, bash <(curl ...))  content-safety: allow pipe-to-shell
  - large base64/hex blobs (hidden payloads)
  - binary files
  - public IPv4 addresses (use RFC 5737 documentation ranges or private ranges)
  - complete PowerShell reverse-shell payloads (flagged by antivirus)
  - real, registrable domains used as placeholder targets (use *.example)

Intentional examples (e.g. documenting malicious package behaviour) can be
allowed with a marker on the same or the preceding line:
    content-safety: allow <check-name> <reason>

Usage: check_content_safety.py [PATH ...]   (default: skills/)
Exit codes: 0 = clean, 1 = findings, 2 = usage error
"""

import argparse
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".py", ".sh", ".json", ".groovy", ".txt", ".rego",
                 ".toml", ".conf", ".tf", ".xml", ".nse", ".ps1", ".js", ".ts", ".cfg", ".ini", ""}

CHECKS = [
    ("unpinned-action",
     re.compile(r"uses:\s*[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)[\w.-]+"),
     "pin GitHub Actions to a full commit SHA (keep the tag as a comment)"),
    ("pipe-to-shell",
     re.compile(r"(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|(?:ba)?sh\s+<\(\s*(?:curl|wget)\b"),
     "download to a file and verify its checksum or signature before running it"),
    ("encoded-blob",
     re.compile(r"[A-Za-z0-9+/]{200,}={0,2}|\b[0-9a-fA-F]{256,}\b"),
     "large encoded blob; ship readable content only"),
    ("powershell-reverse-shell",
     re.compile(r"Net\.Sockets\.TCPClient\s*\(.*GetStream\s*\(", re.I),
     "complete reverse-shell payloads trigger antivirus; link to a vetted reference instead"),
    ("placeholder-domain",
     re.compile(r"(?<![\w-])(?:[a-z0-9-]+\.)*(?:target-app|target|attacker|evil|victim|third-party|"
                r"production-app|safe-domain)\.(?:com|net|org)\b"),
     "use reserved names such as target.example (RFC 2606) for example targets"),
]

ALLOW_RE = re.compile(r"content-safety:\s*allow\s+([a-z-]+)")
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")


def is_public(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


def tracked_files(paths):
    out = subprocess.run(["git", "ls-files", "-z", "--", *paths], capture_output=True, text=True, check=False)
    if out.returncode != 0:
        print(out.stderr, file=sys.stderr)
        sys.exit(2)
    return [Path(p) for p in out.stdout.split("\0") if p]


def main() -> int:
    parser = argparse.ArgumentParser(description="Content safety checks for skills")
    parser.add_argument("paths", nargs="*", default=["skills"], help="Paths to check (default: skills)")
    parser.add_argument("--verbose", action="store_true", help="Print every file checked")
    args = parser.parse_args()

    findings = []
    for path in tracked_files(args.paths):
        if args.verbose:
            print(f"checking {path}")
        data = path.read_bytes()
        if b"\0" in data[:8192] or path.suffix.lower() not in TEXT_SUFFIXES:
            if b"\0" in data[:8192]:
                findings.append((path, 0, "binary-file", "binary files are not allowed in skills"))
            continue
        lines = data.decode("utf-8", errors="replace").splitlines()
        for n, line in enumerate(lines, 1):
            context = line + (lines[n - 2] if n > 1 else "")
            allowed = set(ALLOW_RE.findall(context))
            for name, pattern, hint in CHECKS:
                if name not in allowed and pattern.search(line):
                    findings.append((path, n, name, hint))
            if "public-ip" not in allowed:
                for ip in IPV4_RE.findall(line):
                    if is_public(ip):
                        findings.append((path, n, "public-ip", f"{ip}: use 192.0.2.0/24, 198.51.100.0/24, "
                                                             "203.0.113.0/24 or private ranges"))

    for path, n, name, hint in findings:
        print(f"{path}:{n}: [{name}] {hint}")
    if findings:
        print(f"\n{len(findings)} content safety finding(s)", file=sys.stderr)
        return 1
    print("Content safety checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
