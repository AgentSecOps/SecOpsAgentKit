#!/usr/bin/env python3
"""
Black Duck SCA scanning wrapper around Black Duck Detect.

Downloads a pinned Detect release from Black Duck's repository, verifies its
SHA-256, and runs it without a shell. The API token is passed through the
environment, never on the command line.

Policy enforcement is delegated to Detect itself: with --fail-on-policy,
Detect exits non-zero when policy violations of the given severities exist.
This script does not invent vulnerability counts; review findings in the
Black Duck UI or the reports Detect writes to --output-dir.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# Pinned Detect release. Update both values together after verifying the
# checksum reported by repo.blackduck.com for the new version.
DETECT_VERSION = "11.5.1"
DETECT_SHA256 = "340f6baa0697881e48c7b27b21db993f7b161388cca42add56cb8ca997568005"
DETECT_URL = (
    "https://repo.blackduck.com/bds-integrations-release/com/blackduck/"
    f"integration/detect/{DETECT_VERSION}/detect-{DETECT_VERSION}.jar"
)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run a Black Duck Detect scan with a pinned, checksum-verified Detect jar"
    )
    parser.add_argument("--project", required=True, help="Black Duck project name")
    parser.add_argument("--version", required=True, help="Project version name")
    parser.add_argument("--path", default=".", help="Source path to scan (default: .)")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("blackduck-output"),
        help="Directory for Detect output (default: blackduck-output)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("blackduck-scan.json"),
        help="Scan metadata JSON (default: blackduck-scan.json)",
    )
    parser.add_argument(
        "--detect-jar",
        type=Path,
        help="Use an already downloaded Detect jar (its SHA-256 must match the pin "
             "unless --allow-unpinned-jar is set)",
    )
    parser.add_argument(
        "--allow-unpinned-jar",
        action="store_true",
        help="Skip checksum verification for --detect-jar (not recommended)",
    )
    parser.add_argument(
        "--fail-on-policy",
        nargs="?",
        const="BLOCKER,CRITICAL",
        metavar="SEVERITIES",
        help="Fail when policy violations of these severities exist "
             "(default when flag given: BLOCKER,CRITICAL)",
    )
    parser.add_argument(
        "--risk-report",
        action="store_true",
        help="Generate the Detect risk report PDF",
    )
    parser.add_argument("--verbose", action="store_true", help="Stream Detect output")
    return parser.parse_args()


def require_env() -> dict:
    missing = [v for v in ("BLACKDUCK_URL", "BLACKDUCK_TOKEN") if not os.getenv(v)]
    if missing:
        print(f"Error: missing environment variables: {', '.join(missing)}", file=sys.stderr)
        print("  export BLACKDUCK_URL=https://blackduck.example.com", file=sys.stderr)
        print("  export BLACKDUCK_TOKEN=<api token>   # never pass tokens as arguments", file=sys.stderr)
        sys.exit(2)
    return {"url": os.environ["BLACKDUCK_URL"], "token": os.environ["BLACKDUCK_TOKEN"]}


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def get_detect_jar(args) -> Path:
    if args.detect_jar:
        jar = args.detect_jar
        if not jar.is_file():
            print(f"Error: Detect jar not found: {jar}", file=sys.stderr)
            sys.exit(2)
        if not args.allow_unpinned_jar and sha256_of(jar) != DETECT_SHA256:
            print(f"Error: {jar} does not match the pinned Detect {DETECT_VERSION} checksum", file=sys.stderr)
            sys.exit(2)
        return jar

    cache_dir = Path.home() / ".cache" / "blackduck-detect"
    cache_dir.mkdir(parents=True, exist_ok=True)
    jar = cache_dir / f"detect-{DETECT_VERSION}.jar"
    if jar.is_file() and sha256_of(jar) == DETECT_SHA256:
        return jar

    print(f"[*] Downloading Detect {DETECT_VERSION} from repo.blackduck.com")
    partial = jar.with_suffix(".jar.part")
    with urllib.request.urlopen(DETECT_URL, timeout=300) as resp, open(partial, "wb") as out:
        shutil.copyfileobj(resp, out)
    actual = sha256_of(partial)
    if actual != DETECT_SHA256:
        partial.unlink(missing_ok=True)
        print(f"Error: checksum mismatch for Detect {DETECT_VERSION} (got {actual})", file=sys.stderr)
        sys.exit(2)
    partial.replace(jar)
    return jar


def run_detect(args, env_vars: dict, jar: Path) -> int:
    java = shutil.which("java")
    if not java:
        print("Error: Java 11+ is required to run Black Duck Detect", file=sys.stderr)
        return 2

    cmd = [
        java, "-jar", str(jar),
        f"--detect.project.name={args.project}",
        f"--detect.project.version.name={args.version}",
        f"--detect.source.path={args.path}",
        f"--detect.output.path={args.output_dir}",
        f"--detect.risk.report.pdf={'true' if args.risk_report else 'false'}",
    ]
    if args.fail_on_policy:
        cmd.append(f"--detect.policy.check.fail.on.severities={args.fail_on_policy}")
        cmd.append("--detect.wait.for.results=true")

    # Detect reads properties from the environment; this keeps the token out of argv.
    env = dict(os.environ)
    env["BLACKDUCK_URL"] = env_vars["url"]
    env["BLACKDUCK_API_TOKEN"] = env_vars["token"]
    # Telemetry off: Detect sends usage metrics to Google Analytics ("phone home") unless this is set.
    env["BLACKDUCK_SKIP_PHONE_HOME"] = "true"

    print(f"[*] Scanning {args.path} as {args.project} {args.version}")
    if args.verbose:
        print("[*] Command: " + " ".join(cmd))
    result = subprocess.run(cmd, env=env, capture_output=not args.verbose, text=True)
    if result.returncode != 0 and not args.verbose and result.stdout:
        print(result.stdout[-4000:], file=sys.stderr)
    return result.returncode


def main() -> int:
    args = parse_args()
    env_vars = require_env()
    jar = get_detect_jar(args)
    rc = run_detect(args, env_vars, jar)

    metadata = {
        "project": args.project,
        "version": args.version,
        "scan_path": str(args.path),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "detect_version": DETECT_VERSION,
        "detect_exit_code": rc,
        "policy_gate": args.fail_on_policy or None,
        "output_dir": str(args.output_dir),
        # Findings live in Black Duck; this wrapper does not parse or count them.
        "findings_parsed": False,
    }
    args.output.write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"[+] Scan metadata written to {args.output}")

    if rc == 0:
        print("[+] Detect completed successfully")
    elif args.fail_on_policy:
        print(f"[!] Detect exited {rc}: policy violations or scan failure; see Detect output", file=sys.stderr)
    else:
        print(f"[!] Detect failed with exit code {rc}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
