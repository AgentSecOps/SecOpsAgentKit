#!/usr/bin/env python3
"""
OWASP ZAP Authenticated Scanner

Runs ZAP's packaged scans (Docker) against authenticated applications:

- header / bearer: ZAP adds the header to every request through its
  ZAP_AUTH_HEADER* environment variables. The secret is read from an
  environment variable and passed to the container by name, so it never
  appears in process arguments.
- form / http: ZAP needs a context with authentication, session management
  and a user configured. Create and test it in ZAP desktop, export it, and
  pass it with --context-file and --context-user.

Active scans send attack traffic: only scan targets you are authorized to test.
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

ZAP_IMAGE = "zaproxy/zap-stable"


def build_command(args, work_dir: Path) -> list:
    scan_script = "zap-baseline.py" if args.passive else "zap-full-scan.py"
    report = Path(args.output).name
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{work_dir}:/zap/wrk/:rw",
    ]

    if args.auth_type in ("bearer", "header"):
        # Pass names only: Docker copies the values from this process's environment.
        cmd += ["-e", "ZAP_AUTH_HEADER_VALUE", "-e", "ZAP_AUTH_HEADER", "-e", "ZAP_AUTH_HEADER_SITE"]

    cmd += [
        args.zap_image, scan_script,
        "-t", args.target,
        "-r", report,
        "-J", str(Path(report).with_suffix(".json")),
    ]

    if args.auth_type in ("form", "http"):
        cmd += ["-n", f"/zap/wrk/{args.context_file.name}", "-U", args.context_user]

    # Telemetry off: -silent stops ZAP's call-home telemetry, update checks and the packaged scan's
    # add-on downloads; user options are appended after it.
    cmd += ["-z", f"-silent {args.zap_options}" if args.zap_options else "-silent"]
    return cmd


def prepare_env(args) -> dict:
    env = dict(os.environ)
    if args.auth_type not in ("bearer", "header"):
        return env

    secret = os.getenv(args.token_env or "")
    if not secret:
        print(f"Error: environment variable {args.token_env!r} is not set", file=sys.stderr)
        sys.exit(2)
    env["ZAP_AUTH_HEADER_VALUE"] = f"Bearer {secret}" if args.auth_type == "bearer" else secret
    env["ZAP_AUTH_HEADER"] = args.header_name
    # Scope the header to the target host so it is not sent to third parties.
    env["ZAP_AUTH_HEADER_SITE"] = urlparse(args.target).netloc
    return env


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OWASP ZAP authenticated scanning (Docker)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Bearer token (token read from $API_TOKEN, sent only to the target host)
  %(prog)s --target https://api.example.com --auth-type bearer --token-env API_TOKEN --confirm-authorized

  # Custom header, passive baseline scan only
  %(prog)s --target https://app.example.com --auth-type header --header-name X-API-Key \\
           --token-env APP_KEY --passive

  # Form/HTTP auth with a context exported from ZAP desktop
  %(prog)s --target https://app.example.com --auth-type form \\
           --context-file app.context --context-user testuser --confirm-authorized
""",
    )
    parser.add_argument("-t", "--target", required=True, help="Target application URL")
    parser.add_argument("--auth-type", required=True, choices=["bearer", "header", "form", "http"],
                        help="Authentication method")
    parser.add_argument("--token-env", help="Environment variable holding the token/header value (bearer, header)")
    parser.add_argument("--header-name", default="Authorization",
                        help="Header to set for --auth-type header/bearer (default: Authorization)")
    parser.add_argument("--context-file", type=Path,
                        help="ZAP context exported from ZAP desktop with authentication and a user (form, http)")
    parser.add_argument("--context-user", help="User name defined in the context file (form, http)")
    parser.add_argument("--passive", action="store_true",
                        help="Run the passive baseline scan instead of the active full scan")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="Required for active scans: confirms you are authorized to attack the target")
    parser.add_argument("-z", "--zap-options", help='Extra ZAP options, e.g. "-config scanner.threadPerHost=1"')
    parser.add_argument("-o", "--output", default="authenticated-scan-report.html",
                        help="HTML report path; the JSON report is written next to it")
    parser.add_argument("--zap-image", default=ZAP_IMAGE,
                        help=f"ZAP Docker image; pin a digest in CI (default: {ZAP_IMAGE})")
    args = parser.parse_args()

    if urlparse(args.target).scheme not in ("http", "https"):
        parser.error("--target must be an http(s) URL")
    if args.auth_type in ("bearer", "header") and not args.token_env:
        parser.error("--token-env is required for bearer/header authentication")
    if args.auth_type in ("form", "http"):
        if not (args.context_file and args.context_user):
            parser.error("form/http authentication needs --context-file and --context-user "
                         "(configure and export the context in ZAP desktop)")
        if not args.context_file.is_file():
            parser.error(f"context file not found: {args.context_file}")
    if not args.passive and not args.confirm_authorized:
        parser.error("active scans attack the target: pass --confirm-authorized, or use --passive")
    if not shutil.which("docker"):
        print("Error: docker is required", file=sys.stderr)
        return 2

    output = Path(args.output).resolve()
    work_dir = output.parent
    work_dir.mkdir(parents=True, exist_ok=True)
    if args.auth_type in ("form", "http"):
        staged = work_dir / args.context_file.name
        if staged.resolve() != args.context_file.resolve():
            shutil.copy2(args.context_file, staged)
            staged.chmod(0o600)

    cmd = build_command(args, work_dir)
    print(f"[*] {'Passive' if args.passive else 'Active'} ZAP scan of {args.target} ({args.auth_type} auth)")
    try:
        rc = subprocess.run(cmd, env=prepare_env(args), check=False).returncode
    except KeyboardInterrupt:
        return 130
    finally:
        if args.auth_type in ("form", "http"):
            staged = work_dir / args.context_file.name
            if staged.resolve() != args.context_file.resolve():
                staged.unlink(missing_ok=True)

    # ZAP packaged scans: 0 pass, 1 FAIL alerts, 2 WARN alerts, 3 other failure
    labels = {0: "passed", 1: "FAIL-level alerts found", 2: "WARN-level alerts found"}
    print(f"[*] Scan finished: {labels.get(rc, f'error (exit {rc})')}")
    print(f"[*] Reports: {output} and {output.with_suffix('.json')}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
