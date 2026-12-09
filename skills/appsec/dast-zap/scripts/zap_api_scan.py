#!/usr/bin/env python3
"""
OWASP ZAP API Scanner

Runs zap-api-scan.py (Docker) against OpenAPI, SOAP or GraphQL APIs.

- openapi/soap: the definition file is the scan target; --target overrides
  the host in the definition (zap-api-scan.py -O).
- graphql: --target is the GraphQL endpoint and the schema file is passed
  with --schema.

Authentication headers are read from an environment variable and passed to
ZAP through ZAP_AUTH_HEADER* variables, never as command-line arguments.
API scans send active attack traffic: only scan APIs you are authorized to test.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

ZAP_IMAGE = "zaproxy/zap-stable"


def validate_spec(spec: Path, fmt: str) -> bool:
    if not spec.is_file():
        print(f"Error: specification not found: {spec}", file=sys.stderr)
        return False
    if fmt != "openapi":
        return True
    try:
        text = spec.read_text()
        if spec.suffix in (".yaml", ".yml"):
            import yaml
            doc = yaml.safe_load(text)
        else:
            doc = json.loads(text)
    except Exception as e:  # noqa: BLE001 - any parse failure is a bad spec
        print(f"Error: failed to parse OpenAPI spec: {e}", file=sys.stderr)
        return False
    if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
        print("Error: not an OpenAPI/Swagger document (missing version field)", file=sys.stderr)
        return False
    return True


def summarize(json_report: Path) -> None:
    try:
        report = json.loads(json_report.read_text())
    except (OSError, json.JSONDecodeError) as e:
        print(f"Warning: could not read {json_report}: {e}", file=sys.stderr)
        return
    counts = {}
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            risk = alert.get("riskdesc", alert.get("risk", "Unknown")).split(" ")[0]
            counts[risk] = counts.get(risk, 0) + 1
    print("Findings by risk:", ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "none")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OWASP ZAP API scanner for OpenAPI, SOAP and GraphQL",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --format openapi --spec openapi.yaml --target https://api.example.com --confirm-authorized
  %(prog)s --format graphql --spec schema.graphql --target https://api.example.com/graphql --confirm-authorized
  API_TOKEN=... %(prog)s --format openapi --spec api.yaml --target https://api.example.com \\
      --auth-env API_TOKEN --auth-scheme Bearer --confirm-authorized
""",
    )
    parser.add_argument("-f", "--format", required=True, choices=["openapi", "soap", "graphql"])
    parser.add_argument("-d", "--spec", type=Path, required=True,
                        help="API definition (OpenAPI/WSDL) or GraphQL schema file")
    parser.add_argument("-t", "--target", required=True,
                        help="API base URL (openapi/soap: overrides the host in the spec) or GraphQL endpoint")
    parser.add_argument("-r", "--report", type=Path, default=Path("api-scan-report.html"),
                        help="HTML report path; JSON report is written next to it")
    parser.add_argument("--auth-env", help="Environment variable holding the auth header value")
    parser.add_argument("--auth-scheme", default="", help='Prefix for the header value, e.g. "Bearer"')
    parser.add_argument("--auth-header", default="Authorization", help="Header name (default: Authorization)")
    parser.add_argument("--rules", type=Path, help="ZAP rules config (.tsv) to IGNORE/INFO/FAIL alerts")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="Required: confirms you are authorized to actively scan the target")
    parser.add_argument("--zap-image", default=ZAP_IMAGE, help="ZAP Docker image; pin a digest in CI")
    parser.add_argument("-z", "--zap-options", help='Extra ZAP options, e.g. "-config scanner.threadPerHost=1"')
    args = parser.parse_args()

    if urlparse(args.target).scheme not in ("http", "https"):
        parser.error("--target must be an http(s) URL")
    if not args.confirm_authorized:
        parser.error("API scans actively attack the target: pass --confirm-authorized")
    if not validate_spec(args.spec, args.format):
        return 2
    if args.rules and not args.rules.is_file():
        parser.error(f"rules file not found: {args.rules}")
    if not shutil.which("docker"):
        print("Error: docker is required", file=sys.stderr)
        return 2

    report = args.report.resolve()
    work = report.parent
    work.mkdir(parents=True, exist_ok=True)
    staged = []
    for src in filter(None, (args.spec, args.rules)):
        dst = work / src.name
        if dst.resolve() != src.resolve():
            shutil.copy2(src, dst)
            staged.append(dst)

    env = dict(os.environ)
    cmd = ["docker", "run", "--rm", "-v", f"{work}:/zap/wrk/:rw"]
    if args.auth_env:
        value = os.getenv(args.auth_env)
        if not value:
            print(f"Error: environment variable {args.auth_env!r} is not set", file=sys.stderr)
            return 2
        env["ZAP_AUTH_HEADER_VALUE"] = f"{args.auth_scheme} {value}".strip()
        env["ZAP_AUTH_HEADER"] = args.auth_header
        env["ZAP_AUTH_HEADER_SITE"] = urlparse(args.target).netloc
        cmd += ["-e", "ZAP_AUTH_HEADER_VALUE", "-e", "ZAP_AUTH_HEADER", "-e", "ZAP_AUTH_HEADER_SITE"]

    cmd += [args.zap_image, "zap-api-scan.py", "-f", args.format]
    if args.format == "graphql":
        cmd += ["-t", args.target, "--schema", f"/zap/wrk/{args.spec.name}"]
    else:
        cmd += ["-t", f"/zap/wrk/{args.spec.name}", "-O", args.target]
    json_report = report.with_suffix(".json")
    cmd += ["-r", report.name, "-J", json_report.name]
    if args.rules:
        cmd += ["-c", args.rules.name]
    # Telemetry off: -silent stops ZAP's call-home telemetry, update checks and the packaged scan's
    # add-on downloads; user options are appended after it.
    cmd += ["-z", f"-silent {args.zap_options}" if args.zap_options else "-silent"]

    print(f"[*] ZAP {args.format} API scan of {args.target}")
    try:
        rc = subprocess.run(cmd, env=env, check=False).returncode
    except KeyboardInterrupt:
        return 130
    finally:
        for path in staged:
            path.unlink(missing_ok=True)

    if json_report.exists():
        summarize(json_report)
    # zap-api-scan.py: 0 pass, 1 FAIL alerts, 2 WARN alerts, 3 other failure
    print(f"[*] Reports: {report}, {json_report} (exit {rc})")
    return rc


if __name__ == "__main__":
    sys.exit(main())
