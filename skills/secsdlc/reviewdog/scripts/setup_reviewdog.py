#!/usr/bin/env python3
"""
reviewdog installation and CI configuration generator.

- --install downloads a pinned reviewdog release and verifies it against the
  release's checksums.txt before installing it into --bin-dir.
- --generate-config writes a GitHub Actions workflow or a GitLab CI job that
  feeds SARIF from each scanner to reviewdog. Actions are pinned to commit
  SHAs, and secret scanners always run with --redact because reviewdog posts
  findings as pull request comments.
"""

import argparse
import hashlib
import io
import platform
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path
from typing import List

REVIEWDOG_VERSION = "0.21.3"
RELEASE_URL = f"https://github.com/reviewdog/reviewdog/releases/download/v{REVIEWDOG_VERSION}"
CHECKOUT_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1"
SETUP_PYTHON_ACTION = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0  # v7.1.0"
REVIEWDOG_ACTION = "reviewdog/action-setup@d8a7baabd7f3e8544ee4dbde3ee41d0011c3a93f  # v1.5.0"
GITLEAKS_IMAGE = "ghcr.io/gitleaks/gitleaks:v8.30.1"


def detect_ci_platform() -> str:
    cwd = Path.cwd()
    if (cwd / ".github" / "workflows").exists():
        return "github"
    if (cwd / ".gitlab-ci.yml").exists():
        return "gitlab"
    return "unknown"


def asset_name() -> str:
    system = {"darwin": "Darwin", "linux": "Linux"}.get(platform.system().lower())
    machine = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(
        platform.machine().lower())
    if not system or not machine:
        raise RuntimeError(f"unsupported platform {platform.system()}/{platform.machine()}; "
                           "download manually from the reviewdog releases page")
    return f"reviewdog_{REVIEWDOG_VERSION}_{system}_{machine}.tar.gz"


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as resp:
        return resp.read()


def install_reviewdog(bin_dir: Path) -> bool:
    try:
        name = asset_name()
        print(f"Downloading {name}...")
        checksums = fetch(f"{RELEASE_URL}/checksums.txt").decode()
        expected = next((line.split()[0] for line in checksums.splitlines()
                         if line.strip().endswith(name)), None)
        if not expected:
            print(f"Error: {name} not listed in checksums.txt", file=sys.stderr)
            return False
        archive = fetch(f"{RELEASE_URL}/{name}")
        actual = hashlib.sha256(archive).hexdigest()
        if actual != expected:
            print(f"Error: checksum mismatch for {name} (expected {expected}, got {actual})", file=sys.stderr)
            return False
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            member = tar.getmember("reviewdog")
            data = tar.extractfile(member).read()
    except (OSError, RuntimeError, KeyError) as e:
        print(f"Error installing reviewdog: {e}", file=sys.stderr)
        return False

    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / "reviewdog"
    target.write_bytes(data)
    target.chmod(0o755)
    print(f"Installed reviewdog {REVIEWDOG_VERSION} (sha256 verified) to {target}")
    if shutil.which("reviewdog") != str(target):
        print(f"Note: add {bin_dir} to PATH")
    return True


GITHUB_STEPS = {
    "bandit": """
      - name: Bandit SAST
        run: |
          pip install "bandit[sarif]"
          bandit -r . -q -f sarif -o bandit.sarif || true
          reviewdog -f=sarif -name="Bandit" -reporter=github-pr-review -filter-mode=added -fail-level=error < bandit.sarif""",
    "semgrep": """
      - name: Semgrep SAST
        run: |
          pip install semgrep
          semgrep scan --config p/security-audit --metrics=off --disable-version-check --sarif --output semgrep.sarif
          reviewdog -f=sarif -name="Semgrep" -reporter=github-pr-review -filter-mode=added -fail-level=error < semgrep.sarif""",
    "gitleaks": f"""
      - name: Gitleaks secret scan (redacted)
        run: |
          docker run --rm -v "$PWD:/repo" {GITLEAKS_IMAGE} dir /repo --redact --no-banner \\
            --exit-code 0 --report-format sarif --report-path /repo/gitleaks.sarif
          reviewdog -f=sarif -name="Gitleaks" -reporter=github-pr-review -filter-mode=added -fail-level=any < gitleaks.sarif""",
    "hadolint": """
      - name: Hadolint
        run: |
          git ls-files -z | grep -zE '(^|/)Dockerfile[^/]*$' | xargs -0 -r docker run --rm -i -v "$PWD:/work" -w /work \\
            hadolint/hadolint:v2.16.1 hadolint --no-fail -f sarif > hadolint.sarif
          [ -s hadolint.sarif ] && reviewdog -f=sarif -name="Hadolint" -reporter=github-pr-review -filter-mode=added < hadolint.sarif || true""",
    "checkov": """
      - name: Checkov IaC
        run: |
          pip install checkov
          checkov --skip-download -d . -o sarif --output-file-path . --quiet --compact || true
          reviewdog -f=sarif -name="Checkov" -reporter=github-pr-review -filter-mode=added -fail-level=error < results_sarif.sarif""",
}


def generate_github_workflow(tools: List[str]) -> str:
    steps = "".join(GITHUB_STEPS[t] for t in tools)
    return f"""name: Security Review with reviewdog

on:
  pull_request:

permissions:
  contents: read

jobs:
  security-review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
      checks: write
    env:
      REVIEWDOG_GITHUB_API_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
    steps:
      - uses: {CHECKOUT_ACTION}
        with:
          fetch-depth: 0
      - uses: {SETUP_PYTHON_ACTION}
        with:
          python-version: "3.12"
      - uses: {REVIEWDOG_ACTION}
        with:
          reviewdog_version: v{REVIEWDOG_VERSION}
{steps}
"""


def generate_gitlab_ci(tools: List[str]) -> str:
    supported = [t for t in tools if t in ("bandit", "semgrep", "checkov")]
    skipped = sorted(set(tools) - set(supported))
    installs = {"bandit": '"bandit[sarif]"', "semgrep": "semgrep", "checkov": "checkov"}
    commands = {
        "bandit": 'bandit -r . -q -f sarif -o bandit.sarif || true\n'
                  '      reviewdog -f=sarif -name=Bandit -reporter=gitlab-mr-discussion -filter-mode=added -fail-level=error < bandit.sarif',
        "semgrep": 'semgrep scan --config p/security-audit --metrics=off --disable-version-check --sarif --output semgrep.sarif\n'
                   '      reviewdog -f=sarif -name=Semgrep -reporter=gitlab-mr-discussion -filter-mode=added -fail-level=error < semgrep.sarif',
        "checkov": 'checkov --skip-download -d . -o sarif --output-file-path . --quiet --compact || true\n'
                   '      reviewdog -f=sarif -name=Checkov -reporter=gitlab-mr-discussion -filter-mode=added -fail-level=error < results_sarif.sarif',
    }
    asset = f"reviewdog_{REVIEWDOG_VERSION}_Linux_x86_64.tar.gz"
    note = f"# Not generated for GitLab: {', '.join(skipped)} (run them as separate jobs)\n" if skipped else ""
    script = "".join(f"    - |\n      {commands[t]}\n" for t in supported)
    pip = " ".join(installs[t] for t in supported)
    return f"""{note}security_review:
  stage: test
  image: python:3.12
  variables:
    REVIEWDOG_VERSION: "{REVIEWDOG_VERSION}"
  before_script:
    # reviewdog is a Go binary: install the pinned release and verify it against checksums.txt
    - curl -sSfLO "{RELEASE_URL}/{asset}"
    - curl -sSfLO "{RELEASE_URL}/checksums.txt"
    - grep " {asset}$" checksums.txt | sha256sum -c -
    - tar -xzf "{asset}" -C /usr/local/bin reviewdog
    - pip install {pip}
  script:
{script}  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  # REVIEWDOG_GITLAB_API_TOKEN must be set as a masked CI/CD variable
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Install reviewdog and generate CI configuration")
    parser.add_argument("--install", action="store_true", help="Install the pinned reviewdog release")
    parser.add_argument("--bin-dir", type=Path, default=Path.home() / ".local" / "bin",
                        help="Install directory (default: ~/.local/bin)")
    parser.add_argument("--generate-config", action="store_true", help="Generate CI/CD configuration")
    parser.add_argument("--platform", choices=["github", "gitlab", "auto"], default="auto")
    parser.add_argument("--tools", nargs="+", choices=sorted(GITHUB_STEPS), default=["bandit", "semgrep"])
    parser.add_argument("--output", type=Path, help="Output path for the generated config")
    parser.add_argument("--force", action="store_true", help="Overwrite an existing config file")
    args = parser.parse_args()

    if not args.install and not args.generate_config:
        parser.print_help()
        return 1

    if args.install and not install_reviewdog(args.bin_dir):
        return 1

    if args.generate_config:
        ci = detect_ci_platform() if args.platform == "auto" else args.platform
        if ci == "github":
            config = generate_github_workflow(args.tools)
            output = args.output or Path(".github/workflows/reviewdog.yml")
        elif ci == "gitlab":
            config = generate_gitlab_ci(args.tools)
            output = args.output or Path(".gitlab-ci-reviewdog.yml")
        else:
            print("Could not detect the CI platform; pass --platform github|gitlab", file=sys.stderr)
            return 1
        if output.exists() and not args.force:
            print(f"Error: {output} exists; pass --force to overwrite", file=sys.stderr)
            return 1
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(config)
        print(f"Wrote {ci} configuration to {output}")
        if ci == "gitlab":
            print("Include it from .gitlab-ci.yml with: include: - local: .gitlab-ci-reviewdog.yml")
    return 0


if __name__ == "__main__":
    sys.exit(main())
