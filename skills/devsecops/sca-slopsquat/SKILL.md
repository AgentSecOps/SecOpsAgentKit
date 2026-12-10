---
name: sca-slopsquat
description: >
  Pre-install verification of npm and PyPI dependencies against slopsquatting (LLM-hallucinated
  package names registered by attackers), typosquatting, malicious packages and dependency
  confusion. Checks that each package and version exists, its age, release count, downloads,
  source repository, npm install scripts, OSV malicious-package (MAL) advisories, and edit distance
  to popular packages. Use when: (1) an AI agent or developer is about to add or install a
  dependency, (2) reviewing pull requests that add dependencies (diff mode), (3) auditing
  requirements.txt, pyproject.toml or package.json, (4) checking internal package names for
  dependency confusion, (5) gating CI on hallucinated or suspicious packages.
version: 0.1.0
maintainer: asrour
category: devsecops
tags: [slopsquatting, typosquatting, supply-chain, dependency-confusion, npm, pypi, osv, sca, ai-agents]
frameworks: [OWASP, CWE, NIST]
dependencies:
  tools: [python3]
  network: [registry.npmjs.org, api.npmjs.org, pypi.org, pypistats.org, api.osv.dev]
references:
  - https://osv.dev/
  - https://docs.pypi.org/api/json/
  - https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md
---

# Dependency Verification Against Slopsquatting

## Overview

Code-generating models suggest package names that don't exist, and repeat the same invented names
across sessions. Attackers register those names ("slopsquatting"), alongside classic typosquats
and copies of internal names (dependency confusion). A package manager installs whatever answers
to the name, and npm install scripts run at install time.

`scripts/check_packages.py` (Python stdlib only) answers, per package: does it exist, does the
requested version exist, is it known malicious (OSV `MAL-` advisories), and does it look like a
fresh look-alike (age, releases, downloads, repository link, install scripts, edit distance to a
popular package). It covers npm and PyPI direct dependencies.

## Quick Start

```bash
# Before installing anything an agent suggested
scripts/check_packages.py pypi:fastapi-jwt-auth2 npm:react-hook-form@7.54.2

# Whole manifests
scripts/check_packages.py --requirements requirements.txt --package-json package.json --verbose
```

| Severity | Rules | Action |
|---|---|---|
| critical | `not-found`, `known-malicious` | Don't install. Remove the reference; find the real package name from official docs |
| high | `version-not-found`, `unpublished`, `internal-name-public`, any 3 weak signals together | Block until reviewed |
| medium | `typosquat`, `install-script`, `new-package` | Confirm the intended package and read its source |
| low | `few-releases`, `low-downloads`, `no-source-repo`, `internal-name-unclaimed` | Context for review |

Exit code 1 when a finding is at or above `--fail-on` (default `high`) **or** a lookup failed:
an unverified package is not a clean package.

## Core Workflows

### Workflow 1: Agent Pre-Install Check

Run this before every `npm install <pkg>`, `pip install <pkg>`, `uv add`, `poetry add` or manifest
edit that introduces a package name the user did not type themselves:

1. `scripts/check_packages.py <ecosystem>:<name>[@|==version]`
2. On `not-found`: say the package doesn't exist; don't install a similarly named package and don't
   publish one; look up the library's documented install name
3. On `typosquat`: compare with the suggested popular package; use the popular one unless the user
   confirms otherwise
4. On `install-script` or `new-package`: read the package's install script and entry point before
   installing; prefer `npm install --ignore-scripts` while reviewing
5. Pin the exact version that was checked

### Workflow 2: Pull Request Diff Mode

Only dependencies added since the base branch are looked up, so the check stays fast on large
manifests:

```bash
git fetch origin main
scripts/check_packages.py --diff-base origin/main \
  --requirements requirements.txt --pyproject pyproject.toml --package-json package.json \
  --format sarif --output slopsquat.sarif --fail-on high
```

A manifest that doesn't exist at the base ref counts as entirely new.

```yaml
# .github/workflows/dependency-check.yml
name: Dependency verification
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  slopsquat:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - name: Check new dependencies
        run: |
          python scripts/check_packages.py --diff-base "origin/${GITHUB_BASE_REF}" \
            --requirements requirements.txt --package-json package.json \
            --format sarif --output slopsquat.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: slopsquat.sarif
```

Copy `check_packages.py` and the `assets/` lists into the repository (keep them side by side as
`scripts/` and `assets/`, or adjust `ASSETS` in the script).

### Workflow 3: Dependency Confusion Check for Internal Names

```bash
scripts/check_packages.py --package-json package.json --internal '@acme/*' --internal 'acme-*'
```

- `internal-name-public` (high): someone owns that name publicly. Check which registry your
  clients resolve it from (`npm config get @acme:registry`, `pip config list`, `--index-url` vs
  `--extra-index-url`) and what the public package does
- `internal-name-unclaimed` (low): register a placeholder or move the package under a scope you
  own; with pip, use `--index-url` to the private index (not `--extra-index-url`)

### Workflow 4: Full Manifest Audit

```bash
scripts/check_packages.py --requirements requirements.txt --pyproject pyproject.toml \
  --package-json package.json --format json --output deps-verification.json --fail-on medium
```

Transitive dependencies are not checked. For malicious-package advisories across lockfiles, run
OSV-Scanner (`osv-scanner scan source -r .`), and the `sca-trivy` / `container-grype` skills for
CVEs.

## Tuning

- `--min-age-days` (default 90): lower for fast-moving internal ecosystems, raise for regulated
  environments
- `--no-downloads`: skip npm download counts and pypistats (pypistats rate-limits bursts)
- Typosquat targets come from `assets/popular-npm.txt` and `assets/popular-pypi.txt`; add your
  organization's most used packages to cover look-alikes of them
- False positive `typosquat` on a real, established package (e.g. `request` vs `requests`): check
  age, downloads and repository in `--verbose` output and accept it in review

## Security Considerations

- **Sensitive data handling**: only package names (and for OSV, name plus ecosystem) are sent to
  the public registries and OSV. Internal names marked `--internal` are still looked up publicly,
  which is the point of the dependency-confusion check; skip them if even the names are
  confidential
- **Access control**: no credentials are used or needed; run behind the corporate proxy if direct
  egress is blocked (`HTTPS_PROXY` is honored)
- **Audit logging**: keep the JSON or SARIF report with the pull request that added the dependency;
  record who approved medium findings
- **Safe defaults**: lookup errors fail the gate; `not-found` is critical even if the name looks
  harmless, because a name can be registered after you check it. Pin exact versions and commit
  lockfiles
- **Compliance**: supports NIST SP 800-218 (SSDF) PW.4 / PS.3, NIST SP 800-161 supply-chain risk
  management, SOC 2 CC8.1 change management and PCI DSS 4.0 Req 6.3.2 (software component inventory)

## Bundled Resources

### Scripts (`scripts/`)

- `check_packages.py` - Registry, OSV and similarity checks for npm and PyPI packages; package
  specs, requirements.txt, package.json (incl. `npm:` aliases) and pyproject.toml (PEP 621,
  dependency groups, Poetry); `--diff-base` for pull requests; text, JSON or SARIF

### Assets (`assets/`)

- `popular-npm.txt`, `popular-pypi.txt` - Typosquat comparison targets (widely used packages)

## Integration Points

- **mcp-agent-scan**: verify MCP server packages before pinning `npx`/`uvx` launchers
- **sca-trivy / container-grype / sca-blackduck**: known vulnerabilities and licenses once a
  package is verified
- **sbom-syft**: inventory of what was installed
- **reviewdog**: post SARIF findings as pull request comments
- **vuln-defectdojo**: import SARIF (`SARIF` parser)

## Troubleshooting

- **`lookup error` / exit 1 with no findings**: registry unreachable or rate-limited; rerun, or use
  `--no-downloads` to drop the pypistats call
- **Private registry packages reported `not-found`**: mark them with `--internal`
- **`--diff-base` reports everything**: the ref is missing (shallow clone); `git fetch origin
  <base>` or use `fetch-depth: 0`
- **pyproject.toml rejected**: needs Python 3.11+ (tomllib)

## References

- [OSV API](https://google.github.io/osv.dev/api/) and [malicious packages dataset](https://github.com/ossf/malicious-packages)
- [PyPI JSON API](https://docs.pypi.org/api/json/), [npm registry API](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md)
- [CWE-1357: Reliance on Insufficiently Trustworthy Component](https://cwe.mitre.org/data/definitions/1357.html)
- [OWASP Top 10 for LLM Applications 2025 - LLM03 Supply Chain](https://genai.owasp.org/llm-top-10/)
