#!/usr/bin/env python3
"""
Verify that dependencies exist and look legitimate before installing them (slopsquatting and
typosquatting check for npm and PyPI).

LLM coding agents invent plausible package names; attackers register those names. For every
package this script asks the public registry and OSV, and reports:

  not-found              package does not exist (hallucinated name; never install it)        critical
  known-malicious        OSV has a MAL- advisory for the package                              critical
  version-not-found      requested version does not exist                                     high
  unpublished            all versions unpublished (npm) or yanked (PyPI)                       high
  internal-name-public   a name listed as internal exists on the public registry
                         (dependency confusion)                                               high
  typosquat              name is one or two edits from, or an affix variant of, a popular
                         package                                                              medium
  install-script         npm preinstall/install/postinstall script in the latest version      medium
  new-package            first release younger than --min-age-days                            medium
  few-releases           one published version                                                low
  low-downloads          fewer than 100 downloads last week (npm) or last month (PyPI)        low
  no-source-repo         no repository link in the metadata                                   low
  internal-name-unclaimed internal name not registered publicly (claim it or scope it)        low

Three or more of typosquat/new-package/few-releases/low-downloads/no-source-repo/install-script on
one package raise it to high.

Network: package names are sent to registry.npmjs.org, api.npmjs.org, pypi.org, pypistats.org and
api.osv.dev; nothing else from the manifests leaves the machine. Mark private names with --internal
so they are checked for dependency confusion instead of being treated as public packages.

Usage:
  check_packages.py npm:express pypi:requests==2.32.3 pypi:reqeusts
  check_packages.py --requirements requirements.txt --package-json package.json
  check_packages.py --pyproject pyproject.toml --diff-base origin/main      # only newly added deps
  check_packages.py --package-json package.json --internal '@acme/*' --format sarif --output deps.sarif

Exit codes: 0 = no finding at or above --fail-on, 1 = findings, 2 = usage or input error
"""

import argparse
import fnmatch
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11: --pyproject unavailable
    tomllib = None

SEVERITIES = ["info", "low", "medium", "high", "critical"]
RULES = {
    "not-found": ("critical", "CWE-1357", "Package does not exist on the public registry"),
    "known-malicious": ("critical", "CWE-506", "Package has an OSV malicious-package advisory"),
    "version-not-found": ("high", "CWE-1357", "Requested version does not exist"),
    "unpublished": ("high", "CWE-1357", "Package has no installable versions"),
    "internal-name-public": ("high", "CWE-427", "Internal package name exists on the public registry"),
    "typosquat": ("medium", "CWE-1357", "Name is close to a popular package"),
    "install-script": ("medium", "CWE-829", "Package runs a script at install time"),
    "new-package": ("medium", "CWE-1357", "Package is recently created"),
    "few-releases": ("low", "CWE-1357", "Package has a single release"),
    "low-downloads": ("low", "CWE-1357", "Package has very few downloads"),
    "no-source-repo": ("low", "CWE-1357", "Package metadata has no source repository"),
    "internal-name-unclaimed": ("low", "CWE-427", "Internal package name is unclaimed on the public registry"),
}
WEAK_SIGNALS = {"typosquat", "new-package", "few-releases", "low-downloads", "no-source-repo", "install-script"}
REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht", "git.")
ASSETS = Path(__file__).resolve().parent.parent / "assets"
UA = "SecOpsAgentKit-sca-slopsquat/0.1"
TIMEOUT = 15


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def fetch_json(url, data=None):
    """GET (or POST JSON) a URL. Returns (status, parsed JSON or None)."""
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"User-Agent": UA, "Accept": "application/json",
                                                          **({"Content-Type": "application/json"} if body else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310 - fixed registry hosts
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return 0, None


# ---------------------------------------------------------------------------
# Names and manifests
# ---------------------------------------------------------------------------

def normalize(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name.lower()


def parse_spec(spec):
    """'npm:pkg@1.0' / 'pypi:pkg==1.0' -> (ecosystem, name, version or None)."""
    eco, sep, rest = spec.partition(":")
    if not sep or eco not in ("npm", "pypi"):
        raise ValueError(f"'{spec}': prefix the name with npm: or pypi:")
    if eco == "pypi":
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==\s*([^\s;,]+))?", rest)
        if not m:
            raise ValueError(f"'{spec}': not a PyPI requirement")
        return eco, m.group(1), m.group(2)
    body = rest[1:] if rest.startswith("@") else rest
    name, _, version = body.partition("@")
    return eco, ("@" + name if rest.startswith("@") else name), (version or None)


def requirements_deps(path: Path, text: str):
    deps = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:", "file:", ".", "/")):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==\s*([^\s;,]+))?", line)
        if m and " @ " not in line:
            deps.append(("pypi", m.group(1), m.group(2), str(path), n))
    return deps


def package_json_deps(path: Path, text: str):
    data = json.loads(text)
    deps = []
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            if spec.startswith(("file:", "link:", "workspace:", "git", "http:", "https:", "github:", "portal:")) \
                    or "/" in spec and not spec.startswith("npm:"):
                continue
            if spec.startswith("npm:"):  # alias: "x": "npm:real-name@^1"
                _, name, spec = parse_spec(spec)
                spec = spec or ""
            version = spec if re.fullmatch(r"\d+\.\d+\.\d+([-+][\w.-]+)?", spec) else None
            line = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
            deps.append(("npm", name, version, str(path), line))
    return deps


def pyproject_deps(path: Path, text: str):
    if tomllib is None:
        raise ValueError("Python 3.11+ is needed for --pyproject")
    data = tomllib.loads(text)
    reqs = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        reqs += group
    for group in data.get("dependency-groups", {}).values():
        reqs += [r for r in group if isinstance(r, str)]
    poetry = data.get("tool", {}).get("poetry", {})
    reqs += [n for n in poetry.get("dependencies", {}) if n.lower() != "python"]
    lines = text.splitlines()
    deps = []
    for req in reqs:
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==\s*([^\s;,]+))?", req)
        if m:
            line = next((i for i, l in enumerate(lines, 1) if m.group(1) in l), 1)
            deps.append(("pypi", m.group(1), m.group(2), str(path), line))
    return deps


PARSERS = {"requirements": requirements_deps, "package_json": package_json_deps, "pyproject": pyproject_deps}


def manifest_deps(kind, path: Path, diff_base=None):
    deps = PARSERS[kind](path, path.read_text(encoding="utf-8"))
    if not diff_base:
        return deps
    show = subprocess.run(["git", "show", f"{diff_base}:./{path.name}"], capture_output=True, text=True,
                          cwd=path.resolve().parent, check=False)
    if show.returncode != 0:
        return deps  # file is new on this branch: every dependency is new
    old = {(e, normalize(e, n)) for e, n, *_ in PARSERS[kind](path, show.stdout)}
    return [d for d in deps if (d[0], normalize(d[0], d[1])) not in old]


# ---------------------------------------------------------------------------
# Similarity
# ---------------------------------------------------------------------------

def osa_distance(a, b, limit=3):
    """Optimal string alignment distance (Damerau-Levenshtein without repeated transpositions)."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


AFFIX_RE = re.compile(r"^(python-?|py-?|node-?|js-?)|(-?python|-?py|-?js|-?node|-?dev|-?lib|-?sdk|[0-9])$")


def load_popular(ecosystem):
    path = ASSETS / f"popular-{ecosystem}.txt"
    if not path.is_file():
        return set()
    return {normalize(ecosystem, line.strip()) for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")}


def typo_target(ecosystem, name, popular):
    n = normalize(ecosystem, name)
    if n in popular:
        return None
    bare = re.sub(r"^@[^/]+/", "", n)
    squashed = re.sub(r"[-_.]", "", AFFIX_RE.sub("", bare))
    for p in sorted(popular):
        p_bare = re.sub(r"^@[^/]+/", "", p)
        if len(p_bare) <= 3:
            continue
        if squashed == re.sub(r"[-_.]", "", p_bare) and bare != p_bare:
            return p
        if osa_distance(n, p, 2) <= (1 if len(p) <= 6 else 2):
            return p
    return None


# ---------------------------------------------------------------------------
# Registry checks
# ---------------------------------------------------------------------------

def parse_time(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def check_npm(name, version, use_downloads):
    status, doc = fetch_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")
    if status == 404:
        return {"exists": False}
    if status != 200 or not isinstance(doc, dict):
        return {"error": f"registry returned {status or 'no response'}"}
    times = doc.get("time") or {}
    versions = doc.get("versions") or {}
    info = {"exists": True, "created": parse_time(times.get("created")), "releases": len(versions),
            "unpublished": bool(times.get("unpublished")) or not versions,
            "version_exists": None if not version else version in versions,
            "repo": json.dumps(doc.get("repository") or "") + str(doc.get("homepage") or ""),
            "maintainers": [m.get("name") for m in doc.get("maintainers") or [] if isinstance(m, dict)]}
    latest = versions.get((doc.get("dist-tags") or {}).get("latest", ""), {})
    info["install_scripts"] = sorted(k for k in (latest.get("scripts") or {})
                                     if k in ("preinstall", "install", "postinstall"))
    if use_downloads:
        s, dl = fetch_json(f"https://api.npmjs.org/downloads/point/last-week/{name}")
        info["downloads"] = dl.get("downloads") if s == 200 and isinstance(dl, dict) else None
        info["downloads_period"] = "last week"
    return info


def check_pypi(name, version, use_downloads):
    status, doc = fetch_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    if status == 404:
        return {"exists": False}
    if status != 200 or not isinstance(doc, dict):
        return {"error": f"registry returned {status or 'no response'}"}
    releases = doc.get("releases") or {}
    uploads = [parse_time(f.get("upload_time_iso_8601")) for files in releases.values() for f in files]
    uploads = [u for u in uploads if u]
    live = [v for v, files in releases.items() if files and not all(f.get("yanked") for f in files)]
    meta = doc.get("info") or {}
    info = {"exists": True, "created": min(uploads) if uploads else None, "releases": len(live),
            "unpublished": not live, "version_exists": None if not version else version in releases,
            "repo": json.dumps(meta.get("project_urls") or {}) + str(meta.get("home_page") or ""),
            "maintainers": [x for x in (meta.get("author"), meta.get("maintainer")) if x], "install_scripts": []}
    if use_downloads:
        s, dl = fetch_json(f"https://pypistats.org/api/packages/{normalize('pypi', name)}/recent")
        info["downloads"] = (dl.get("data") or {}).get("last_month") if s == 200 and isinstance(dl, dict) else None
        info["downloads_period"] = "last month"
    return info


def osv_malicious(ecosystem, name):
    s, res = fetch_json("https://api.osv.dev/v1/query",
                        {"package": {"name": name, "ecosystem": "npm" if ecosystem == "npm" else "PyPI"}})
    if s != 200 or not isinstance(res, dict):
        return None
    return [v["id"] for v in res.get("vulns") or [] if str(v.get("id", "")).startswith("MAL-")]


def assess(dep, opts, popular):
    eco, name, version, file, line = dep
    findings = []

    def add(rule, detail):
        findings.append({"rule": rule, "severity": RULES[rule][0], "cwe": RULES[rule][1], "ecosystem": eco,
                         "package": name, "version": version, "detail": detail, "file": file, "line": line})

    internal = any(fnmatch.fnmatch(name, pat) for pat in opts.internal)
    info = (check_npm if eco == "npm" else check_pypi)(name, version, not opts.no_downloads)
    if info.get("error"):
        return findings, {"package": name, "ecosystem": eco, "error": info["error"]}
    if internal:
        if info["exists"]:
            add("internal-name-public", "an internal name resolves on the public registry; pin the private "
                                        "registry for this scope and check what the public package does")
        else:
            add("internal-name-unclaimed", "register a placeholder or use a scoped private registry")
        return findings, {"package": name, "ecosystem": eco, "internal": True, "exists": info["exists"]}
    if not info["exists"]:
        add("not-found", "no such package: likely a hallucinated or mistyped name; do not create or install it")
        return findings, {"package": name, "ecosystem": eco, "exists": False}

    mal = osv_malicious(eco, name)
    if mal:
        add("known-malicious", ", ".join(mal))
    if info["unpublished"]:
        add("unpublished", "no installable versions")
    if info["version_exists"] is False:
        add("version-not-found", f"version {version} is not published")
    target = typo_target(eco, name, popular)
    if target:
        add("typosquat", f"close to popular package '{target}'")
    if info.get("install_scripts"):
        add("install-script", f"latest version defines {', '.join(info['install_scripts'])}")
    created = info.get("created")
    age = (datetime.now(timezone.utc) - created).days if created else None
    if age is not None and age < opts.min_age_days:
        add("new-package", f"first published {age} days ago ({created.date()})")
    if info["releases"] <= 1:
        add("few-releases", f"{info['releases']} release(s)")
    dl = info.get("downloads")
    if dl is not None and dl < 100:
        add("low-downloads", f"{dl} downloads {info['downloads_period']}")
    if not any(h in info["repo"] for h in REPO_HOSTS):
        add("no-source-repo", "no repository URL in the registry metadata")

    weak = [f for f in findings if f["rule"] in WEAK_SIGNALS]
    if len(weak) >= 3:
        for f in weak:
            f["severity"] = "high"
    summary = {"package": name, "ecosystem": eco, "exists": True, "age_days": age, "releases": info["releases"],
               "downloads": dl, "maintainers": info["maintainers"][:5]}
    return findings, summary


def to_sarif(findings):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = [{"id": r, "shortDescription": {"text": RULES[r][2]}, "properties": {"cwe": RULES[r][1]}}
             for r in sorted({f["rule"] for f in findings})]
    results = []
    for f in findings:
        res = {"ruleId": f["rule"], "level": level[f["severity"]],
               "message": {"text": f"{f['ecosystem']}:{f['package']} - {f['detail']}"}}
        if f["file"]:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                      "region": {"startLine": f["line"]}}}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "check_packages", "rules": rules}}, "results": results}]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Check that npm/PyPI packages exist and look legitimate",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("packages", nargs="*", help="npm:<name>[@version] or pypi:<name>[==version]")
    ap.add_argument("--requirements", type=Path, action="append", default=[], help="requirements.txt (repeatable)")
    ap.add_argument("--package-json", type=Path, action="append", default=[], help="package.json (repeatable)")
    ap.add_argument("--pyproject", type=Path, action="append", default=[], help="pyproject.toml (repeatable)")
    ap.add_argument("--diff-base", help="Git ref: only check dependencies added since this ref")
    ap.add_argument("--internal", action="append", default=[], help="Glob of internal package names (repeatable)")
    ap.add_argument("--min-age-days", type=int, default=90, help="Flag packages younger than this (default: 90)")
    ap.add_argument("--no-downloads", action="store_true", help="Skip download-count lookups")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", type=Path)
    ap.add_argument("--fail-on", choices=SEVERITIES[1:] + ["none"], default="high")
    ap.add_argument("--verbose", action="store_true")
    opts = ap.parse_args()

    deps = []
    try:
        for spec in opts.packages:
            eco, name, version = parse_spec(spec)
            deps.append((eco, name, version, "", 0))
        for kind, paths in (("requirements", opts.requirements), ("package_json", opts.package_json),
                            ("pyproject", opts.pyproject)):
            for path in paths:
                deps += manifest_deps(kind, path, opts.diff_base)
    except (ValueError, OSError, json.JSONDecodeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    if not deps:
        print("No packages to check", file=sys.stderr)
        return 0 if (opts.diff_base or opts.requirements or opts.package_json or opts.pyproject) else 2

    unique = {}
    for d in deps:
        unique.setdefault((d[0], normalize(d[0], d[1]), d[2]), d)
    popular = {"npm": load_popular("npm"), "pypi": load_popular("pypi")}
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda d: assess(d, opts, popular[d[0]]), unique.values()))
    findings = [f for fs, _ in results for f in fs]
    summaries = [s for _, s in results]
    errors = [s for s in summaries if s.get("error")]
    findings.sort(key=lambda f: (-SEVERITIES.index(f["severity"]), f["package"]))

    if opts.format == "json":
        report = json.dumps({"packages": summaries, "findings": findings}, indent=2, default=str)
    elif opts.format == "sarif":
        report = json.dumps(to_sarif(findings), indent=2)
    else:
        lines = [f"Checked {len(unique)} package(s): {len(findings)} finding(s), {len(errors)} lookup error(s)"]
        for f in findings:
            where = f"  ({f['file']}:{f['line']})" if f["file"] else ""
            lines.append(f"  [{f['severity'].upper():<8}] {f['rule']:<22} {f['ecosystem']}:{f['package']} - "
                         f"{f['detail']}{where}")
        for e in errors:
            lines.append(f"  [ERROR   ] {e['ecosystem']}:{e['package']} - {e['error']}")
        if opts.verbose:
            for s in summaries:
                if s.get("exists"):
                    lines.append(f"  {s['ecosystem']}:{s['package']}: age {s['age_days']}d, {s['releases']} "
                                 f"releases, downloads {s['downloads']}, maintainers {s['maintainers']}")
        report = "\n".join(lines)
    if opts.output:
        opts.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    if errors:
        print(f"Warning: {len(errors)} package(s) could not be checked; treat them as unverified", file=sys.stderr)
    if opts.fail_on == "none":
        return 0
    threshold = SEVERITIES.index(opts.fail_on)
    failed = any(SEVERITIES.index(f["severity"]) >= threshold for f in findings)
    return 1 if failed or errors else 0


if __name__ == "__main__":
    sys.exit(main())
