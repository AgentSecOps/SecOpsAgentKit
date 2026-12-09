#!/usr/bin/env python3
"""
Build the PayloadsAllTheThings index used by this skill.

Reads the repository tree and the headings of every Markdown file through the
GitHub API at one pinned commit. Nothing is cloned and no payload text is
stored: only paths, line counts and heading line ranges. Fetched content is
untrusted (it is a payload collection) and is parsed for headings only.

Outputs (relative to the skill directory):
  assets/patt_index.json           machine-readable index for patt_lookup.py
  references/index_*.md            per-group section indexes with line ranges
  references/stack_matrix.md       technology stack -> files and sections
  references/payload_files.md      wordlists and sample files per category

Usage:
  build_index.py --sha <commit>        index a specific commit (default: master HEAD)
  build_index.py --headings FILE       reuse a cached headings JSON (offline rebuild)

Requires: gh (authenticated) unless --headings and --tree are given.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

REPO = "swisskyrepo/PayloadsAllTheThings"
SKILL_DIR = Path(__file__).resolve().parent.parent

# Top-level directory -> (group, CWE IDs, OWASP Top 10 2021 closest category, search aliases)
CATEGORIES = {
    "API Key Leaks": ("server", ["CWE-798", "CWE-200"], "A07", ["secrets", "api key", "machine key", "viewstate"]),
    "Account Takeover": ("auth", ["CWE-640", "CWE-287"], "A07", ["ato", "password reset", "mfa bypass", "2fa"]),
    "Brute Force Rate Limit": ("auth", ["CWE-307"], "A07", ["rate limit", "brute force"]),
    "Business Logic Errors": ("auth", ["CWE-840"], "A04", ["logic"]),
    "CORS Misconfiguration": ("client", ["CWE-942"], "A05", ["cors", "origin"]),
    "CRLF Injection": ("injection", ["CWE-93", "CWE-113"], "A03", ["header injection", "response splitting"]),
    "CSS Injection": ("client", ["CWE-74"], "A03", ["css exfiltration"]),
    "CSV Injection": ("injection", ["CWE-1236"], "A03", ["formula injection", "dde"]),
    "CVE Exploits": ("server", ["CWE-1395"], "A06", ["log4shell", "log4j", "shellshock", "heartbleed"]),
    "Clickjacking": ("client", ["CWE-1021"], "A04", ["ui redressing", "frame"]),
    "Client Side Path Traversal": ("client", ["CWE-22"], "A01", ["cspt"]),
    "Command Injection": ("injection", ["CWE-78", "CWE-77"], "A03", ["os command", "rce", "shell"]),
    "Cross-Site Request Forgery": ("client", ["CWE-352"], "A01", ["csrf", "xsrf"]),
    "DNS Rebinding": ("client", ["CWE-346"], "A01", ["rebinding"]),
    "DOM Clobbering": ("client", ["CWE-79"], "A03", ["dom", "clobbering"]),
    "Denial of Service": ("server", ["CWE-400"], "-", ["dos", "resource exhaustion"]),
    "Dependency Confusion": ("server", ["CWE-427"], "A08", ["supply chain", "package", "namespace"]),
    "Directory Traversal": ("server", ["CWE-22", "CWE-23"], "A01", ["path traversal", "dot dot slash", "lfi"]),
    "Encoding Transformations": ("injection", ["CWE-176", "CWE-180"], "A03", ["unicode", "normalization"]),
    "External Variable Modification": ("injection", ["CWE-473"], "A03", ["php extract", "register_globals"]),
    "File Inclusion": ("server", ["CWE-98", "CWE-22"], "A03", ["lfi", "rfi", "php wrappers", "log poisoning"]),
    "Google Web Toolkit": ("server", ["CWE-200"], "-", ["gwt"]),
    "GraphQL Injection": ("injection", ["CWE-89", "CWE-200"], "A03", ["graphql", "introspection"]),
    "HTTP Parameter Pollution": ("injection", ["CWE-235"], "A04", ["hpp"]),
    "Headless Browser": ("server", ["CWE-918"], "A10", ["puppeteer", "chrome", "html to pdf"]),
    "Hidden Parameters": ("server", ["CWE-912"], "A04", ["parameter discovery", "arjun"]),
    "Insecure Deserialization": ("server", ["CWE-502"], "A08", ["deserialization", "gadget", "ysoserial", "pickle"]),
    "Insecure Direct Object References": ("auth", ["CWE-639"], "A01", ["idor", "bola"]),
    "Insecure Management Interface": ("server", ["CWE-284"], "A05", ["admin panel", "actuator"]),
    "Insecure Randomness": ("auth", ["CWE-330"], "A02", ["prng", "uuid", "token prediction"]),
    "Insecure Source Code Management": ("server", ["CWE-527"], "A05", [".git", "svn", "source disclosure"]),
    "JSON Web Token": ("auth", ["CWE-347", "CWE-345"], "A02", ["jwt", "alg none", "kid"]),
    "Java RMI": ("server", ["CWE-502"], "A08", ["rmi", "jmx"]),
    "LDAP Injection": ("injection", ["CWE-90"], "A03", ["ldap"]),
    "LaTeX Injection": ("injection", ["CWE-94"], "A03", ["latex", "tex"]),
    "Mass Assignment": ("auth", ["CWE-915"], "A08", ["auto binding", "over-posting"]),
    "Methodology and Resources": ("methodology", [], "-", ["reverse shell", "privilege escalation", "active directory"]),
    "NoSQL Injection": ("injection", ["CWE-943"], "A03", ["mongodb", "nosql"]),
    "OAuth Misconfiguration": ("auth", ["CWE-601", "CWE-352"], "A07", ["oauth", "redirect_uri"]),
    "ORM Leak": ("injection", ["CWE-200"], "A01", ["orm", "django filter", "prisma"]),
    "Open Redirect": ("client", ["CWE-601"], "A01", ["redirect"]),
    "Prompt Injection": ("injection", ["CWE-1427"], "LLM01", ["llm", "jailbreak"]),
    "Prototype Pollution": ("client", ["CWE-1321"], "A03", ["__proto__", "constructor"]),
    "Race Condition": ("auth", ["CWE-362"], "A04", ["toctou", "single packet"]),
    "Regular Expression": ("server", ["CWE-1333"], "-", ["redos"]),
    "Request Smuggling": ("server", ["CWE-444"], "A05", ["http desync", "cl.te", "te.cl"]),
    "Reverse Proxy Misconfigurations": ("server", ["CWE-441"], "A05", ["nginx", "proxy"]),
    "SAML Injection": ("auth", ["CWE-347", "CWE-611"], "A07", ["saml", "xml signature wrapping"]),
    "SQL Injection": ("injection", ["CWE-89"], "A03", ["sqli", "sqlmap", "union", "blind"]),
    "Server Side Include Injection": ("injection", ["CWE-97"], "A03", ["ssi", "esi"]),
    "Server Side Request Forgery": ("server", ["CWE-918"], "A10", ["ssrf", "metadata", "imds"]),
    "Server Side Template Injection": ("injection", ["CWE-1336", "CWE-94"], "A03", ["ssti", "jinja2", "twig", "freemarker"]),
    "Tabnabbing": ("client", ["CWE-1022"], "-", ["window.opener"]),
    "Type Juggling": ("auth", ["CWE-697", "CWE-843"], "A07", ["php loose comparison", "magic hash"]),
    "Upload Insecure Files": ("server", ["CWE-434"], "A04", ["file upload", "webshell", "htaccess", "web.config"]),
    "Virtual Hosts": ("server", ["CWE-200"], "-", ["vhost", "host header"]),
    "Web Cache Deception": ("server", ["CWE-525"], "A05", ["cache", "cache poisoning"]),
    "Web Sockets": ("client", ["CWE-1385"], "A01", ["websocket", "cswsh"]),
    "XPATH Injection": ("injection", ["CWE-643"], "A03", ["xpath"]),
    "XS-Leak": ("client", ["CWE-203"], "-", ["xsleaks", "side channel"]),
    "XSLT Injection": ("injection", ["CWE-91"], "A03", ["xslt"]),
    "XSS Injection": ("client", ["CWE-79"], "A03", ["xss", "csp bypass", "waf bypass", "polyglot"]),
    "XXE Injection": ("server", ["CWE-611"], "A05", ["xxe", "xml external entity", "oob"]),
    "Zip Slip": ("server", ["CWE-22"], "A01", ["archive extraction", "zip"]),
}

GROUPS = {
    "injection": ("index_injection.md", "Injection"),
    "server": ("index_server_side.md", "Server-Side and Infrastructure"),
    "client": ("index_client_side.md", "Client-Side"),
    "auth": ("index_auth_logic.md", "Authentication, Authorization and Logic"),
    "methodology": ("index_methodology.md", "Methodology and Resources"),
}

# Technology stack -> [(path, heading regex or None for the whole file)]
STACKS = {
    "PHP": [("Insecure Deserialization/PHP.md", None), ("Server Side Template Injection/PHP.md", None),
            ("File Inclusion/Wrappers.md", None), ("File Inclusion/LFI-to-RCE.md", None),
            ("Type Juggling/README.md", None), ("External Variable Modification/README.md", None),
            ("Upload Insecure Files/Configuration Apache .htaccess/README.md", None)],
    "Java / JVM": [("Insecure Deserialization/Java.md", None), ("Server Side Template Injection/Java.md", None),
                   ("Java RMI/README.md", None), ("CVE Exploits/Log4Shell.md", None),
                   ("Google Web Toolkit/README.md", None), ("XXE Injection/README.md", None)],
    ".NET / IIS": [("Insecure Deserialization/DotNET.md", None), ("Server Side Template Injection/ASP.md", None),
                   ("API Key Leaks/IIS-Machine-Keys.md", None), ("Upload Insecure Files/README.md", r"(?i)iis|config|asp")],
    "Node.js / JavaScript": [("Insecure Deserialization/Node.md", None), ("Prototype Pollution/README.md", None),
                             ("Server Side Template Injection/JavaScript.md", None), ("XSS Injection/5 - XSS in Angular.md", None)],
    "Python": [("Insecure Deserialization/Python.md", None), ("Server Side Template Injection/Python.md", None),
               ("ORM Leak/README.md", r"(?i)django"), ("Upload Insecure Files/README.md", r"(?i)python|uwsgi")],
    "Ruby": [("Insecure Deserialization/Ruby.md", None), ("Server Side Template Injection/Ruby.md", None)],
    "Elixir": [("Server Side Template Injection/Elixir.md", None)],
    "MySQL / MariaDB": [("SQL Injection/MySQL Injection.md", None)],
    "PostgreSQL": [("SQL Injection/PostgreSQL Injection.md", None)],
    "Microsoft SQL Server": [("SQL Injection/MSSQL Injection.md", None),
                             ("Methodology and Resources/MSSQL Server - Cheatsheet.md", None)],
    "Oracle": [("SQL Injection/OracleSQL Injection.md", None)],
    "SQLite": [("SQL Injection/SQLite Injection.md", None)],
    "IBM DB2": [("SQL Injection/DB2 Injection.md", None)],
    "Google BigQuery": [("SQL Injection/BigQuery Injection.md", None)],
    "Cassandra": [("SQL Injection/Cassandra Injection.md", None)],
    "MongoDB / NoSQL": [("NoSQL Injection/README.md", None)],
    "GraphQL": [("GraphQL Injection/README.md", None)],
    "Cloud metadata (AWS / GCP / Azure / others)": [("Server Side Request Forgery/SSRF-Cloud-Instances.md", None)],
    "Reverse proxies / CDNs (Nginx, Apache, caches)": [("Reverse Proxy Misconfigurations/README.md", None),
                                                        ("Request Smuggling/README.md", None),
                                                        ("Web Cache Deception/README.md", None)],
    "LLM applications": [("Prompt Injection/README.md", None)],
    "Version control exposure (Git, SVN, Mercurial, Bazaar)": [("Insecure Source Code Management/Git.md", None),
                                                               ("Insecure Source Code Management/Subversion.md", None),
                                                               ("Insecure Source Code Management/Mercurial.md", None),
                                                               ("Insecure Source Code Management/Bazaar.md", None)],
}


def gh_api(path, raw=False):
    cmd = ["gh", "api"] + (["-H", "Accept: application/vnd.github.raw"] if raw else []) + [path]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"gh api {path}: {res.stderr.strip()[:200]}")
    return res.stdout


def parse_headings(text):
    lines, headings, fence = text.split("\n"), [], False
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        m = None if fence else re.match(r"^(#{1,4})\s+(.+?)\s*#*\s*$", line)
        if m:
            title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m.group(2)).strip()
            headings.append({"line": n, "level": len(m.group(1)), "title": title[:120]})
    for i, h in enumerate(headings):
        h["end"] = next((x["line"] - 1 for x in headings[i + 1:] if x["level"] <= h["level"]), len(lines))
    return {"lines": len(lines), "headings": headings}


def collect(sha, tree_file=None, headings_file=None):
    tree = json.loads(Path(tree_file).read_text()) if tree_file else \
        json.loads(gh_api(f"repos/{REPO}/git/trees/{sha}?recursive=1"))
    if tree.get("truncated"):
        raise RuntimeError("tree listing truncated; index would be incomplete")
    blobs = [e["path"] for e in tree["tree"] if e["type"] == "blob"]
    wanted = sorted(p for p in blobs if p.endswith(".md") and "/" in p
                    and not p.startswith((".github", "_LEARNING", "_template")))
    if headings_file:
        cached = json.loads(Path(headings_file).read_text())
        if cached["sha"] != sha:
            raise RuntimeError(f"headings cache is for {cached['sha']}, not {sha}")
        files = {p: cached["files"][p] for p in wanted if p in cached["files"]}
    else:
        files = {p: parse_headings(gh_api(f"repos/{REPO}/contents/{quote(p)}?ref={sha}", raw=True))
                 for p in wanted}
    payload_files = sorted(p for p in blobs if not p.endswith(".md") and "/" in p
                           and not p.startswith((".github", "_")) and p.split("/")[0] in CATEGORIES)
    return files, payload_files


def blob_url(sha, path, start=None, end=None):
    url = f"https://github.com/{REPO}/blob/{sha}/{quote(path)}"
    return f"{url}#L{start}-L{end}" if start else url


def render_group(group, title, sha, files):
    out = [f"# PayloadsAllTheThings index: {title}", "",
           f"Pinned commit `{sha}`. Ranges are `start-end` line numbers in that commit; build a link as",
           f"`https://github.com/{REPO}/blob/{sha}/<path>#L<start>-L<end>` or run",
           "`scripts/patt_lookup.py show \"<path>\" <start>-<end>`. Headings are level 2 and 3 only.", ""]
    for category, (grp, cwes, owasp, aliases) in sorted(CATEGORIES.items()):
        if grp != group:
            continue
        paths = sorted(p for p in files if p.split("/")[0] == category)
        if not paths:
            continue
        out += [f"## {category}", "",
                f"CWE: {', '.join(cwes) or '-'} | OWASP 2021: {owasp} | aliases: {', '.join(aliases)}", ""]
        for path in paths:
            info = files[path]
            out.append(f"### `{path}` ({info['lines']} lines)")
            out.append("")
            for h in info["headings"]:
                if h["level"] in (2, 3) and h["title"].lower() not in ("summary", "references"):
                    indent = "" if h["level"] == 2 else "  "
                    out.append(f"{indent}- {h['line']}-{h['end']} {h['title']}")
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_stacks(sha, files):
    out = ["# PayloadsAllTheThings index: technology stacks", "",
           f"Pinned commit `{sha}`. Where to look for stack-specific payloads; ranges are line numbers.",
           "Generic techniques (XSS, SSRF, path traversal) apply to every stack; see the group indexes.", ""]
    for stack, entries in STACKS.items():
        out += [f"## {stack}", ""]
        for path, pattern in entries:
            info = files.get(path)
            if not info:
                out.append(f"- `{path}` (not present in this commit)")
                continue
            secs = [h for h in info["headings"] if h["level"] == 2
                    and h["title"].lower() not in ("summary", "references")
                    and (pattern is None or re.search(pattern, h["title"]))]
            out.append(f"- `{path}` ({info['lines']} lines): "
                       + "; ".join(f"{h['title']} {h['line']}-{h['end']}" for h in secs[:12]))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def render_payload_files(sha, payload_files):
    out = ["# PayloadsAllTheThings index: wordlists and sample files", "",
           f"Pinned commit `{sha}`. Intruder wordlists and sample files per category (not Markdown).",
           f"Raw URL: `https://raw.githubusercontent.com/{REPO}/{sha}/<path>`. Review before use; many are",
           "live exploit samples (web shells, malicious archives, polyglot images).", ""]
    current = None
    for path in payload_files:
        category = path.split("/")[0]
        if category != current:
            out += ["", f"## {category}", ""]
            current = category
        out.append(f"- `{path}`")
    return "\n".join(out).strip() + "\n"


def main():
    parser = argparse.ArgumentParser(description="Build the PayloadsAllTheThings index for this skill")
    parser.add_argument("--sha", help="Commit to index (default: current master HEAD)")
    parser.add_argument("--tree", help="Cached git tree JSON (offline rebuild)")
    parser.add_argument("--headings", help="Cached headings JSON (offline rebuild)")
    args = parser.parse_args()

    sha = args.sha or json.loads(gh_api(f"repos/{REPO}/commits/master"))["sha"]
    files, payload_files = collect(sha, args.tree, args.headings)
    unknown = sorted({p.split("/")[0] for p in files} - set(CATEGORIES))
    if unknown:
        print(f"Warning: categories without metadata (add them to CATEGORIES): {unknown}", file=sys.stderr)

    index = {"repo": REPO, "sha": sha, "categories": {
        name: {"group": g, "cwe": c, "owasp": o, "aliases": a} for name, (g, c, o, a) in CATEGORIES.items()},
        "stacks": {s: [p for p, _ in e] for s, e in STACKS.items()},
        "files": files, "payload_files": payload_files}
    (SKILL_DIR / "assets").mkdir(exist_ok=True)
    (SKILL_DIR / "assets" / "patt_index.json").write_text(json.dumps(index, separators=(",", ":")) + "\n")
    refs = SKILL_DIR / "references"
    refs.mkdir(exist_ok=True)
    for group, (filename, title) in GROUPS.items():
        (refs / filename).write_text(render_group(group, title, sha, files))
    (refs / "stack_matrix.md").write_text(render_stacks(sha, files))
    (refs / "payload_files.md").write_text(render_payload_files(sha, payload_files))
    print(f"Indexed {len(files)} Markdown files and {len(payload_files)} payload files at {sha}")


if __name__ == "__main__":
    main()
