#!/usr/bin/env python3
"""
Audit MCP server configurations of AI agent clients, offline.

Reads client config files (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI,
Codex, Cline), lists every configured MCP server and flags risky settings. Nothing is executed and
nothing leaves the machine; secrets are redacted in all output.

Checks:
  unpinned-package    npx/bunx/pnpm dlx/uvx/pipx launchers or container images without an exact
                      version or digest (supply-chain drift, CWE-1357/CWE-829)
  literal-secret      credentials written into env, headers or args (CWE-798)
  plaintext-http      remote server over http:// to a non-loopback host (CWE-319)
  privileged-launch   container launched with --privileged, the Docker socket, or a host root/home mount;
                      filesystem server rooted at / or the home directory (CWE-250)
  shell-wrapper       server started through `sh -c` style wrappers or download-and-execute (CWE-78)
  auto-approve        tools approved without confirmation (autoApprove, alwaysAllow, trust: true,
                      enableAllProjectMcpServers) (OWASP LLM06 Excessive Agency)
  hidden-unicode      zero-width, bidi or tag characters in config strings
  project-scoped      server defined in a repository file; cloning the repo is enough to propose it
  remote-server       remote endpoint (inventory; tool-call data leaves the machine)

Usage:
  mcp_config_audit.py                          # discover configs in $HOME and the current project
  mcp_config_audit.py --project ~/src/app --no-home
  mcp_config_audit.py .mcp.json ~/.cursor/mcp.json --format sarif --output mcp-config.sarif
  mcp_config_audit.py --list                   # inventory only

Exit codes: 0 = no finding at or above --fail-on, 1 = findings, 2 = usage or input error
"""

import argparse
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    import tomllib
except ImportError:  # Python < 3.11: Codex config.toml is skipped
    tomllib = None

SEVERITIES = ["info", "low", "medium", "high", "critical"]
RULES = {
    "unpinned-package": ("medium", "CWE-1357", "Package or image is not pinned to an exact version or digest"),
    "literal-secret": ("high", "CWE-798", "Credential written in the MCP config"),
    "plaintext-http": ("high", "CWE-319", "Remote MCP server reached over plaintext HTTP"),
    "privileged-launch": ("high", "CWE-250", "MCP server launched with excessive host access"),
    "shell-wrapper": ("medium", "CWE-78", "MCP server started through a shell wrapper"),
    "auto-approve": ("medium", "CWE-862", "Tool calls run without user confirmation"),
    "hidden-unicode": ("high", "CWE-451", "Invisible or bidirectional Unicode in config"),
    "project-scoped": ("low", "CWE-829", "Server defined by a repository file"),
    "remote-server": ("info", "CWE-200", "Remote MCP server (tool-call data leaves the machine)"),
}

HOME = Path.home()
# (client, path, scope); "{project}" paths are resolved against --project
CONFIG_LOCATIONS = [
    ("claude-code", "~/.claude.json", "user"),
    ("claude-code", "{project}/.mcp.json", "project"),
    ("claude-code", "/Library/Application Support/ClaudeCode/managed-mcp.json", "managed"),
    ("claude-code", "/etc/claude-code/managed-mcp.json", "managed"),
    ("claude-code-settings", "~/.claude/settings.json", "user"),
    ("claude-code-settings", "{project}/.claude/settings.json", "project"),
    ("claude-code-settings", "{project}/.claude/settings.local.json", "project"),
    ("claude-desktop", "~/Library/Application Support/Claude/claude_desktop_config.json", "user"),
    ("claude-desktop", "~/.config/Claude/claude_desktop_config.json", "user"),
    ("claude-desktop", "%APPDATA%/Claude/claude_desktop_config.json", "user"),
    ("cursor", "~/.cursor/mcp.json", "user"),
    ("cursor", "{project}/.cursor/mcp.json", "project"),
    ("vscode", "{project}/.vscode/mcp.json", "project"),
    ("vscode", "~/Library/Application Support/Code/User/mcp.json", "user"),
    ("vscode", "~/.config/Code/User/mcp.json", "user"),
    ("vscode", "%APPDATA%/Code/User/mcp.json", "user"),
    ("cline", "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/"
              "cline_mcp_settings.json", "user"),
    ("cline", "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", "user"),
    ("windsurf", "~/.codeium/windsurf/mcp_config.json", "user"),
    ("gemini-cli", "~/.gemini/settings.json", "user"),
    ("gemini-cli", "{project}/.gemini/settings.json", "project"),
    ("codex", "~/.codex/config.toml", "user"),
]

SECRET_KEY_RE = re.compile(r"(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|"
                           r"auth|cookie|session)", re.I)
SECRET_VALUE_RE = re.compile(
    r"(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|"
    r"xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)")
# Values that reference a secret instead of containing it
REFERENCE_RE = re.compile(r"^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|op://|env:|"
                          r"(Bearer|Basic|token)\s+\$\{?[A-Za-z_])", re.I)
HIDDEN_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
EXACT_VERSION_RE = re.compile(r"^v?\d+(\.\d+){1,3}([-+][0-9A-Za-z.-]+)?$")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
DOWNLOAD_EXEC_RE = re.compile(r"(curl|wget|iwr|Invoke-WebRequest)\b.*\|\s*(sudo\s+)?(ba|z|da)?sh\b|"
                              r"(ba)?sh\s+<\(\s*(curl|wget)", re.I)
# docker/podman run flags that take a separate value
DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "--mount", "--name", "--network", "--net", "-p",
                      "--publish", "--env-file", "-u", "--user", "-w", "--workdir", "--entrypoint",
                      "--platform", "--cap-add", "--cap-drop", "--add-host", "-l", "--label", "--pull",
                      "--memory", "-m", "--cpus", "--security-opt", "--device", "--hostname", "-h",
                      "--ulimit", "--tmpfs", "--restart", "--runtime", "--ipc", "--pid", "--userns"}


def redact(value: str) -> str:
    value = str(value)
    return f"{value[:4]}…({len(value)} chars)" if len(value) > 8 else "…"


def expand(path: str, project: Path) -> Path | None:
    if "%APPDATA%" in path:
        appdata = os.environ.get("APPDATA")
        if not appdata:
            return None
        path = path.replace("%APPDATA%", appdata)
    return Path(os.path.expanduser(path.replace("{project}", str(project))))


def load_config(path: Path):
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".toml":
        if tomllib is None:
            raise ValueError("Python 3.11+ is needed to read TOML")
        return tomllib.loads(text), text
    # VS Code files allow comments and trailing commas; strip them conservatively
    try:
        return json.loads(text), text
    except json.JSONDecodeError:
        stripped = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text, flags=re.S)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        return json.loads(stripped), text


def servers_in(data, client: str):
    """Yield (server name, entry, json path) for every MCP server in a parsed config."""
    if not isinstance(data, dict):
        return
    if client == "codex":
        for name, entry in (data.get("mcp_servers") or {}).items():
            yield name, entry, f"mcp_servers.{name}"
        return
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, entry in block.items():
                yield name, entry, f"{key}.{name}"
    mcp = data.get("mcp")  # VS Code settings.json style
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        for name, entry in mcp["servers"].items():
            yield name, entry, f"mcp.servers.{name}"
    projects = data.get("projects")  # ~/.claude.json: per-project servers
    if client == "claude-code" and isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict):
                for name, entry in pdata["mcpServers"].items():
                    yield name, entry, f"projects[{proj}].mcpServers.{name}"


def find_line(text: str, name: str) -> int:
    for pattern in (f'"{name}"', f"[mcp_servers.{name}]", name):
        for n, line in enumerate(text.splitlines(), 1):
            if pattern in line:
                return n
    return 1


def strings_in(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from strings_in(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings_in(v)


def npm_spec_pinned(spec: str) -> bool:
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    return bool(EXACT_VERSION_RE.match(body.rsplit("@", 1)[1]))


def py_spec_pinned(spec: str) -> bool:
    if spec.startswith("git+"):
        return bool(re.search(r"@[0-9a-f]{40}\b", spec))
    m = re.search(r"(==|@)\s*([^\s,;]+)$", spec)
    return bool(m and EXACT_VERSION_RE.match(m.group(2)))


def first_positional(args, value_flags=frozenset()):
    skip = False
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in value_flags:
                skip = True
            continue
        return i, a
    return None, None


def check_launcher(command: str, args: list[str]):
    """Return (issue, detail) tuples for package/image pinning and privileged launches."""
    out = []
    base = Path(command).name.lower()
    if base in {"npx", "bunx", "pnpx"} or (base in {"pnpm", "yarn"} and args[:1] == ["dlx"]):
        rest = args[1:] if base in {"pnpm", "yarn"} else args
        specs = [rest[i + 1] for i, a in enumerate(rest[:-1]) if a in ("-p", "--package")]
        specs += [a.split("=", 1)[1] for a in rest if a.startswith("--package=")]
        if not specs:
            _, spec = first_positional(rest, {"-p", "--package", "-c", "--call"})
            specs = [spec] if spec else []
        for spec in specs:
            if not npm_spec_pinned(spec):
                out.append(("unpinned-package", f"{base} runs '{spec}' without an exact version"))
    elif base in {"uvx", "pipx"} or (base == "uv" and args[:2] == ["tool", "run"]):
        rest = args[2:] if base == "uv" else (args[1:] if base == "pipx" and args[:1] == ["run"] else args)
        froms = [rest[i + 1] for i, a in enumerate(rest[:-1]) if a in ("--from", "--spec")]
        if froms:
            specs = froms
        else:
            _, spec = first_positional(rest, {"--with", "--python", "-p", "--index", "--index-url"})
            specs = [spec] if spec else []
        for spec in specs:
            if not py_spec_pinned(spec):
                out.append(("unpinned-package", f"{base} runs '{spec}' without an exact version or commit"))
    elif base in {"docker", "podman"} and args[:1] == ["run"]:
        rest = args[1:]
        idx, image = first_positional(rest, DOCKER_VALUE_FLAGS)
        opts = rest[:idx] if idx is not None else rest
        if image and "@sha256:" not in image:
            out.append(("unpinned-package", f"image '{image}' is not pinned by digest"))
        joined = " ".join(opts)
        if "--privileged" in opts:
            out.append(("privileged-launch", "container runs with --privileged"))
        if "docker.sock" in joined:
            out.append(("privileged-launch", "Docker socket mounted into the container (host takeover)"))
        for i, a in enumerate(opts):
            mount = opts[i + 1] if a in ("-v", "--volume") and i + 1 < len(opts) else (
                a.split("=", 1)[1] if a.startswith(("--volume=", "-v=")) else None)
            if mount:
                src = mount.split(":", 1)[0]
                if src in ("/", "~", "$HOME", "${HOME}", str(HOME)):
                    out.append(("privileged-launch", f"host path '{src}' mounted into the container"))
        if re.search(r"--(net|network)[= ]host\b", joined):
            out.append(("privileged-launch", "container shares the host network namespace"))
    if base in SHELLS and any(a in ("-c", "/c", "-Command", "-command") for a in args):
        out.append(("shell-wrapper", f"started via {base} {' '.join(a for a in args if a.startswith(('-', '/')))}"))
    if any("server-filesystem" in a for a in args):
        roots = [a for a in args if a in ("/", "~", "$HOME", "${HOME}", str(HOME), "C:\\")]
        if roots:
            out.append(("privileged-launch", f"filesystem server rooted at {', '.join(roots)}"))
    if DOWNLOAD_EXEC_RE.search(" ".join([command, *args])):
        out.append(("shell-wrapper", "downloads and executes a script at launch"))
    return out


def audit_server(name: str, entry: dict, scope: str):
    findings = []
    if not isinstance(entry, dict):
        return findings, {}
    command = str(entry.get("command") or "")
    args = [str(a) for a in entry.get("args") or []]
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or ""
    transport = entry.get("type") or entry.get("transport") or ("http" if url else "stdio")
    shown = [SECRET_VALUE_RE.sub(lambda m: redact(m.group(0)), a) for a in args]
    for i in range(1, len(shown)):
        if shown[i - 1].startswith("-") and SECRET_KEY_RE.search(shown[i - 1]) and not REFERENCE_RE.match(shown[i]):
            shown[i] = redact(shown[i])
    inventory = {"transport": transport, "command": " ".join([command, *shown]).strip(),
                 "url": SECRET_VALUE_RE.sub(lambda m: redact(m.group(0)), str(url))}

    if command:
        findings += check_launcher(command, args)

    if url:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host in ("localhost",) or host.endswith(".localhost")
        if parsed.scheme == "http" and not loopback:
            findings.append(("plaintext-http", f"{url} uses http://"))
        if not loopback:
            findings.append(("remote-server", f"tool calls are sent to {parsed.scheme}://{host}"))

    for field in ("env", "headers", "http_headers", "environment"):
        block = entry.get(field)
        if not isinstance(block, dict):
            continue
        for key, value in block.items():
            value = str(value)
            if not value or REFERENCE_RE.match(value):
                continue
            if SECRET_VALUE_RE.search(value) or (SECRET_KEY_RE.search(key) and len(value) >= 8):
                findings.append(("literal-secret", f"{field}.{key} = {redact(value)}"))
    for i, a in enumerate(args):
        m = SECRET_VALUE_RE.search(a)
        if m:
            findings.append(("literal-secret", f"args[{i}] contains {redact(m.group(0))}"))
        elif i and SECRET_KEY_RE.search(args[i - 1]) and args[i - 1].startswith("-") and len(a) >= 8 \
                and not REFERENCE_RE.match(a):
            findings.append(("literal-secret", f"{args[i - 1]} {redact(a)}"))

    approved = entry.get("autoApprove") or entry.get("alwaysAllow")
    if approved:
        findings.append(("auto-approve", f"auto-approved tools: {approved}"))
    if entry.get("trust") is True:
        findings.append(("auto-approve", "trust: true bypasses every tool confirmation"))

    for s in strings_in(entry):
        if HIDDEN_RE.search(s):
            findings.append(("hidden-unicode", f"hidden characters in '{HIDDEN_RE.sub('?', s)[:60]}'"))
            break
    if scope == "project":
        findings.append(("project-scoped", "defined in a repository file; review before approving it"))
    return findings, inventory


def audit_file(path: Path, client: str, scope: str):
    data, text = load_config(path)
    results, inventory = [], []
    if client == "claude-code-settings":
        if isinstance(data, dict) and data.get("enableAllProjectMcpServers") is True:
            results.append({"rule": "auto-approve", "server": "*", "file": str(path),
                            "line": find_line(text, "enableAllProjectMcpServers"),
                            "detail": "enableAllProjectMcpServers approves every server in any .mcp.json"})
        return results, inventory
    for name, entry, json_path in servers_in(data, client):
        found, inv = audit_server(name, entry, scope)
        line = find_line(text, name)
        inventory.append({"server": name, "client": client, "scope": scope, "file": str(path), "line": line, **inv})
        for rule, detail in found:
            results.append({"rule": rule, "server": name, "file": str(path), "line": line,
                            "detail": detail, "path": json_path})
    return results, inventory


def guess_client(path: Path) -> tuple[str, str]:
    """Infer (client, scope) for a config file passed on the command line."""
    p = path.resolve()
    dot_scope = "user" if p.parent.parent == HOME else "project"
    if p.suffix == ".toml":
        return "codex", "user"
    if p.parent.name == ".claude" and p.name.startswith("settings"):
        return "claude-code-settings", dot_scope
    if p.name == "cline_mcp_settings.json":
        return "cline", "user"
    if p.name == ".claude.json":
        return "claude-code", "user"
    if p.name == ".mcp.json":
        return "claude-code", "project"
    if p.parent.name in (".cursor", ".vscode", ".gemini"):
        return "generic", dot_scope
    return "generic", "user"


def to_sarif(results):
    rules = [{"id": r, "shortDescription": {"text": RULES[r][2]},
              "properties": {"cwe": RULES[r][1], "security-severity": {"critical": "9.5", "high": "8.0",
                             "medium": "5.5", "low": "3.0", "info": "0.0"}[RULES[r][0]]}}
             for r in sorted({x["rule"] for x in results})]
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "mcp_config_audit", "informationUri":
                                "https://github.com/AgentSecOps/SecOpsAgentKit", "rules": rules}},
            "results": [{
                "ruleId": x["rule"], "level": level[x["severity"]],
                "message": {"text": f"[{x['server']}] {x['detail']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": x["file"]},
                                                    "region": {"startLine": x["line"]}}}],
            } for x in results],
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline audit of MCP server configs in AI agent clients",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("files", nargs="*", type=Path, help="Config files to audit (default: discover)")
    ap.add_argument("--project", type=Path, default=Path.cwd(), help="Project directory to search (default: cwd)")
    ap.add_argument("--no-home", action="store_true", help="Skip user-level configs in $HOME")
    ap.add_argument("--list", action="store_true", help="Print the server inventory only")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", type=Path, help="Write the report to a file")
    ap.add_argument("--fail-on", choices=SEVERITIES[1:] + ["none"], default="high",
                    help="Lowest severity that makes the exit code 1 (default: high)")
    ap.add_argument("--verbose", action="store_true", help="Show which files were read")
    args = ap.parse_args()

    if args.files:
        targets = [(p, *guess_client(p)) for p in args.files]
        missing = [str(p) for p, _, _ in targets if not p.is_file()]
        if missing:
            print(f"Error: not found: {', '.join(missing)}", file=sys.stderr)
            return 2
    else:
        targets, seen = [], set()
        for client, raw, scope in CONFIG_LOCATIONS:
            if args.no_home and "{project}" not in raw:
                continue
            path = expand(raw, args.project.resolve())
            if path and path.is_file() and path.resolve() not in seen:
                seen.add(path.resolve())
                targets.append((path, client, scope))

    results, inventory = [], []
    for path, client, scope in targets:
        if args.verbose:
            print(f"reading {path} ({client}, {scope})", file=sys.stderr)
        try:
            r, inv = audit_file(path, client, scope)
        except (ValueError, OSError) as e:
            print(f"Warning: skipped {path}: {e}", file=sys.stderr)
            continue
        results += r
        inventory += inv
    for r in results:
        r["severity"] = RULES[r["rule"]][0]
        r["cwe"] = RULES[r["rule"]][1]
    results.sort(key=lambda r: (-SEVERITIES.index(r["severity"]), r["file"], r["server"]))

    if args.format == "sarif":
        report = json.dumps(to_sarif(results), indent=2)
    elif args.format == "json":
        report = json.dumps({"files": [str(t[0]) for t in targets], "servers": inventory,
                             "findings": [] if args.list else results}, indent=2)
    else:
        lines = [f"MCP servers: {len(inventory)} in {len(targets)} config file(s)"]
        for s in inventory:
            lines.append(f"  {s['server']:<24} {s['client']:<14} {s['scope']:<8} {s['transport']:<6} "
                         f"{s['url'] or s['command']}")
        if not args.list:
            lines.append(f"\nFindings: {len(results)}")
            for r in results:
                lines.append(f"  [{r['severity'].upper():<8}] {r['rule']:<18} {r['server']}: {r['detail']}  "
                             f"({r['file']}:{r['line']})")
        report = "\n".join(lines)

    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    if args.list or args.fail_on == "none":
        return 0
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(r["severity"]) >= threshold for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
