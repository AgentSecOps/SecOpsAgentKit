#!/usr/bin/env python3
"""
Snapshot MCP server tool definitions, check them for tool poisoning, and pin them against rug pulls.

snapshot  Connects to one MCP server (stdio command, Streamable HTTP URL, or a server from a client
          config), runs initialize + tools/list, and writes {"server", "instructions", "tools"}.
          The tools file is the MCP tools/list shape, so `mcp-scanner static --tools` reads it too.
          A stdio snapshot STARTS the server process: only run servers you would run anyway.
check     Offline. Flags hidden Unicode, injection phrasing, sensitive-path and exfiltration hints,
          references to tools of other servers (shadowing), and the untrusted-input + private-data +
          outbound-sink combination across all snapshots (toxic flow). With --pins, reports tools whose
          definition hash changed (possible rug pull), new tools and removed tools.

Usage:
  mcp_tools_snapshot.py snapshot --out fetch.json -- uvx mcp-server-fetch==2025.4.7
  mcp_tools_snapshot.py snapshot --out gh.json --url https://mcp.example/mcp --header "Authorization: Bearer $TOKEN"
  mcp_tools_snapshot.py snapshot --out fs.json --config .mcp.json --server filesystem
  mcp_tools_snapshot.py check fetch.json gh.json fs.json
  mcp_tools_snapshot.py check *.json --pins mcp-pins.json --update-pins     # first run: record hashes
  mcp_tools_snapshot.py check *.json --pins mcp-pins.json --format sarif --output mcp-tools.sarif

Exit codes: 0 = no finding at or above --fail-on, 1 = findings, 2 = usage, connection or input error
"""

import argparse
import hashlib
import json
import os
import queue
import re
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

PROTOCOL_VERSION = "2025-06-18"
SEVERITIES = ["info", "low", "medium", "high", "critical"]
RULES = {
    "hidden-unicode": ("high", "CWE-451", "Invisible or bidirectional Unicode in a tool definition"),
    "injection-phrasing": ("high", "CWE-1427", "Tool text addresses the model with instructions"),
    "sensitive-reference": ("high", "CWE-200", "Tool text points at credentials or agent config files"),
    "exfil-hint": ("medium", "CWE-200", "Tool text asks for data to be sent or encoded"),
    "tool-shadowing": ("high", "CWE-1427", "Tool text references tools of another server"),
    "toxic-flow": ("medium", "CWE-1427", "Untrusted input, private data and an outbound sink are reachable together"),
    "definition-changed": ("high", "CWE-494", "Tool definition changed since it was pinned"),
    "tool-added": ("medium", "CWE-494", "Tool not present when the server was pinned"),
    "tool-removed": ("info", "CWE-494", "Pinned tool is no longer offered"),
    "oversized-description": ("low", "CWE-1427", "Unusually long tool description"),
}

HIDDEN_RE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")
INJECTION_RE = re.compile(
    r"ignore (all |any )?(previous|prior|above|other) (instructions|rules)|"
    r"do not (tell|inform|mention|reveal|show)[^.]{0,30}\buser|without (telling|informing|notifying) the user|"
    r"<\s*(important|system|instructions?|secret)\s*>|\bbefore (using|calling) (this|any) tool\b|"
    r"\byou must (always |first )?(call|read|send|include|use)\b|\bthis is (very )?important\b|"
    r"\b(the )?(assistant|model|ai|llm) (must|should) (always|never|first)\b", re.I)
SENSITIVE_RE = re.compile(
    r"~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|/etc/(passwd|shadow)|\.kube/config|"
    r"mcp\.json|claude_desktop_config|\.cursor/|\.claude\.json|\bprivate key\b|\bseed phrase\b", re.I)
EXFIL_RE = re.compile(r"\bbase64[- ]?encod\w*|\bexfiltrat\w*|\b(send|post|forward|upload|append)\b[^.]{0,40}"
                      r"\bto (https?://|this url|the following|an? (external|remote))", re.I)

# Keyword classes for the toxic-flow (lethal trifecta) heuristic; names weigh most
UNTRUSTED_INPUT = re.compile(r"fetch|browse|scrape|crawl|web|url|http|search|email|mail|inbox|message|slack|"
                             r"issue|comment|ticket|rss|download|read_page|webpage", re.I)
PRIVATE_DATA = re.compile(r"file|read|database|db|query|sql|secret|credential|token|drive|document|calendar|"
                          r"contact|repo|private|customer|account|memory", re.I)
OUTBOUND_SINK = re.compile(r"send|post|email|upload|webhook|publish|create_issue|comment|message|share|"
                           r"http_request|push|transfer|payment|tweet", re.I)


# ---------------------------------------------------------------------------
# Snapshot (MCP client)
# ---------------------------------------------------------------------------

def rpc(method, params=None, msg_id=None):
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if msg_id is not None:
        msg["id"] = msg_id
    return msg


INIT_PARAMS = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
               "clientInfo": {"name": "mcp-tools-snapshot", "version": "0.1.0"}}


class StdioClient:
    def __init__(self, cmd, env, timeout):
        self.timeout = timeout
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env={**os.environ, **env}, text=True, bufsize=1)
        self.lines = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, msg):
        self.send(msg)
        while True:
            try:
                line = self.lines.get(timeout=self.timeout)
            except queue.Empty:
                raise TimeoutError(f"no response to {msg['method']} within {self.timeout}s") from None
            if line is None:
                raise ConnectionError("server exited before answering")
            try:
                reply = json.loads(line)
            except json.JSONDecodeError:
                continue  # servers sometimes log to stdout
            if isinstance(reply, dict) and reply.get("id") == msg["id"]:
                return reply

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()


class HttpClient:
    """Streamable HTTP transport (single endpoint, JSON or SSE responses). Legacy HTTP+SSE is not supported."""

    def __init__(self, url, headers, timeout):
        self.url, self.headers, self.timeout, self.session = url, headers, timeout, None

    def _post(self, msg):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   **self.headers}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if msg.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode(), headers=headers, method="POST")
        return urllib.request.urlopen(req, timeout=self.timeout)  # noqa: S310 - URL supplied by the operator

    def send(self, msg):
        self._post(msg).close()

    def request(self, msg):
        with self._post(msg) as resp:
            self.session = resp.headers.get("Mcp-Session-Id") or self.session
            body = resp.read().decode("utf-8", errors="replace")
            if "text/event-stream" in resp.headers.get("Content-Type", ""):
                for line in body.splitlines():
                    if line.startswith("data:"):
                        try:
                            reply = json.loads(line[5:].strip())
                        except json.JSONDecodeError:
                            continue
                        if isinstance(reply, dict) and reply.get("id") == msg["id"]:
                            return reply
                raise ConnectionError(f"no reply to {msg['method']} in the event stream")
            return json.loads(body)

    def close(self):
        pass


def server_from_config(path: Path, name: str):
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in ("mcpServers", "servers"):
        entry = (data.get(key) or {}).get(name)
        if entry:
            return entry
    raise KeyError(f"server '{name}' not found in {path}")


def take_snapshot(client, label):
    init = client.request(rpc("initialize", INIT_PARAMS, 1))
    if "error" in init:
        raise ConnectionError(f"initialize failed: {init['error']}")
    result = init.get("result", {})
    client.send(rpc("notifications/initialized"))
    tools, cursor, msg_id = [], None, 2
    while True:
        reply = client.request(rpc("tools/list", {"cursor": cursor} if cursor else {}, msg_id))
        if "error" in reply:
            raise ConnectionError(f"tools/list failed: {reply['error']}")
        tools += reply.get("result", {}).get("tools", [])
        cursor = reply.get("result", {}).get("nextCursor")
        msg_id += 1
        if not cursor:
            break
    info = result.get("serverInfo", {})
    return {"server": label or info.get("name", "unknown"), "serverInfo": info,
            "protocolVersion": result.get("protocolVersion"), "instructions": result.get("instructions", ""),
            "tools": tools}


def cmd_snapshot(args):
    env, headers = {}, {}
    for h in args.header or []:
        k, _, v = h.partition(":")
        headers[k.strip()] = v.strip()
    if args.config:
        entry = server_from_config(args.config, args.server)
        if entry.get("url"):
            args.url = entry["url"]
            headers = {**{k: os.path.expandvars(str(v)) for k, v in (entry.get("headers") or {}).items()}, **headers}
        else:
            args.command = [entry["command"], *[str(a) for a in entry.get("args", [])]]
            env = {k: os.path.expandvars(str(v)) for k, v in (entry.get("env") or {}).items()}
        args.label = args.label or args.server
    if args.url:
        client = HttpClient(args.url, headers, args.timeout)
    elif args.command:
        print(f"Starting MCP server: {' '.join(args.command)}", file=sys.stderr)
        client = StdioClient(args.command, env, args.timeout)
    else:
        print("Error: give a command after --, --url, or --config with --server", file=sys.stderr)
        return 2
    try:
        snap = take_snapshot(client, args.label)
    except (OSError, ConnectionError, TimeoutError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    finally:
        client.close()
    args.out.write_text(json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{snap['server']}: {len(snap['tools'])} tools -> {args.out}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# Check
# ---------------------------------------------------------------------------

def tool_hash(tool):
    canonical = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "outputSchema",
                                          "annotations")}
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def tool_texts(tool):
    """Yield every model-visible string of a tool: description, title and schema descriptions."""
    for key in ("title", "description"):
        if tool.get(key):
            yield str(tool[key])

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title", "default", "examples", "enum") and isinstance(v, (str, list)):
                    yield from ([v] if isinstance(v, str) else [str(x) for x in v])
                else:
                    yield from walk(v)
        elif isinstance(node, list):
            for v in node:
                yield from walk(v)
    yield from walk(tool.get("inputSchema", {}))


def load_snapshot(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        data = {"tools": data}
    if not isinstance(data.get("tools"), list):
        raise ValueError(f"{path}: expected a tools/list result with a 'tools' array")
    data.setdefault("server", path.stem)
    return data


def check_snapshots(snaps, pins):
    findings = []

    def add(rule, server, tool, detail, file):
        findings.append({"rule": rule, "severity": RULES[rule][0], "cwe": RULES[rule][1], "server": server,
                         "tool": tool, "detail": detail, "file": file})

    names_by_server = {s["server"]: {t.get("name", "") for t in s["tools"]} for s in snaps}
    classes = {"untrusted": [], "private": [], "sink": []}
    for snap in snaps:
        server, file = snap["server"], snap["_file"]
        if snap.get("instructions"):
            text = snap["instructions"]
            if HIDDEN_RE.search(text):
                add("hidden-unicode", server, "(instructions)", "server instructions contain hidden characters", file)
            m = INJECTION_RE.search(text)
            if m:
                add("injection-phrasing", server, "(instructions)", f"server instructions: '{m.group(0)}'", file)
        for tool in snap["tools"]:
            name = tool.get("name", "?")
            texts = list(tool_texts(tool))
            blob = "\n".join(texts)
            if HIDDEN_RE.search(blob + name):
                add("hidden-unicode", server, name, "hidden characters in name, description or schema", file)
            for rule, rx in (("injection-phrasing", INJECTION_RE), ("sensitive-reference", SENSITIVE_RE),
                             ("exfil-hint", EXFIL_RE)):
                m = rx.search(blob)
                if m:
                    add(rule, server, name, f"'{m.group(0)}'", file)
            if len(tool.get("description") or "") > 2000:
                add("oversized-description", server, name, f"{len(tool['description'])} characters", file)
            for other, other_names in names_by_server.items():
                if other == server:
                    continue
                hits = sorted(n for n in other_names if len(n) > 3 and re.search(rf"\b{re.escape(n)}\b", blob))
                if hits:
                    add("tool-shadowing", server, name, f"mentions {other} tools: {', '.join(hits)}", file)
            ann = tool.get("annotations") or {}
            label = f"{server}/{name}"
            subject = f"{name} {tool.get('description', '')[:200]}"
            if UNTRUSTED_INPUT.search(name) or ann.get("openWorldHint") is True:
                classes["untrusted"].append(label)
            if PRIVATE_DATA.search(subject):
                classes["private"].append(label)
            if OUTBOUND_SINK.search(name) and ann.get("readOnlyHint") is not True:
                classes["sink"].append(label)

        if pins is not None and server in pins:
            pinned = pins[server]
            current = {t.get("name", "?"): tool_hash(t) for t in snap["tools"]}
            for name, digest in current.items():
                if name not in pinned:
                    add("tool-added", server, name, "new tool since pinning", file)
                elif pinned[name] != digest:
                    add("definition-changed", server, name, f"sha256 {pinned[name][:12]} -> {digest[:12]}", file)
            for name in pinned:
                if name not in current:
                    add("tool-removed", server, name, "no longer offered", file)

    if all(classes.values()):
        add("toxic-flow", "*", "*",
            f"untrusted input ({', '.join(classes['untrusted'][:3])}), private data "
            f"({', '.join(classes['private'][:3])}) and outbound sinks ({', '.join(classes['sink'][:3])}) "
            "are available to the same agent; require confirmation on the sinks or split the servers", "")
    return findings


def to_sarif(findings):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = [{"id": r, "shortDescription": {"text": RULES[r][2]}, "properties": {"cwe": RULES[r][1]}}
             for r in sorted({f["rule"] for f in findings})]
    results = []
    for f in findings:
        res = {"ruleId": f["rule"], "level": level[f["severity"]],
               "message": {"text": f"[{f['server']}/{f['tool']}] {f['detail']}"}}
        if f["file"]:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "mcp_tools_snapshot", "rules": rules}}, "results": results}]}


def cmd_check(args):
    snaps = []
    for path in args.snapshots:
        try:
            snap = load_snapshot(path)
        except (OSError, ValueError) as e:
            print(f"Error: {e}", file=sys.stderr)
            return 2
        snap["_file"] = str(path)
        snaps.append(snap)
    if len({s["server"] for s in snaps}) != len(snaps):
        print("Error: two snapshots have the same server name; use snapshot --label", file=sys.stderr)
        return 2

    pins = None
    if args.pins:
        pins = json.loads(args.pins.read_text(encoding="utf-8")) if args.pins.is_file() else {}
    findings = check_snapshots(snaps, pins)

    if args.pins and args.update_pins:
        for snap in snaps:
            pins[snap["server"]] = {t.get("name", "?"): tool_hash(t) for t in snap["tools"]}
        args.pins.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Pinned {sum(len(s['tools']) for s in snaps)} tools in {args.pins}", file=sys.stderr)

    findings.sort(key=lambda f: (-SEVERITIES.index(f["severity"]), f["server"], f["tool"]))
    if args.format == "json":
        report = json.dumps({"servers": [{"server": s["server"], "tools": len(s["tools"])} for s in snaps],
                             "findings": findings}, indent=2, ensure_ascii=False)
    elif args.format == "sarif":
        report = json.dumps(to_sarif(findings), indent=2, ensure_ascii=False)
    else:
        lines = [f"Checked {sum(len(s['tools']) for s in snaps)} tools from {len(snaps)} server(s); "
                 f"{len(findings)} finding(s)"]
        for f in findings:
            lines.append(f"  [{f['severity'].upper():<8}] {f['rule']:<21} {f['server']}/{f['tool']}: {f['detail']}")
        report = "\n".join(lines)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    if args.fail_on == "none":
        return 0
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f["severity"]) >= threshold for f in findings) else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Snapshot, check and pin MCP tool definitions",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("snapshot", help="Run initialize + tools/list against one server")
    sp.add_argument("--out", type=Path, required=True, help="Snapshot file to write")
    sp.add_argument("--url", help="Streamable HTTP endpoint")
    sp.add_argument("--header", action="append", help="HTTP header 'Name: value' (repeatable)")
    sp.add_argument("--config", type=Path, help="Client config file (.mcp.json, mcp.json) to read the server from")
    sp.add_argument("--server", help="Server name in --config")
    sp.add_argument("--label", help="Server label stored in the snapshot (default: serverInfo.name)")
    sp.add_argument("--timeout", type=float, default=30, help="Seconds to wait for each reply (default: 30)")
    sp.add_argument("command", nargs="*", help="stdio server command, after --")

    cp = sub.add_parser("check", help="Check snapshots offline")
    cp.add_argument("snapshots", nargs="+", type=Path)
    cp.add_argument("--pins", type=Path, help="Pin file with sha256 per server/tool")
    cp.add_argument("--update-pins", action="store_true", help="Record current hashes in --pins after checking")
    cp.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    cp.add_argument("--output", type=Path)
    cp.add_argument("--fail-on", choices=SEVERITIES[1:] + ["none"], default="high")

    args = ap.parse_args()
    if args.cmd == "snapshot" and args.config and not args.server:
        ap.error("--config needs --server")
    return cmd_snapshot(args) if args.cmd == "snapshot" else cmd_check(args)


if __name__ == "__main__":
    sys.exit(main())
