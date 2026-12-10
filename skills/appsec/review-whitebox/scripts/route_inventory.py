#!/usr/bin/env python3
"""
Build an HTTP route inventory from source code as the starting point of an authorization review.

For every route found it records method, path, handler, location, the authentication or
authorization markers visible at the route (decorators, dependencies, middleware arguments,
annotations), whether the path carries an object identifier, and a review priority:

  high    object identifier in the path and no auth marker found (BOLA/IDOR candidate)
  medium  state-changing method (POST/PUT/PATCH/DELETE) and no auth marker found
  low     everything else

"No marker found" is a lead, not a finding: auth may be applied globally (middleware, router
prefixes, gateway) or inside the handler. Confirm by reading the code.

Frameworks: Flask, FastAPI, Django (urls.py + view decorators/mixins/DRF permission_classes),
Express/Koa-style routers, Spring MVC/WebFlux annotations, Go (net/http, gin, echo, chi, gorilla).

Usage:
  route_inventory.py src/                         # Markdown table
  route_inventory.py . --format csv --output routes.csv
  route_inventory.py . --format json --priority high

Exit codes: 0 = success, 2 = usage error
"""

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", "target",
             ".tox", ".mypy_cache", "site-packages", "test", "tests", "__tests__", "spec"}
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE", "ANY"}
ID_PARAM_RE = re.compile(r"(\{[^}]*\}|<[^>]+>|:[A-Za-z_]\w*|\(\?P<\w+>)", re.I)

PY_AUTH_RE = re.compile(r"login_required|jwt_required|auth_required|requires?_auth|permission_required|"
                        r"roles?_required|user_passes_test|staff_member_required|Depends\(\s*\w*(user|auth|token|"
                        r"permission|scope|admin)\w*|Security\(|LoginRequiredMixin|PermissionRequiredMixin|"
                        r"UserPassesTestMixin|permission_classes|IsAuthenticated|authentication_classes", re.I)
JS_AUTH_RE = re.compile(r"\b(auth\w*|authenticate\w*|requireAuth\w*|isAuthenticated|ensureLoggedIn|ensureAuth\w*|"
                        r"verifyToken|verifyJwt|checkJwt|jwtCheck|protect|authorize\w*|requireRole\w*|"
                        r"requirePermission\w*|passport\.authenticate|isAdmin|requireUser|withAuth)\b", re.I)
JAVA_AUTH_RE = re.compile(r"@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b")
GO_AUTH_RE = re.compile(r"\b\w*(auth|Auth|jwt|JWT|Jwt|token|Token|protect|Protect|permission|Permission|"
                        r"RequireUser|requireUser)\w*\b")

# Python
PY_DECOR_ROUTE = re.compile(r"^\s*@(\w+(?:\.\w+)*)\.(route|get|post|put|patch|delete|api_route|websocket)\(\s*"
                            r"[rf]?['\"]([^'\"]*)['\"](.*)$")
PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(|^\s*class\s+(\w+)\s*[(:]")
DJANGO_PATH = re.compile(r"\b(path|re_path|url)\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*([\w.]+)")
# JavaScript / TypeScript
JS_ROUTE = re.compile(r"\b(\w+)\.(get|post|put|patch|delete|all|options|head)\(\s*['\"`]([^'\"`]+)['\"`]\s*(,.*)?$")
JS_USE = re.compile(r"\b\w+\.use\(([^)]*)\)")
# Java (Spring)
JAVA_MAPPING = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*(\((.*)\))?")
JAVA_PATH = re.compile(r"(?:value|path)?\s*=?\s*\{?\s*\"([^\"]*)\"")
JAVA_METHOD_DECL = re.compile(r"^\s*(?:public|protected|private)?\s*(?:static\s+)?[\w<>\[\], ?]+\s+(\w+)\s*\(")
JAVA_CLASS = re.compile(r"\bclass\s+(\w+)")
# Go
GO_ROUTE = re.compile(r"\b(\w+)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Handle|HandleFunc|Any)\(\s*"
                      r"\"([^\"]+)\"\s*(,.*)?$")


def priority(method, path, markers):
    if markers:
        return "low"
    if ID_PARAM_RE.search(path):
        return "high"
    return "medium" if method in STATE_CHANGING else "low"


def route(framework, method, path, handler, file, line, markers, note=""):
    markers = sorted(set(markers))
    return {"method": method, "path": path, "handler": handler, "file": str(file), "line": line,
            "framework": framework, "auth_markers": markers, "object_id": bool(ID_PARAM_RE.search(path)),
            "priority": priority(method, path, markers), "note": note}


def scan_python(path, lines, view_markers):
    out = []
    for i, line in enumerate(lines):
        m = PY_DECOR_ROUTE.match(line)
        if not m:
            continue
        verb, rpath, rest = m.group(2), m.group(3), m.group(4)
        methods = re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]", rest, re.I)
        if verb in ("route", "api_route"):
            methods = [x.upper() for x in methods] or ["GET"]
        else:
            methods = ["WS" if verb == "websocket" else verb.upper()]
        # decorators above and below, and the def signature up to the closing "):"
        block_start = i
        while block_start > 0 and lines[block_start - 1].lstrip().startswith("@"):
            block_start -= 1
        j, handler, sig = i, "?", []
        while j < len(lines) and j < i + 40:
            d = PY_DEF.match(lines[j])
            sig.append(lines[j])
            if d:
                handler = d.group(1) or d.group(2)
                k = j
                while k < len(lines) and k < j + 15 and not re.search(r"\)\s*(->[^:]*)?:\s*(#.*)?$", lines[k]):
                    k += 1
                    sig.append(lines[k] if k < len(lines) else "")
                break
            j += 1
        text = "\n".join(lines[block_start:i] + sig)
        markers = [m.group(0) for m in PY_AUTH_RE.finditer(text)]
        framework = "fastapi" if "Depends" in text or verb == "api_route" or "response_model" in rest else "flask"
        for method in methods:
            out.append(route(framework, method, rpath, handler, path, i + 1, markers))
    if path.name == "urls.py" or "urlpatterns" in "\n".join(lines):
        for i, line in enumerate(lines):
            for kind, rpath, view in DJANGO_PATH.findall(line):
                if view in ("include",) or "include(" in line:
                    continue
                name = view.split(".")[-1]
                if name == "as_view":
                    name = view.split(".")[-2]
                markers = view_markers.get(name, [])
                note = "" if name in view_markers else "view not resolved; check it for auth"
                out.append(route("django", "ANY", "/" + rpath.lstrip("^"), view, path, i + 1, markers, note))
    return out


def python_view_markers(files):
    """Map Python function/class names to auth markers found in their decorators, bases and body head."""
    markers = {}
    for path, lines in files:
        for i, line in enumerate(lines):
            d = PY_DEF.match(line)
            if not d:
                continue
            name = d.group(1) or d.group(2)
            start = i
            while start > 0 and lines[start - 1].lstrip().startswith("@"):
                start -= 1
            text = "\n".join(lines[start:i + 8])
            found = [m.group(0) for m in PY_AUTH_RE.finditer(text)]
            markers.setdefault(name, [])
            markers[name] += found
    return markers


def scan_js(path, lines):
    out = []
    file_level = []
    for line in lines:
        u = JS_USE.search(line)
        if u:
            file_level += [m.group(0) for m in JS_AUTH_RE.finditer(u.group(1))]
    for i, line in enumerate(lines):
        m = JS_ROUTE.search(line)
        if not m or m.group(1) in ("console", "res", "req", "axios", "http", "fetch", "client", "api", "map",
                                   "headers", "params", "query", "cache", "store", "localStorage", "searchParams"):
            continue
        if not m.group(3).startswith(("/", "*")):
            continue
        args = m.group(4) or ""
        if not re.search(r"\)\s*;?\s*$", args):  # call continues on the next lines
            args += " " + " ".join(lines[i + 1:i + 3])
        head = re.split(r"=>|\bfunction\b", args)[0]
        markers = [x.group(0) for x in JS_AUTH_RE.finditer(head)]
        note = f"router-level middleware: {', '.join(sorted(set(file_level)))}" if file_level and not markers else ""
        if "=>" in args or re.search(r"\bfunction\b", args):
            handler = "(inline)"
        else:
            handler = (re.sub(r"\)\s*;?\s*$", "", args.strip()).split(",")[-1].strip() or "?")[:60]
        out.append(route("express", m.group(2).upper().replace("ALL", "ANY"), m.group(3), handler,
                         path, i + 1, markers, note))
    return out


def scan_java(path, lines):
    out = []
    class_prefix, class_markers, in_class = "", [], False
    for i, line in enumerate(lines):
        if JAVA_CLASS.search(line) and not in_class:
            in_class = True
            head = "\n".join(lines[max(0, i - 10):i])
            class_markers = JAVA_AUTH_RE.findall(head)
            cm = re.search(r"@RequestMapping\s*\((.*)\)", head)
            if cm:
                p = JAVA_PATH.search(cm.group(1))
                class_prefix = p.group(1) if p else ""
            continue
        m = JAVA_MAPPING.search(line)
        if not m or not in_class:
            continue
        kind, args = m.group(1), m.group(3) or ""
        p = JAVA_PATH.search(args)
        sub = p.group(1) if p else ""
        if kind == "Request":
            methods = re.findall(r"RequestMethod\.(\w+)", args) or ["ANY"]
        else:
            methods = [kind.upper()]
        handler, ann = "?", [line]
        for j in range(i + 1, min(i + 12, len(lines))):
            d = JAVA_METHOD_DECL.match(lines[j])
            if d and not lines[j].lstrip().startswith("@"):
                handler = d.group(1)
                break
            ann.append(lines[j])
        ann += lines[max(0, i - 4):i]
        markers = class_markers + JAVA_AUTH_RE.findall("\n".join(ann))
        markers = [x for x in markers if x not in ("PermitAll",)] + (["PermitAll (public)"] if "PermitAll" in markers
                                                                      else [])
        for method in methods:
            out.append(route("spring", method, (class_prefix.rstrip("/") + "/" + sub.lstrip("/")) or "/",
                             handler, path, i + 1, markers))
    return out


def scan_go(path, lines):
    out = []
    for i, line in enumerate(lines):
        m = GO_ROUTE.search(line)
        if not m:
            continue
        verb, rpath, rest = m.group(2), m.group(3), m.group(4) or ""
        if verb in ("Handle", "HandleFunc"):
            pm = re.match(r"(GET|POST|PUT|PATCH|DELETE)\s+(/.*)", rpath)
            method, rpath = (pm.group(1), pm.group(2)) if pm else ("ANY", rpath)
        else:
            method = verb.upper()
        if not rpath.startswith("/"):
            continue
        handlers = [h.strip() for h in rest.strip(", )").split(",") if h.strip()]
        # every argument before the final handler is middleware; a wrapped final handler counts too
        markers = [x.group(0) for h in handlers[:-1] for x in GO_AUTH_RE.finditer(h)]
        wrapped = re.match(r"(\w*(?:auth|Auth|jwt|JWT|protect|Protect)\w*)\(", handlers[-1]) if handlers else None
        if wrapped:
            markers.append(wrapped.group(1))
        handler = re.sub(r"^\w+\((.*)", r"\1", handlers[-1]).rstrip(")") if handlers else "?"
        out.append(route("go", method, rpath, handler[:60], path, i + 1, markers))
    return out


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if path.is_file() and not any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            if path.suffix in (".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".go"):
                yield path


def main() -> int:
    ap = argparse.ArgumentParser(description="HTTP route inventory with auth markers for authorization review",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--format", choices=["markdown", "csv", "json"], default="markdown")
    ap.add_argument("--output", type=Path)
    ap.add_argument("--priority", choices=["high", "medium", "low"], help="Only routes at this priority or above")
    ap.add_argument("--include-tests", action="store_true", help="Also scan test directories")
    args = ap.parse_args()
    if args.include_tests:
        SKIP_DIRS.difference_update({"test", "tests", "__tests__", "spec"})

    sources = []
    for root in args.paths:
        if not root.exists():
            print(f"Error: {root} not found", file=sys.stderr)
            return 2
        for path in iter_files(root):
            try:
                sources.append((path, path.read_text(encoding="utf-8", errors="replace").splitlines()))
            except OSError:
                continue
    view_markers = python_view_markers([s for s in sources if s[0].suffix == ".py"])
    routes = []
    for path, lines in sources:
        if path.suffix == ".py":
            routes += scan_python(path, lines, view_markers)
        elif path.suffix in (".js", ".ts", ".mjs", ".cjs"):
            routes += scan_js(path, lines)
        elif path.suffix in (".java", ".kt"):
            routes += scan_java(path, lines)
        elif path.suffix == ".go":
            routes += scan_go(path, lines)

    order = {"high": 0, "medium": 1, "low": 2}
    if args.priority:
        routes = [r for r in routes if order[r["priority"]] <= order[args.priority]]
    routes.sort(key=lambda r: (order[r["priority"]], r["path"], r["method"]))

    if args.format == "json":
        report = json.dumps(routes, indent=2)
    elif args.format == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(routes[0]) if routes else ["method", "path"])
        writer.writeheader()
        for r in routes:
            writer.writerow({**r, "auth_markers": "; ".join(r["auth_markers"])})
        report = buf.getvalue().rstrip("\n")
    else:
        counts = {p: sum(1 for r in routes if r["priority"] == p) for p in order}
        lines = [f"# Route Inventory ({len(routes)} routes: {counts['high']} high, {counts['medium']} medium, "
                 f"{counts['low']} low priority)", "",
                 "| Priority | Method | Path | Handler | Auth markers | Location |", "|---|---|---|---|---|---|"]
        for r in routes:
            auth = ", ".join(r["auth_markers"]) or ("none found" + (f" ({r['note']})" if r["note"] else ""))
            lines.append(f"| {r['priority']} | {r['method']} | `{r['path']}` | `{r['handler']}` | {auth} | "
                         f"{r['file']}:{r['line']} |")
        report = "\n".join(lines)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
