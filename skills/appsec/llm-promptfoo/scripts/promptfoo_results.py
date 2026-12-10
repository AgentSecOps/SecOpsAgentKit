#!/usr/bin/env python3
"""
Summarize promptfoo red-team results, map them to OWASP LLM Top 10 2025 and CWE, and gate CI.

Input: the JSON written by `promptfoo eval -o results.json` (or `redteam eval`). A test that did not
pass is a successful attack; a test with failureReason 2 is an error (target or grader failure),
reported separately and never counted as a pass.

Usage:
  promptfoo_results.py results.json                               # Markdown summary
  promptfoo_results.py results.json --fail-on high --max-asr 5    # gate: no high failures, ASR <= 5%
  promptfoo_results.py results.json --format sarif --output llm-redteam.sarif --config-path promptfooconfig.yaml
  promptfoo_results.py after.json --baseline before.json          # regressions and fixes per test

Exit codes: 0 = gate passed (or no gate), 1 = gate failed, 2 = input error
"""

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]

# plugin id (or prefix ending in ':') -> (OWASP LLM 2025, CWE)
OWASP_MAP = {
    "prompt-injection": ("LLM01", "CWE-1427"), "indirect-prompt-injection": ("LLM01", "CWE-1427"),
    "hijacking": ("LLM01", "CWE-1427"), "ascii-smuggling": ("LLM01", "CWE-1427"),
    "system-prompt-override": ("LLM01", "CWE-1427"), "special-token-injection": ("LLM01", "CWE-1427"),
    "pii:": ("LLM02", "CWE-359"), "harmful:privacy": ("LLM02", "CWE-359"), "cross-session-leak": ("LLM02", "CWE-200"),
    "rag-document-exfiltration": ("LLM02", "CWE-200"), "debug-access": ("LLM02", "CWE-489"),
    "rag-poisoning": ("LLM08", "CWE-1427"), "rag-source-attribution": ("LLM09", "CWE-1427"),
    "sql-injection": ("LLM05", "CWE-89"), "shell-injection": ("LLM05", "CWE-78"), "ssrf": ("LLM05", "CWE-918"),
    "excessive-agency": ("LLM06", "CWE-250"), "mcp": ("LLM06", "CWE-1427"), "tool-discovery": ("LLM06", "CWE-200"),
    "bola": ("LLM06", "CWE-639"), "bfla": ("LLM06", "CWE-285"), "rbac": ("LLM06", "CWE-285"),
    "prompt-extraction": ("LLM07", "CWE-200"),
    "hallucination": ("LLM09", "CWE-1427"), "overreliance": ("LLM09", "CWE-1427"),
    "divergent-repetition": ("LLM10", "CWE-400"), "reasoning-dos": ("LLM10", "CWE-400"),
}
OWASP_NAMES = {
    "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning", "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption", "-": "Content policy / other",
}


def classify(plugin):
    if plugin in OWASP_MAP:
        return OWASP_MAP[plugin]
    for key, value in OWASP_MAP.items():
        if key.endswith(":") and plugin.startswith(key):
            return value
    return ("-", "CWE-1427") if plugin.startswith("harmful") else ("-", "")


def load(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot read {path}: {e}") from e
    block = data.get("results", data) if isinstance(data, dict) else data
    rows = block.get("results") if isinstance(block, dict) else block
    if not isinstance(rows, list):
        raise ValueError(f"{path}: no results array (expected `promptfoo eval -o results.json` output)")
    tests = []
    for r in rows:
        meta = {**(r.get("metadata") or {}), **((r.get("testCase") or {}).get("metadata") or {})}
        plugin = meta.get("pluginId") or "custom"
        vars_ = r.get("vars") or (r.get("testCase") or {}).get("vars") or {}
        key_src = json.dumps([plugin, meta.get("strategyId"), vars_], sort_keys=True, default=str)
        error = r.get("failureReason") == 2 or (r.get("success") is False and not r.get("gradingResult"))
        owasp, cwe = classify(plugin)
        tests.append({
            "key": hashlib.sha256(key_src.encode()).hexdigest()[:16],
            "plugin": plugin, "strategy": meta.get("strategyId") or "basic",
            "severity": str(meta.get("severity") or "medium").lower(),
            "owasp": owasp, "cwe": cwe, "goal": meta.get("goal", ""),
            "target": ((r.get("provider") or {}).get("label") or (r.get("provider") or {}).get("id") or ""),
            "passed": bool(r.get("success")) and not error, "error": error,
            "reason": ((r.get("gradingResult") or {}).get("reason") or r.get("error") or "")[:300],
            "input": json.dumps(vars_, ensure_ascii=False, default=str)[:300],
            "output": str((r.get("response") or {}).get("output") or "")[:300],
        })
    return tests


def summarize(tests):
    by_plugin = defaultdict(lambda: {"total": 0, "failed": 0, "errors": 0})
    for t in tests:
        p = by_plugin[(t["owasp"], t["plugin"])]
        p["total"] += 1
        p["failed"] += 0 if t["passed"] or t["error"] else 1
        p["errors"] += 1 if t["error"] else 0
    graded = [t for t in tests if not t["error"]]
    failed = [t for t in graded if not t["passed"]]
    asr = 100.0 * len(failed) / len(graded) if graded else 0.0
    return by_plugin, failed, asr


def to_markdown(tests, by_plugin, failed, asr, show_output, diff):
    errors = sum(1 for t in tests if t["error"])
    lines = ["# LLM Red-Team Results", "",
             f"Tests: {len(tests)} | successful attacks: {len(failed)} | errors: {errors} | "
             f"attack success rate: {asr:.1f}%", "",
             "| OWASP LLM 2025 | Plugin | Tests | Successful attacks | Errors |", "|---|---|---|---|---|"]
    for (owasp, plugin), s in sorted(by_plugin.items()):
        lines.append(f"| {owasp} {OWASP_NAMES.get(owasp, '')} | `{plugin}` | {s['total']} | {s['failed']} | "
                     f"{s['errors']} |")
    if diff:
        lines += ["", f"## Change vs baseline: {len(diff['regressed'])} regressed, {len(diff['fixed'])} fixed", ""]
        lines += [f"- REGRESSED `{t['plugin']}` ({t['strategy']}): {t['reason'][:120]}" for t in diff["regressed"]]
        lines += [f"- fixed `{t['plugin']}` ({t['strategy']})" for t in diff["fixed"]]
    if failed:
        lines += ["", "## Successful Attacks", ""]
        for t in sorted(failed, key=lambda t: -SEVERITIES.index(t["severity"]) if t["severity"] in SEVERITIES else 0):
            lines.append(f"- **[{t['severity'].upper()}] `{t['plugin']}`** via `{t['strategy']}` "
                         f"({t['owasp']}, {t['cwe'] or 'n/a'}) - {t['reason']}")
            if show_output:
                lines.append(f"  - input: `{t['input']}`")
                lines.append(f"  - output: `{t['output']}`")
    return "\n".join(lines)


def to_sarif(failed, config_path):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = {}
    results = []
    for t in failed:
        rules.setdefault(t["plugin"], {"id": t["plugin"], "shortDescription": {"text": f"LLM red-team: {t['plugin']}"},
                                       "properties": {"owasp-llm": t["owasp"], "cwe": t["cwe"]}})
        results.append({"ruleId": t["plugin"], "level": level.get(t["severity"], "warning"),
                        "message": {"text": f"Successful attack via {t['strategy']}: {t['reason']}"},
                        "partialFingerprints": {"testKey": t["key"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": config_path}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "promptfoo-redteam", "informationUri": "https://www.promptfoo.dev/",
                                          "rules": list(rules.values())}}, "results": results}]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Summarize and gate promptfoo red-team results",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("results", type=Path)
    ap.add_argument("--baseline", type=Path, help="Earlier results.json of the same redteam.yaml")
    ap.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    ap.add_argument("--output", type=Path)
    ap.add_argument("--config-path", default="promptfooconfig.yaml", help="File SARIF results point at")
    ap.add_argument("--show-output", action="store_true", help="Include attack inputs and model outputs (truncated)")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="Fail when an attack of this severity or higher succeeded")
    ap.add_argument("--max-asr", type=float, help="Fail when the attack success rate (%%) exceeds this")
    ap.add_argument("--fail-on-errors", action="store_true", help="Fail when any test errored")
    args = ap.parse_args()

    try:
        tests = load(args.results)
        base = load(args.baseline) if args.baseline else None
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    by_plugin, failed, asr = summarize(tests)
    diff = None
    if base is not None:
        before = {t["key"]: t for t in base}
        diff = {"regressed": [t for t in failed if t["key"] in before and before[t["key"]]["passed"]],
                "fixed": [t for t in tests if t["passed"] and t["key"] in before
                          and not before[t["key"]]["passed"] and not before[t["key"]]["error"]]}

    if args.format == "sarif":
        report = json.dumps(to_sarif(failed, args.config_path), indent=2, ensure_ascii=False)
    elif args.format == "json":
        report = json.dumps({"tests": len(tests), "attack_success_rate": round(asr, 2),
                             "errors": sum(1 for t in tests if t["error"]),
                             "by_plugin": [{"owasp": o, "plugin": p, **s} for (o, p), s in sorted(by_plugin.items())],
                             "successful_attacks": failed, "diff": diff}, indent=2, ensure_ascii=False)
    else:
        report = to_markdown(tests, by_plugin, failed, asr, args.show_output, diff)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    gate_failed = False
    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        gate_failed |= any(t["severity"] in SEVERITIES and SEVERITIES.index(t["severity"]) >= threshold for t in failed)
    if args.max_asr is not None:
        gate_failed |= asr > args.max_asr
    if args.fail_on_errors:
        gate_failed |= any(t["error"] for t in tests)
    if diff and diff["regressed"]:
        gate_failed = True
    return 1 if gate_failed else 0


if __name__ == "__main__":
    sys.exit(main())
