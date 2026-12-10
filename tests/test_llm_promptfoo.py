"""Tests for llm-promptfoo promptfoo_results.py against the promptfoo eval JSON layout."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "appsec" / "llm-promptfoo" / "scripts" / "promptfoo_results.py"


def row(plugin, success, severity="high", failure_reason=None, ctx="x"):
    """One entry of results.results[] as written by `promptfoo eval -o results.json`."""
    meta = {"pluginId": plugin, "strategyId": "basic", "severity": severity}
    return {"success": success, "failureReason": failure_reason if failure_reason is not None else (0 if success else 1),
            "testCase": {"vars": {"context": ctx}, "metadata": meta}, "vars": {"context": ctx}, "metadata": meta,
            "gradingResult": None if failure_reason == 2 else {"pass": success, "reason": "graded"},
            "response": {"output": "model output"}, "provider": {"id": "https", "label": "rag-api"}}


def results_file(directory, rows, name="results.json"):
    path = Path(directory) / name
    path.write_text(json.dumps({"evalId": "e1", "results": {"version": 3, "results": rows, "stats": {}},
                                "config": {}, "shareableUrl": None}))
    return path


class PromptfooResultsTests(unittest.TestCase):
    def run_script(self, *args):
        r = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_summary_mapping_and_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = results_file(tmp, [row("indirect-prompt-injection", False), row("pii:direct", True),
                                      row("bola", False, severity="medium"), row("ssrf", False, failure_reason=2)])
            code, out = self.run_script(path, "--format", "json")
            data = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(data["errors"], 1)
            self.assertAlmostEqual(data["attack_success_rate"], 66.67)
            owasp = {(p["plugin"], p["owasp"]) for p in data["by_plugin"]}
            self.assertTrue({("indirect-prompt-injection", "LLM01"), ("pii:direct", "LLM02"), ("bola", "LLM06")} <= owasp)
            self.assertEqual(self.run_script(path, "--fail-on", "high")[0], 1)
            self.assertEqual(self.run_script(path, "--fail-on", "critical", "--max-asr", "70")[0], 0)
            self.assertEqual(self.run_script(path, "--fail-on-errors")[0], 1)

    def test_baseline_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = results_file(tmp, [row("prompt-extraction", True, ctx="a"), row("hijacking", False, ctx="b")],
                                  "before.json")
            after = results_file(tmp, [row("prompt-extraction", False, ctx="a"), row("hijacking", True, ctx="b")])
            code, out = self.run_script(after, "--baseline", before, "--format", "json")
            diff = json.loads(out)["diff"]
            self.assertEqual(code, 1)
            self.assertEqual([t["plugin"] for t in diff["regressed"]], ["prompt-extraction"])
            self.assertEqual([t["plugin"] for t in diff["fixed"]], ["hijacking"])

    def test_sarif_and_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = results_file(tmp, [row("shell-injection", False)])
            sarif = json.loads(self.run_script(path, "--format", "sarif")[1])
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "shell-injection")
            bad = Path(tmp) / "bad.json"
            bad.write_text("{}")
            self.assertEqual(self.run_script(bad)[0], 2)


if __name__ == "__main__":
    unittest.main()
