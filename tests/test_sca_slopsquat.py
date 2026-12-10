"""Tests for sca-slopsquat check_packages.py with a fake registry (no network)."""

import importlib.util
import json
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "devsecops" / "sca-slopsquat" / "scripts" / "check_packages.py"
SPEC = importlib.util.spec_from_file_location("check_packages", SCRIPT)
cp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cp)

OLD = (datetime.now(timezone.utc) - timedelta(days=3000)).isoformat()
NEW = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()

REGISTRY = {
    "https://registry.npmjs.org/express": {
        "time": {"created": OLD}, "dist-tags": {"latest": "5.1.0"},
        "versions": {"4.21.2": {}, "5.1.0": {}}, "repository": {"url": "git+https://github.com/expressjs/express"},
        "maintainers": [{"name": "a"}]},
    "https://registry.npmjs.org/expresss": {
        "time": {"created": NEW}, "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"scripts": {"postinstall": "node x.js"}}}, "maintainers": [{"name": "b"}]},
    "https://pypi.org/pypi/requests/json": {
        "info": {"project_urls": {"Source": "https://github.com/psf/requests"}},
        "releases": {"2.32.2": [{"upload_time_iso_8601": OLD}], "2.32.3": [{"upload_time_iso_8601": OLD}]}},
    "https://api.npmjs.org/downloads/point/last-week/express": {"downloads": 1000000},
    "https://api.npmjs.org/downloads/point/last-week/expresss": {"downloads": 4},
    "https://pypistats.org/api/packages/requests/recent": {"data": {"last_month": 1000000}},
}


def fake_fetch(url, data=None):
    if data is not None:  # OSV
        name = data["package"]["name"]
        return 200, {"vulns": [{"id": "MAL-2025-1"}]} if name == "expresss" else {}
    return (200, REGISTRY[url]) if url in REGISTRY else (404, None)


class CheckPackagesTests(unittest.TestCase):
    def setUp(self):
        self._orig = cp.fetch_json
        cp.fetch_json = fake_fetch
        self.opts = types.SimpleNamespace(internal=["@acme/*"], no_downloads=False, min_age_days=90)
        self.popular = {"npm": cp.load_popular("npm"), "pypi": cp.load_popular("pypi")}

    def tearDown(self):
        cp.fetch_json = self._orig

    def rules(self, spec):
        eco, name, version = cp.parse_spec(spec)
        findings, _ = cp.assess((eco, name, version, "", 0), self.opts, self.popular[eco])
        return {f["rule"]: f["severity"] for f in findings}

    def test_legitimate_package_is_clean(self):
        self.assertEqual(self.rules("npm:express@5.1.0"), {})
        self.assertEqual(self.rules("pypi:requests==2.32.3"), {})

    def test_hallucinated_name_and_version(self):
        self.assertEqual(self.rules("pypi:requests-auth-helperz"), {"not-found": "critical"})
        self.assertEqual(self.rules("pypi:requests==9.9.9"), {"version-not-found": "high"})

    def test_new_typosquat_with_install_script_escalates(self):
        rules = self.rules("npm:expresss")
        self.assertEqual(rules["known-malicious"], "critical")
        for rule in ("typosquat", "install-script", "new-package", "few-releases", "low-downloads", "no-source-repo"):
            self.assertEqual(rules[rule], "high", rule)

    def test_internal_names(self):
        self.assertEqual(self.rules("npm:@acme/billing"), {"internal-name-unclaimed": "low"})

    def test_typo_targets(self):
        self.assertEqual(cp.typo_target("pypi", "reqeusts", self.popular["pypi"]), "requests")
        self.assertEqual(cp.typo_target("pypi", "python-requests", self.popular["pypi"]), "requests")
        self.assertIsNone(cp.typo_target("pypi", "requests", self.popular["pypi"]))
        self.assertIsNone(cp.typo_target("npm", "left-pad", self.popular["npm"]))

    def test_manifest_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("# deps\nrequests==2.32.3\nflask[async]>=3\n-r other.txt\ngit+https://x.example/r.git\n")
            pkg = Path(tmp) / "package.json"
            pkg.write_text(json.dumps({"dependencies": {"express": "5.1.0", "alias": "npm:lodash@4.17.21",
                                                        "local": "file:../x"}, "devDependencies": {"jest": "^30"}}))
            reqs = cp.requirements_deps(req, req.read_text())
            self.assertEqual([(d[1], d[2], d[4]) for d in reqs], [("requests", "2.32.3", 2), ("flask", None, 3)])
            npm = cp.package_json_deps(pkg, pkg.read_text())
            self.assertEqual([(d[1], d[2]) for d in npm], [("express", "5.1.0"), ("lodash", "4.17.21"),
                                                            ("jest", None)])


if __name__ == "__main__":
    unittest.main()
