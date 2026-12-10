"""Tests for sca-trivy diff mode: trivy_diff.py and trivy_diff_scan.sh (with a stub trivy binary)."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "devsecops" / "sca-trivy" / "scripts"


def report(*vulns):
    """Trivy --format json layout (SchemaVersion 2) with one requirements.txt result."""
    return {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem",
            "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
                         "Vulnerabilities": [{"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": ver,
                                              "FixedVersion": "9.9.9", "Severity": sev}
                                             for vid, pkg, ver, sev in vulns]}]}


BASE = report(("CVE-2024-1", "requests", "2.31.0", "MEDIUM"), ("CVE-2024-2", "requests", "2.31.0", "HIGH"))
HEAD = report(("CVE-2024-2", "requests", "2.32.0", "HIGH"),        # still present after a bump: not new
              ("CVE-2021-3", "urllib3", "1.26.4", "HIGH"),         # new
              ("CVE-2021-4", "urllib3", "1.26.4", "LOW"))          # new, filtered by severity


class TrivyDiffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data):
        path = self.dir / name
        path.write_text(json.dumps(data))
        return path

    def test_new_vulnerabilities_only(self):
        out = self.dir / "new.json"
        r = subprocess.run([sys.executable, str(SCRIPTS / "trivy_diff.py"), "--base", str(self.write("b.json", BASE)),
                            "--head", str(self.write("h.json", HEAD)), "--severity", "HIGH,CRITICAL",
                            "--output", str(out)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("fixed: 1", r.stdout)
        ids = [v["VulnerabilityID"] for res in json.loads(out.read_text())["Results"] for v in res["Vulnerabilities"]]
        self.assertEqual(ids, ["CVE-2021-3"])

    def test_no_new_and_bad_input(self):
        base = self.write("b.json", BASE)
        r = subprocess.run([sys.executable, str(SCRIPTS / "trivy_diff.py"), "--base", str(base), "--head", str(base)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        bad = self.write("bad.json", [1, 2])
        r = subprocess.run([sys.executable, str(SCRIPTS / "trivy_diff.py"), "--base", str(bad), "--head", str(base)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    @unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "git and bash required")
    def test_scan_script_with_stub_trivy(self):
        # Stub: reports urllib3 only when requirements.txt in the scanned tree mentions it
        stub_dir = self.dir / "bin"
        stub_dir.mkdir()
        stub = stub_dir / "trivy"
        stub.write_text(textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import json, sys
            args = sys.argv[1:]
            out = args[args.index("--output") + 1]
            if args[0] == "convert":
                json.dump({{"version": "2.1.0", "runs": []}}, open(out, "w"))
                sys.exit(0)
            head = "urllib3" in open("requirements.txt").read()
            json.dump({json.dumps(HEAD)} if head else {json.dumps(BASE)}, open(out, "w"))
            """))
        stub.chmod(0o755)
        repo = self.dir / "repo"
        repo.mkdir()
        env = {**os.environ, "PATH": f"{stub_dir}{os.pathsep}{os.environ['PATH']}",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.example",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.example"}

        def git(*a):
            subprocess.run(["git", *a], cwd=repo, env=env, check=True, capture_output=True)

        git("init", "-q", "-b", "main")
        (repo / "requirements.txt").write_text("requests==2.31.0\n")
        (repo / "app.py").write_text("print('hi')\n")
        git("add", "-A")
        git("commit", "-qm", "base")
        git("switch", "-qc", "feature")
        scan = [str(SCRIPTS / "trivy_diff_scan.sh"), "--base-ref", "main", "--output", str(self.dir / "o.json"),
                "--sarif", str(self.dir / "o.sarif")]

        (repo / "app.py").write_text("print('changed')\n")
        git("commit", "-qam", "code only")
        r = subprocess.run(scan, cwd=repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("skipping", r.stdout)

        (repo / "requirements.txt").write_text("requests==2.32.0\nurllib3==1.26.4\n")
        git("commit", "-qam", "deps")
        r = subprocess.run(scan, cwd=repo, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("CVE-2021-3", r.stdout)
        self.assertTrue((self.dir / "o.sarif").is_file())
        worktrees = subprocess.run(["git", "worktree", "list"], cwd=repo, capture_output=True, text=True).stdout
        self.assertEqual(len(worktrees.strip().splitlines()), 1, "temporary worktree was not removed")


if __name__ == "__main__":
    unittest.main()
