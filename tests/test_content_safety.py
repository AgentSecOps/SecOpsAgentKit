"""Tests for the content safety patterns."""

import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_content_safety", Path(__file__).resolve().parents[1] / "scripts" / "check_content_safety.py")
safety = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(safety)
PATTERNS = {name: pattern for name, pattern, _ in safety.CHECKS}


class ContentSafetyPatternTests(unittest.TestCase):
    def assertFlags(self, check, line):
        self.assertTrue(PATTERNS[check].search(line), f"{check} should flag: {line}")

    def assertClean(self, check, line):
        self.assertFalse(PATTERNS[check].search(line), f"{check} should not flag: {line}")

    def test_unpinned_actions(self):
        self.assertFlags("unpinned-action", "      - uses: actions/checkout@v4")
        self.assertFlags("unpinned-action", "uses: aquasecurity/trivy-action@master")
        self.assertFlags("unpinned-action", "uses: github/codeql-action/upload-sarif@v3")
        self.assertClean("unpinned-action",
                         "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1")

    def test_pipe_to_shell(self):
        self.assertFlags("pipe-to-shell", "curl -sSfL https://x.example/install.sh | sh -s -- -b /usr/local/bin")
        self.assertFlags("pipe-to-shell", "wget -qO- https://x.example/i.sh | sudo bash")
        self.assertFlags("pipe-to-shell", "bash <(curl -s -L https://x.example/detect.sh)")
        self.assertClean("pipe-to-shell", "curl -sSfLO https://x.example/tool.tar.gz")
        self.assertClean("pipe-to-shell", "curl -s https://api.example/x | jq .")

    def test_payloads_and_blobs(self):
        self.assertFlags("powershell-reverse-shell",
                         "$c = New-Object System.Net.Sockets.TCPClient('h',4444);$s = $c.GetStream()")
        self.assertFlags("encoded-blob", "A" * 220)
        self.assertClean("encoded-blob", "sha256: " + "a" * 64)

    def test_placeholder_domains(self):
        self.assertFlags("placeholder-domain", "nmap -sV api.target.com")
        self.assertFlags("placeholder-domain", "https://target-app.com/login")
        self.assertClean("placeholder-domain", "https://target-app.example/login")
        self.assertClean("placeholder-domain", "https://mytarget.com")

    def test_public_ip_detection(self):
        self.assertTrue(safety.is_public("8.8.8.8"))
        for ip in ("10.0.0.1", "192.168.1.10", "127.0.0.1", "203.0.113.10", "198.51.100.1", "0.0.0.0"):
            self.assertFalse(safety.is_public(ip), ip)

    def test_allow_marker(self):
        self.assertEqual(safety.ALLOW_RE.findall("x  # content-safety: allow pipe-to-shell (example)"),
                         ["pipe-to-shell"])


if __name__ == "__main__":
    unittest.main()
