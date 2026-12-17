import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from envguard import detect, scan, LIMIT


class ScanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_redaction(self):
        sample = "synthetic-only-123"
        (self.root / ".env").write_text("PORT=80\nexport APP_SECRET=" + sample)
        for flags in ([], ["--json"]):
            result = subprocess.run([sys.executable, "envguard.py", str(self.root), *flags],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(sample, result.stdout + result.stderr)
            if flags:
                self.assertEqual(json.loads(result.stdout)["findings"][0]["line"], 2)

    def test_rules(self):
        for prefix, rule in [("ghp_", "github-token"), ("sk-", "api-token"),
                             ("github_pat_", "github-token")]:
            self.assertEqual(detect(prefix + "a" * 50), rule)
        self.assertEqual(detect("AKIA" + "A" * 16), "aws-key-id")
        self.assertEqual(detect("-----BEGIN " + "RSA PRIVATE KEY-----"), "private-key")

    def test_quotes(self):
        self.assertEqual(detect('"db_password": "fake test data"'), "sensitive-assignment")

    def test_references(self):
        for line in ["API_KEY=$MY_SECRET", "TOKEN=changeme", "TOKEN=process.env.MY_TOKEN",
                     '"api-token": re.compile("sample")', "PORT=8080"]:
            self.assertIsNone(detect(line))

    def test_skipped(self):
        (self.root / ".git").mkdir()
        (self.root / "large").write_bytes(b"x" * (LIMIT + 1))
        (self.root / "binary").write_bytes(b"\0")
        (self.root / "invalid").write_bytes(b"\xff")
        self.assertEqual(scan(self.root)["skipped"], 4)

    def test_symlink(self):
        try:
            (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("Symlinks unavailable")
        self.assertEqual(scan(self.root)["skipped"], 1)

    def test_exit_codes(self):
        for expected in [2, 0]:
            result = subprocess.run([sys.executable, "envguard.py", str(self.root)],
                                    capture_output=True)
            self.assertEqual(result.returncode, expected)
            (self.root / "clean").touch()
        self.assertTrue(scan(self.root / "missing")["errors"])
