"""Hardening tests: redaction, env loading, risk scan, TLS verification."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from hardening import load_dotenv, redact, risk_scan  # noqa: E402


class HardeningTests(unittest.TestCase):
    def test_redact_common_secret_shapes(self):
        text = ("Bearer abc.def-ghi sk-1234567890 ghp_abcdefghi "
                "github_pat_abcdefghij")
        out = redact(text)
        for secret in ("abc.def-ghi", "sk-1234567890", "ghp_abcdefghi",
                       "github_pat_abcdefghij"):
            self.assertNotIn(secret, out)
        self.assertIn("[REDACTED", out)

    def test_load_dotenv_never_overrides_real_env(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            env.write_text("LINKCHECK_KEEP=from_file\nLINKCHECK_NEW=new\n")
            os.environ["LINKCHECK_KEEP"] = "from_env"
            os.environ.pop("LINKCHECK_NEW", None)
            try:
                load_dotenv(env)
                self.assertEqual(os.environ["LINKCHECK_KEEP"], "from_env")
                self.assertEqual(os.environ["LINKCHECK_NEW"], "new")
            finally:
                os.environ.pop("LINKCHECK_NEW", None)
                os.environ.pop("LINKCHECK_KEEP", None)

    def test_risk_scan_flags_without_writing(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.py"
            bad.write_text("ctx.verify_mode = ssl.CERT_NONE\nshell=True\n")
            before = bad.read_text()
            labels = {f["label"] for f in risk_scan(d)}
            self.assertTrue({"tls_verify_disabled", "shell_true"} <= labels)
            self.assertEqual(bad.read_text(), before)

    def test_check_links_keeps_tls_verification_on(self):
        source = (REPO_ROOT / "scripts" / "check_links.py").read_text()
        self.assertNotIn("CERT_NONE", source)
        self.assertNotIn("check_hostname = False", source)

    def test_risk_scan_cli(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "hardening.py"), d],
                capture_output=True, text=True)
            self.assertIn(r.returncode, (0, 1))
            self.assertIn("report only", r.stdout)


if __name__ == "__main__":
    unittest.main()
