"""Setup and test-isolation regressions; no personal data is used."""
import contextlib
import io
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from dotenv import dotenv_values
from setup_project import initialize_settings
from test_support import isolated_app


class ProjectToolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sharing-setup-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Isolate app settings, but keep Windows system variables for subprocesses.
        clean_environment = dict(os.environ)
        for name in ('SECRET_KEY', 'CLAMSCAN', 'REQUIRE_ANTIVIRUS', 'SESSION_COOKIE_SECURE'):
            clean_environment.pop(name, None)
        self.environment = patch.dict(os.environ, clean_environment, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)

    def test_fresh_settings_are_private_and_repeatable(self):
        settings = initialize_settings(self.root)
        first = settings.read_bytes()
        self.assertGreaterEqual(len(dotenv_values(settings)["SECRET_KEY"]), 32)
        initialize_settings(self.root)
        self.assertEqual(settings.read_bytes(), first)
        if os.name != "nt":
            self.assertEqual(settings.stat().st_mode & 0o777, 0o600)

    def test_blank_example_gets_a_secret_and_keeps_antivirus_settings(self):
        settings = self.root / ".env"
        settings.write_text("# keep this comment\nSECRET_KEY=\nREQUIRE_ANTIVIRUS=1\nCLAMSCAN=/custom/scanner\n")
        initialize_settings(self.root)
        values = dotenv_values(settings)
        self.assertGreaterEqual(len(values["SECRET_KEY"]), 32)
        self.assertEqual(values["REQUIRE_ANTIVIRUS"], "1")
        self.assertEqual(values["CLAMSCAN"], "/custom/scanner")
        self.assertIn("# keep this comment", settings.read_text())

    def test_missing_session_setting_is_added_without_replacing_file_keys(self):
        settings = self.root / ".env"
        settings.write_text("CLAMSCAN=/custom/scanner\n")
        keys = self.root / "keys"
        keys.mkdir()
        original = secrets.token_bytes(32)
        (keys / "aes_key.bin").write_bytes(original)
        initialize_settings(self.root)
        self.assertEqual((keys / "aes_key.bin").read_bytes(), original)
        self.assertEqual(os.environ["CLAMSCAN"], "/custom/scanner")

    def test_existing_session_secret_is_preserved(self):
        settings = self.root / ".env"
        value = secrets.token_hex(32)
        settings.write_text("SECRET_KEY=" + value + "\n")
        initialize_settings(self.root)
        self.assertEqual(dotenv_values(settings)["SECRET_KEY"], value)
        self.assertEqual(os.environ["SECRET_KEY"], value)

    def test_weak_existing_secret_fails_without_replacing_it(self):
        settings = self.root / ".env"
        settings.write_text("SECRET_KEY=too-short\n")
        before = settings.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
            initialize_settings(self.root)
        self.assertEqual(settings.read_bytes(), before)
        self.assertFalse((self.root / "instance").exists())

    def test_invalid_exported_secret_is_reported(self):
        os.environ["SECRET_KEY"] = ""
        with self.assertRaisesRegex(RuntimeError, "exported SECRET_KEY"):
            initialize_settings(self.root)

    def test_isolated_app_does_not_inherit_strict_antivirus(self):
        os.environ["REQUIRE_ANTIVIRUS"] = "1"
        with isolated_app() as (app, root):
            self.assertFalse(app.config["REQUIRE_ANTIVIRUS"])
        self.assertEqual(os.environ["REQUIRE_ANTIVIRUS"], "1")

    def test_test_support_import_handles_invalid_external_session_secret(self):
        env = dict(os.environ, SECRET_KEY="", REQUIRE_ANTIVIRUS="1")
        result = subprocess.run(
            [sys.executable, "-c", "import os; import test_support; assert os.environ['SECRET_KEY'] == ''; assert os.environ['REQUIRE_ANTIVIRUS'] == '1'"],
            cwd=Path(__file__).resolve().parent,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
