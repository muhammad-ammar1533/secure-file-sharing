"""Temporary app instances for tests and benchmarks; no personal data is used."""

import io
import os
import secrets
from contextlib import contextmanager, redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

# The default app is imported only for compatibility. Its import must not depend
# on a real session secret or change the caller's environment.
with patch.dict(os.environ, {"SECRET_KEY": secrets.token_hex(32)}):
    from app import create_app
from init_db import initialize_database
from init_key import initialize_key

TEST_PASSWORD = "temporary-test-password-12345"


class TokenParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "input" and values.get("name") == "csrf_token":
            self.token = values.get("value")


def token_from_html(html):
    parser = TokenParser()
    parser.feed(html)
    if not parser.token:
        raise RuntimeError("The page did not contain a CSRF token.")
    return parser.token


def client_token(client, path="/dashboard"):
    response = client.get(path)
    if response.status_code != 200:
        raise RuntimeError(f"Could not load {path}: HTTP {response.status_code}")
    return token_from_html(response.get_data(as_text=True))


@contextmanager
def isolated_app():
    with TemporaryDirectory(prefix="secure-sharing-test-") as directory:
        root = Path(directory)
        database = root / "instance" / "app.sqlite3"
        initialize_database(database)
        with redirect_stdout(io.StringIO()):
            key = initialize_key(root)
        application = create_app(
            {
                "TESTING": True,
                "RATE_LIMITS": False,
                "REQUIRE_ANTIVIRUS": False,
                "DOWNLOAD_CONFIRMATION": False,
                "CLAMSCAN": "scanner-not-installed-for-unit-tests",
                "SECRET_KEY": secrets.token_hex(32),
                "DATABASE": database,
                "UPLOAD_FOLDER": root / "uploads",
                "ENCRYPTION_KEY_FILE": key,
                "SESSION_COOKIE_SECURE": False,
            }
        )
        previous = application.logger.disabled
        application.logger.disabled = True
        try:
            yield application, root
        finally:
            application.logger.disabled = previous
