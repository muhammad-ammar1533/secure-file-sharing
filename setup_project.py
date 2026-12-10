"""Create local settings and storage. Existing accounts and keys are preserved."""

import os
import secrets
from pathlib import Path

from dotenv import dotenv_values, load_dotenv, set_key

from init_db import initialize_database
from init_key import initialize_key
from migrate_files import migrate


def initialize_settings(root):
    """Fill a missing session secret without changing an existing secret."""
    settings = Path(root) / ".env"
    try:
        descriptor = os.open(settings, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Existing .env kept.")
    else:
        with os.fdopen(descriptor, "w") as file:
            file.write("SECRET_KEY=" + secrets.token_hex(32) + "\n")
        print("Created private local settings.")
    settings.chmod(0o600)

    # A copied example or antivirus-only configuration may have no session key.
    # Add only the missing value; preserve existing settings and encryption keys.
    if not dotenv_values(settings).get("SECRET_KEY"):
        set_key(settings, "SECRET_KEY", secrets.token_hex(32), quote_mode="never")
        settings.chmod(0o600)
        print("Created the missing local session secret.")

    load_dotenv(settings)
    secret = os.environ.get("SECRET_KEY", "")
    if len(secret) < 32:
        raise RuntimeError(
            "SECRET_KEY must contain at least 32 random characters. "
            "Check the existing .env value and any exported SECRET_KEY variable. "
            "Existing values were not replaced. Do not change file-encryption keys."
        )
    return settings


def main():
    root = Path(__file__).resolve().parent
    initialize_settings(root)
    initialize_database(root / "instance" / "app.sqlite3")
    initialize_key(root)
    print("Files upgraded:", migrate(root, scanner=os.environ.get("CLAMSCAN", "clamscan")))
    print("Setup complete. Run: python -m flask --app app run --port 5001")


if __name__ == "__main__":
    main()
