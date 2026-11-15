"""Create local settings and storage. Existing accounts and keys are preserved."""

import os
import secrets
from pathlib import Path

from init_db import initialize_database
from init_key import initialize_key


def main():
    root = Path(__file__).resolve().parent
    settings = root / ".env"
    try:
        descriptor = os.open(settings, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Existing .env kept.")
    else:
        with os.fdopen(descriptor, "w") as file:
            file.write("SECRET_KEY=" + secrets.token_hex(32) + "\n")
        print("Created private local settings.")
    settings.chmod(0o600)
    initialize_database(root / "instance" / "app.sqlite3")
    initialize_key(root)
    print("Setup complete. Run: python -m flask --app app run --port 5001")


if __name__ == "__main__":
    main()
