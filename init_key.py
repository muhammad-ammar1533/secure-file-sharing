import os
import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def initialize_key(project_folder=None):
    project_folder = Path(project_folder or Path(__file__).resolve().parent)
    key_folder = project_folder / "keys"
    key_folder.mkdir(mode=0o700, exist_ok=True)
    key_folder.chmod(0o700)
    key_path = key_folder / "aes_key.bin"

    if not key_path.exists():
        database_path = project_folder / "instance" / "app.sqlite3"
        existing_files = any((project_folder / "uploads").glob("*.bin"))
        if database_path.exists():
            uri = database_path.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as database:
                existing_files = (
                    existing_files
                    or database.execute(
                        "SELECT EXISTS(SELECT 1 FROM files)"
                    ).fetchone()[0]
                )
        if existing_files:
            raise RuntimeError(
                "The encryption key is missing but stored files exist. "
                "Restore the original key from backup."
            )

    try:
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if key_path.stat().st_size != 32:
            raise RuntimeError("Existing key has an invalid size. It was not changed.")
        print("Existing encryption key kept.")
    else:
        with os.fdopen(descriptor, "wb") as file:
            file.write(AESGCM.generate_key(bit_length=256))
        print("Created a 256-bit encryption key.")

    key_path.chmod(0o600)
    print("Key location:", key_path)
    print("Key size:", key_path.stat().st_size, "bytes")
    return key_path


def main():
    initialize_key()


if __name__ == "__main__":
    main()
