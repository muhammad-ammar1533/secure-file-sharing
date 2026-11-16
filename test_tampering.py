import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app import app
from database import get_db
from file_crypto import NONCE_SIZE


def main():
    original_instance = app.instance_path
    original_folder = app.config["UPLOAD_FOLDER"]
    original_testing = app.testing
    original_database = Path(original_instance) / "app.sqlite3"
    database_hash = hashlib.sha256(original_database.read_bytes()).digest()

    try:
        with TemporaryDirectory() as directory:
            temporary = Path(directory)
            copied_database = temporary / "app.sqlite3"
            source_uri = original_database.resolve().as_uri() + "?mode=ro"

            with closing(sqlite3.connect(source_uri, uri=True)) as source:
                source.row_factory = sqlite3.Row
                file = source.execute(
                    "SELECT * FROM files WHERE id = ?", (1,)
                ).fetchone()

                if file is None:
                    raise RuntimeError("File 1 was not found.")

                with closing(sqlite3.connect(copied_database)) as destination:
                    source.backup(destination)

            name = file["stored_filename"]
            if Path(name).name != name:
                raise RuntimeError("Invalid stored filename.")

            original_path = Path(original_folder) / name
            original_encrypted = original_path.read_bytes()
            copied_folder = temporary / "uploads"
            copied_folder.mkdir()
            copied_file = copied_folder / name
            copied_file.write_bytes(original_encrypted)

            app.instance_path = str(temporary)
            app.config["UPLOAD_FOLDER"] = copied_folder
            app.testing = True

            with app.app_context():
                database = get_db()
                actual_path = database.execute("PRAGMA database_list").fetchone()[
                    "file"
                ]
                if Path(actual_path).resolve() != copied_database.resolve():
                    raise RuntimeError("Test database isolation failed.")

                failed_before = database.execute(
                    "SELECT COUNT(*) FROM activity_logs "
                    "WHERE file_id = 1 AND action = 'download' AND result = 'failed'"
                ).fetchone()[0]

            client = app.test_client()
            with client.session_transaction() as session:
                session["_user_id"] = str(file["owner_id"])
                session["_fresh"] = True

            url = "/files/1/download"
            normal = client.get(url)
            print("Normal download status:", normal.status_code)
            if normal.status_code != 200:
                raise RuntimeError("Normal download failed before the tamper test.")

            changed = bytearray(original_encrypted)
            changed[NONCE_SIZE] ^= 1
            copied_file.write_bytes(bytes(changed))

            rejected = client.get(url)
            print("Tampered download status:", rejected.status_code)
            if rejected.status_code != 409:
                raise RuntimeError("Tampered data was not rejected as expected.")

            with app.app_context():
                failed_after = (
                    get_db()
                    .execute(
                        "SELECT COUNT(*) FROM activity_logs "
                        "WHERE file_id = 1 AND action = 'download' AND result = 'failed'"
                    )
                    .fetchone()[0]
                )

            print("Failed attempt logged:", failed_after == failed_before + 1)

            copied_file.write_bytes(original_encrypted)
            restored = client.get(url)
            print(
                "Restored copy downloads correctly:",
                restored.status_code == 200 and restored.data == normal.data,
            )
            print(
                "Original encrypted file unchanged:",
                original_path.read_bytes() == original_encrypted,
            )
    finally:
        app.instance_path = original_instance
        app.config["UPLOAD_FOLDER"] = original_folder
        app.testing = original_testing

    print(
        "Original database unchanged:",
        hashlib.sha256(original_database.read_bytes()).digest() == database_hash,
    )


if __name__ == "__main__":
    main()
