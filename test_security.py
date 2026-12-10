"""Run synthetic security checks without using your accounts, files, or key."""

import argparse
import io
import json
import os
import platform
import stat
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from werkzeug.security import check_password_hash, generate_password_hash

from test_support import TEST_PASSWORD, client_token, isolated_app
from database import get_db
from file_crypto import decrypt_bytes, encrypt_bytes, decrypt_file_bytes, file_key_path
from forms import MAX_FILE_BYTES
from init_db import initialize_database
from init_key import initialize_key


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = generate_password_hash(TEST_PASSWORD, method="scrypt")

    def setUp(self):
        self.context = isolated_app()
        self.app, self.root = self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)
        with self.app.app_context():
            database = get_db()
            with database:
                for name in ("owneruser", "partneruser", "outsideruser"):
                    database.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (name, self.password_hash),
                    )
        self.client = self.app.test_client()

    def rows(self, sql, values=()):
        with self.app.app_context():
            return get_db().execute(sql, values).fetchall()

    def execute(self, sql, values=()):
        with self.app.app_context():
            database = get_db()
            with database:
                database.execute(sql, values)

    def login(self, name="owneruser", client=None, password=TEST_PASSWORD):
        client = client or self.client
        return client.post(
            "/login",
            data={
                "csrf_token": client_token(client, "/login"),
                "username": name,
                "password": password,
            },
            follow_redirects=True,
        )

    def register(self, name="newuser", password=TEST_PASSWORD, confirmation=None):
        return self.client.post(
            "/register",
            data={
                "csrf_token": client_token(self.client, "/register"),
                "username": name,
                "password": password,
                "confirm_password": password if confirmation is None else confirmation,
            },
            follow_redirects=True,
        )

    def upload(
        self, payload=b"private test contents\x00\xff", name="sample.bin", extra=None
    ):
        data = {
            "csrf_token": client_token(self.client, "/upload"),
            "file": (io.BytesIO(payload), name),
        }
        data.update(extra or {})
        return self.client.post("/upload", data=data, follow_redirects=True)

    def uploaded(self, payload=b"private test contents\x00\xff", name="sample.bin"):
        response = self.upload(payload, name)
        self.assertIn(b"File uploaded successfully.", response.data)
        return self.rows("SELECT * FROM files ORDER BY id DESC LIMIT 1")[0]

    def share(self, file_id, username="partneruser", client=None):
        client = client or self.client
        path = f"/files/{file_id}/sharing"
        return client.post(
            path,
            data={
                "csrf_token": client_token(client, path),
                "username": username,
            },
            follow_redirects=True,
        )

    def remove(self, file_id, user_id=2, client=None):
        client = client or self.client
        return client.post(
            f"/files/{file_id}/sharing/{user_id}/remove",
            data={
                "csrf_token": client_token(client),
            },
            follow_redirects=True,
        )

    def test_registration_hashes_and_logs_password(self):
        response = self.register()
        self.assertIn(b"Account created successfully.", response.data)
        row = self.rows("SELECT * FROM users WHERE username='newuser'")[0]
        self.assertTrue(row["password_hash"].startswith("scrypt:"))
        self.assertNotEqual(row["password_hash"], TEST_PASSWORD)
        self.assertTrue(check_password_hash(row["password_hash"], TEST_PASSWORD))
        self.assertEqual(
            len(
                self.rows(
                    "SELECT * FROM activity_logs WHERE action='register' AND result='success'"
                )
            ),
            1,
        )

    def test_registration_rejects_duplicate_case(self):
        response = self.register("OWNERUSER")
        self.assertIn(b"already taken", response.data)
        self.assertEqual(len(self.rows("SELECT * FROM users")), 3)

    def test_registration_rejects_invalid_inputs(self):
        for name, password, confirm in [
            ("ab", TEST_PASSWORD, TEST_PASSWORD),
            ("bad name", TEST_PASSWORD, TEST_PASSWORD),
            ("x' OR 1=1--", TEST_PASSWORD, TEST_PASSWORD),
            ("validuser", "short", "short"),
            ("validuser", "x" * 129, "x" * 129),
            ("validuser", TEST_PASSWORD, "different-password"),
        ]:
            with self.subTest(name=name, length=len(password)):
                self.register(name, password, confirm)
                self.assertEqual(len(self.rows("SELECT * FROM users")), 3)

    def test_login_case_insensitive_and_cookie_flags(self):
        response = self.login("OWNERUSER")
        self.assertIn(b"Signed in as owneruser.", response.data)
        cookie = self.client.get_cookie("session")
        self.assertTrue(cookie.http_only)
        self.assertEqual(cookie.same_site, "Lax")
        self.assertIsNotNone(cookie.expires)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_failed_login_generic_message_and_audit(self):
        for name in ("owneruser", "unknownuser"):
            response = self.login(name, password="wrong-test-password")
            self.assertIn(b"Incorrect username or password.", response.data)
            self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(
            len(
                self.rows(
                    "SELECT * FROM activity_logs WHERE action='login' AND result='failed'"
                )
            ),
            2,
        )

    def test_logout_requires_csrf_post_and_ends_session(self):
        self.login()
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        response = self.client.post(
            "/logout", data={"csrf_token": client_token(self.client)}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(
            len(self.rows("SELECT * FROM activity_logs WHERE action='logout'")), 1
        )

    def test_anonymous_pages_and_download_denied(self):
        for path in (
            "/dashboard",
            "/files",
            "/upload",
            "/files/1/sharing",
            "/files/1/download",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 302)
        self.assertEqual(
            len(
                self.rows(
                    "SELECT * FROM activity_logs WHERE action='download' AND result='denied' AND user_id IS NULL"
                )
            ),
            1,
        )

    def test_home_redirects_to_login_or_dashboard(self):
        self.assertTrue(self.client.get("/").location.endswith("/login"))
        self.login()
        self.assertTrue(self.client.get("/").location.endswith("/dashboard"))

    def test_tampered_and_invalid_user_sessions_denied(self):
        self.login()
        cookie = self.client.get_cookie("session").value
        self.client.set_cookie("session", cookie + "invalid")
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        for user_id in (str(2**100), "bad-id", "-1", "0"):
            with self.subTest(user_id=user_id):
                with self.client.session_transaction() as session:
                    session["_user_id"] = user_id
                    session["_fresh"] = True
                self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_encrypted_binary_upload_owner_and_private_permissions(self):
        self.login()
        payload = b"secret content\x00\xff" * 50
        self.upload(payload, "../original.bin", extra={"owner_id": "2"})
        row = self.rows("SELECT * FROM files")[0]
        self.assertEqual(row["owner_id"], 1)
        self.assertEqual(row["original_filename"], "original.bin")
        path = self.root / "uploads" / row["stored_filename"]
        self.assertEqual(path.parent, self.root / "uploads")
        self.assertRegex(path.name, r"^[a-f0-9]{32}\.bin$")
        encrypted = path.read_bytes()
        self.assertEqual(len(encrypted), len(payload) + 28)
        self.assertNotIn(payload, encrypted)
        self.assertEqual(
            decrypt_file_bytes(encrypted, path.name, self.app.config["ENCRYPTION_KEY_FILE"]),
            payload,
        )
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_empty_file_round_trip(self):
        self.login()
        row = self.uploaded(b"", "empty.bin")
        response = self.client.get(f"/files/{row['id']}/download")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"")

    def test_upload_at_maximum_size(self):
        self.login()
        payload = b"a" * MAX_FILE_BYTES
        row = self.uploaded(payload)
        response = self.client.get(f"/files/{row['id']}/download")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, payload)

    def test_upload_above_file_limit_rejected(self):
        self.login()
        response = self.upload(b"a" * (MAX_FILE_BYTES + 1))
        self.assertIn(b"no larger than 10 MB", response.data)
        self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_upload_above_request_limit_rejected(self):
        self.login()
        response = self.upload(b"a" * (self.app.config["MAX_CONTENT_LENGTH"] + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_upload_invalid_name_and_missing_file_rejected(self):
        self.login()
        response = self.upload(b"content", "../../")
        self.assertIn(b"valid name", response.data)
        self.client.post(
            "/upload", data={"csrf_token": client_token(self.client, "/upload")}
        )
        self.assertEqual(self.rows("SELECT * FROM files"), [])

    def test_missing_csrf_cannot_mutate(self):
        self.assertEqual(
            self.client.post("/register", data={"username": "csrfuser"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/login", data={"username": "owneruser"}).status_code, 400
        )
        self.login()
        row = self.uploaded()
        for path in (
            "/upload",
            f"/files/{row['id']}/sharing",
            f"/files/{row['id']}/sharing/2/remove",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.client.post(
                        path, data={"username": "partneruser"}
                    ).status_code,
                    400,
                )
        self.assertEqual(self.rows("SELECT * FROM permissions"), [])

    def test_owner_download_exact_bytes_and_headers(self):
        self.login()
        payload = b"\x00private\xff" * 100
        row = self.uploaded(payload, "test.bin")
        response = self.client.get(f"/files/{row['id']}/download")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, payload)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.mimetype, "application/octet-stream")
        self.assertIn("attachment;", response.headers["Content-Disposition"])
        self.assertNotIn("ETag", response.headers)

    def test_outsider_cannot_list_download_or_manage(self):
        self.login()
        row = self.uploaded(name="owner-only.bin")
        other = self.app.test_client()
        self.login("outsideruser", other)
        self.assertNotIn(b"owner-only.bin", other.get("/files").data)
        self.assertEqual(other.get(f"/files/{row['id']}/download").status_code, 404)
        self.assertEqual(other.get(f"/files/{row['id']}/sharing").status_code, 404)
        token = client_token(other)
        self.assertEqual(
            other.post(
                f"/files/{row['id']}/sharing",
                data={"csrf_token": token, "username": "partneruser"},
            ).status_code,
            404,
        )
        self.assertEqual(self.remove(row["id"], client=other).status_code, 404)
        self.assertEqual(self.rows("SELECT * FROM permissions"), [])

    def test_grant_download_revoke_existing_url(self):
        self.login()
        row = self.uploaded()
        self.assertIn(b"Access given", self.share(row["id"]).data)
        partner = self.app.test_client()
        self.login("partneruser", partner)
        self.assertIn(b"sample.bin", partner.get("/files").data)
        self.assertEqual(partner.get(f"/files/{row['id']}/download").status_code, 200)
        self.assertIn(b"Access removed", self.remove(row["id"]).data)
        self.assertNotIn(b"sample.bin", partner.get("/files").data)
        self.assertEqual(partner.get(f"/files/{row['id']}/download").status_code, 404)
        self.assertEqual(
            self.client.get(f"/files/{row['id']}/download").status_code, 200
        )

    def test_shared_user_cannot_grant_or_revoke(self):
        self.login()
        row = self.uploaded()
        self.share(row["id"])
        partner = self.app.test_client()
        self.login("partneruser", partner)
        token = client_token(partner)
        self.assertEqual(
            partner.post(
                f"/files/{row['id']}/sharing",
                data={"csrf_token": token, "username": "outsideruser"},
            ).status_code,
            404,
        )
        self.assertEqual(self.remove(row["id"], client=partner).status_code, 404)
        self.assertEqual(len(self.rows("SELECT * FROM permissions")), 1)

    def test_grant_is_idempotent_and_scoped_to_one_file(self):
        self.login()
        first = self.uploaded(name="first.bin")
        second = self.uploaded(name="second.bin")
        self.share(first["id"])
        self.assertIn(b"already has access", self.share(first["id"]).data)
        self.assertEqual(len(self.rows("SELECT * FROM permissions")), 1)
        self.assertEqual(
            len(self.rows("SELECT * FROM activity_logs WHERE action='give_access'")), 1
        )
        partner = self.app.test_client()
        self.login("partneruser", partner)
        self.assertEqual(
            partner.get(f"/files/{second['id']}/download").status_code, 404
        )

    def test_unknown_recipient_and_self_share_rejected(self):
        self.login()
        row = self.uploaded()
        self.assertIn(b"No account found", self.share(row["id"], "unknownuser").data)
        self.assertIn(b"already have access", self.share(row["id"], "OWNERUSER").data)
        self.assertEqual(self.rows("SELECT * FROM permissions"), [])

    def test_huge_and_missing_file_ids_do_not_crash(self):
        self.login()
        for file_id in (0, 9999, 2**100):
            with self.subTest(file_id=file_id):
                self.assertEqual(
                    self.client.get(f"/files/{file_id}/download").status_code, 404
                )
                self.assertEqual(
                    self.client.get(f"/files/{file_id}/sharing").status_code, 404
                )
                self.assertEqual(self.remove(file_id).status_code, 404)
        row = self.uploaded()
        self.assertEqual(self.remove(row["id"], 2**100).status_code, 404)

    def test_nonce_ciphertext_tag_changes_rejected_and_logged(self):
        self.login()
        row = self.uploaded()
        path = self.root / "uploads" / row["stored_filename"]
        original = path.read_bytes()
        for index in (0, 12, len(original) - 1):
            with self.subTest(index=index):
                changed = bytearray(original)
                changed[index] ^= 1
                path.write_bytes(changed)
                response = self.client.get(f"/files/{row['id']}/download")
                self.assertEqual(response.status_code, 409)
                self.assertNotIn(b"private test contents", response.data)
        self.assertEqual(
            len(
                self.rows(
                    "SELECT * FROM activity_logs WHERE action='download' AND result='failed'"
                )
            ),
            3,
        )
        path.write_bytes(original)
        self.assertEqual(
            self.client.get(f"/files/{row['id']}/download").status_code, 200
        )

    def test_truncated_appended_and_swapped_ciphertext_rejected(self):
        self.login()
        row = self.uploaded(b"same-sized-payload", "first.bin")
        other = self.uploaded(b"z" * len(b"same-sized-payload"), "second.bin")
        path = self.root / "uploads" / row["stored_filename"]
        original = path.read_bytes()
        for changed in (
            original[:-1],
            original + b"x",
            (self.root / "uploads" / other["stored_filename"]).read_bytes(),
        ):
            path.write_bytes(changed)
            self.assertEqual(
                self.client.get(f"/files/{row['id']}/download").status_code, 409
            )

    def test_unauthorized_check_precedes_decryption(self):
        self.login()
        row = self.uploaded()
        other = self.app.test_client()
        self.login("outsideruser", other)
        with patch(
            "file_routes.decrypt_file_bytes",
            side_effect=AssertionError("decryption must not run"),
        ):
            self.assertEqual(other.get(f"/files/{row['id']}/download").status_code, 404)

    def test_missing_key_or_ciphertext_returns_unavailable(self):
        self.login()
        row = self.uploaded()
        key_path = file_key_path(row["stored_filename"], self.app.config["ENCRYPTION_KEY_FILE"])
        key = key_path.read_bytes()
        key_path.unlink()
        self.assertEqual(
            self.client.get(f"/files/{row['id']}/download").status_code, 503
        )
        key_path.write_bytes(key)
        (self.root / "uploads" / row["stored_filename"]).unlink()
        self.assertEqual(
            self.client.get(f"/files/{row['id']}/download").status_code, 503
        )

    def test_untrusted_storage_path_and_size_rejected(self):
        self.login()
        row = self.uploaded()
        self.execute(
            "UPDATE files SET stored_filename='../keys/aes_key.bin' WHERE id=?",
            (row["id"],),
        )
        self.assertEqual(
            self.client.get(f"/files/{row['id']}/download").status_code, 409
        )
        self.execute(
            "UPDATE files SET stored_filename=?, file_size=? WHERE id=?",
            (row["stored_filename"], MAX_FILE_BYTES + 1, row["id"]),
        )
        self.assertEqual(
            self.client.get(f"/files/{row['id']}/download").status_code, 409
        )

    def test_upload_failure_rolls_back_file_metadata_and_audit(self):
        self.login()
        self.execute(
            "CREATE TRIGGER reject_upload BEFORE INSERT ON activity_logs WHEN NEW.action='upload' BEGIN SELECT RAISE(ABORT, 'test failure'); END"
        )
        self.assertEqual(self.upload().status_code, 500)
        self.assertEqual(self.rows("SELECT * FROM files"), [])
        self.assertEqual(list((self.root / "uploads").glob("*.bin")), [])
        self.assertEqual(
            self.rows("SELECT * FROM activity_logs WHERE action='upload'"), []
        )

    def test_upload_missing_key_and_collision_keep_existing_data(self):
        self.login()
        row = self.uploaded()
        path = self.root / "uploads" / row["stored_filename"]
        original = path.read_bytes()
        with patch("file_routes.uuid4") as uuid:
            uuid.return_value.hex = row["stored_filename"][:-4]
            self.assertEqual(self.upload().status_code, 500)
        self.assertEqual(path.read_bytes(), original)
        self.app.config["ENCRYPTION_KEY_FILE"].unlink()
        self.assertEqual(self.upload().status_code, 200)
        self.assertEqual(len(self.rows("SELECT * FROM files")), 2)
        self.assertEqual(path.read_bytes(), original)

    def test_aes_random_nonce_aad_and_wrong_key(self):
        key = self.app.config["ENCRYPTION_KEY_FILE"]
        encrypted = encrypt_bytes(b"payload", "reference", key)
        self.assertNotEqual(encrypted, encrypt_bytes(b"payload", "reference", key))
        self.assertEqual(decrypt_bytes(encrypted, "reference", key), b"payload")
        with self.assertRaises(InvalidTag):
            decrypt_bytes(encrypted, "wrong-reference", key)
        wrong = self.root / "wrong-key.bin"
        wrong.write_bytes(os.urandom(32))
        with self.assertRaises(InvalidTag):
            decrypt_bytes(encrypted, "reference", wrong)

    def test_setup_preserves_key_and_database(self):
        key = self.app.config["ENCRYPTION_KEY_FILE"]
        original = key.read_bytes()
        with redirect_stdout(io.StringIO()):
            initialize_key(self.root)
        initialize_database(self.app.config["DATABASE"])
        self.assertEqual(key.read_bytes(), original)
        self.assertEqual(len(self.rows("SELECT * FROM users")), 3)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(self.app.config["DATABASE"].stat().st_mode), 0o600
            )

    def test_setup_refuses_replacing_lost_or_invalid_key(self):
        self.login()
        self.uploaded()
        key = self.app.config["ENCRYPTION_KEY_FILE"]
        key.unlink()
        with self.assertRaisesRegex(RuntimeError, "Restore the original key"):
            initialize_key(self.root)
        self.assertFalse(key.exists())
        key.write_bytes(b"invalid-key")
        with self.assertRaisesRegex(RuntimeError, "invalid size"):
            initialize_key(self.root)
        self.assertEqual(key.read_bytes(), b"invalid-key")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, help="Also save a JSON test summary here"
    )
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SecurityTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        path = args.output_dir / "security_test_summary.json"
        path.write_text(
            json.dumps(
                {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "python_version": platform.python_version(),
                    "platform": platform.platform(),
                    "tests_run": result.testsRun,
                    "failures": len(result.failures),
                    "errors": len(result.errors),
                    "passed": result.wasSuccessful(),
                    "data": "synthetic accounts, temporary database, key and files",
                    "failures_detail": [
                        {"test": str(test), "traceback": trace}
                        for test, trace in result.failures + result.errors
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        print("Test summary saved:", path)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
