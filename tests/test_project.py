import io
import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from werkzeug.security import check_password_hash

import app as app_module
from crypto_utils import InvalidEncryptedFileError, decrypt_file, encrypt_file


class CryptoUtilsTests(unittest.TestCase):
    def test_encrypt_decrypt_round_trip_preserves_filename_and_data(self):
        data = b"private test content"
        package = encrypt_file(data, "correct horse battery", "notes.txt")

        filename, plaintext = decrypt_file(package, "correct horse battery")

        self.assertEqual(filename, "notes.txt")
        self.assertEqual(plaintext, data)

    def test_empty_file_round_trip(self):
        package = encrypt_file(b"", "correct horse battery", "empty.txt")

        filename, plaintext = decrypt_file(package, "correct horse battery")

        self.assertEqual(filename, "empty.txt")
        self.assertEqual(plaintext, b"")

    def test_short_password_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "at least 8 characters"):
            encrypt_file(b"content", "short", "notes.txt")

    def test_packaged_filename_contains_no_directory_path(self):
        package = encrypt_file(
            b"content",
            "correct horse battery",
            r"C:\private\notes.txt",
        )

        filename, _ = decrypt_file(package, "correct horse battery")

        self.assertEqual(filename, "notes.txt")

    def test_wrong_password_is_rejected(self):
        package = encrypt_file(b"content", "correct horse battery", "notes.txt")

        with self.assertRaises(InvalidTag):
            decrypt_file(package, "incorrect password")

    def test_modified_ciphertext_is_rejected(self):
        package = bytearray(encrypt_file(b"content", "correct horse battery", "notes.txt"))
        package[-1] ^= 1

        with self.assertRaises(InvalidTag):
            decrypt_file(bytes(package), "correct horse battery")

    def test_incomplete_package_is_rejected(self):
        with self.assertRaises(InvalidEncryptedFileError):
            decrypt_file(b"FET1", "correct horse battery")


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        database = os.path.join(self.temp_dir.name, "test_activity.db")
        database_patch = patch.object(app_module, "DATABASE", database)
        database_patch.start()
        self.addCleanup(database_patch.stop)

        app_module.initialize_database()
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()
        registration = self._register_user(self.client, "testuser")
        self.assertEqual(registration.status_code, 302)
        with self.client.session_transaction() as user_session:
            self.user_id = user_session["user_id"]

    def _csrf_token(self, client, path):
        response = client.get(path)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def _register_user(self, client, username, password="correct horse battery"):
        token = self._csrf_token(client, "/register")
        return client.post(
            "/register",
            data={"username": username, "password": password, "csrf_token": token},
        )

    def test_bootstrap_stylesheet_is_served_from_local_static_files(self):
        page = self.client.get("/")
        stylesheet = self.client.get("/static/vendor/bootstrap.min.css")
        self.addCleanup(stylesheet.close)

        self.assertIn(b"/static/vendor/bootstrap.min.css", page.data)
        self.assertEqual(stylesheet.status_code, 200)
        self.assertIn(b"Bootstrap  v5.3.3", stylesheet.data)

    def test_registration_hashes_password_and_username_is_unique(self):
        other_client = app_module.app.test_client()
        response = self._register_user(other_client, "second_user", "long enough password")

        self.assertEqual(response.status_code, 302)
        with closing(sqlite3.connect(app_module.DATABASE)) as connection:
            password_hash = connection.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                ("second_user",),
            ).fetchone()[0]
        self.assertNotEqual(password_hash, "long enough password")
        self.assertTrue(check_password_hash(password_hash, "long enough password"))

        duplicate = self._register_user(app_module.app.test_client(), "SECOND_USER")
        self.assertEqual(duplicate.status_code, 400)
        self.assertIn(b"That username is already taken.", duplicate.data)

    def test_registration_rejects_invalid_username_and_short_password(self):
        client = app_module.app.test_client()
        token = self._csrf_token(client, "/register")

        invalid_username = client.post(
            "/register",
            data={
                "username": "not valid",
                "password": "correct horse battery",
                "csrf_token": token,
            },
        )
        self.assertEqual(invalid_username.status_code, 400)
        self.assertIn(b"Username must be 3", invalid_username.data)

        token = self._csrf_token(client, "/register")
        short_password = client.post(
            "/register",
            data={"username": "validname", "password": "short", "csrf_token": token},
        )
        self.assertEqual(short_password.status_code, 400)
        self.assertIn(b"Password must be between 8 and 128 characters.", short_password.data)

    def test_login_rejects_wrong_password_and_logout_clears_session(self):
        client = app_module.app.test_client()
        token = self._csrf_token(client, "/login")
        failed_login = client.post(
            "/login",
            data={
                "username": "testuser",
                "password": "incorrect password",
                "csrf_token": token,
            },
        )
        self.assertEqual(failed_login.status_code, 401)
        self.assertIn(b"Invalid username or password.", failed_login.data)

        token = self._csrf_token(client, "/login")
        successful_login = client.post(
            "/login",
            data={
                "username": "TESTUSER",
                "password": "correct horse battery",
                "csrf_token": token,
            },
        )
        self.assertEqual(successful_login.status_code, 302)
        self.assertEqual(client.get("/").status_code, 200)

        token = self._csrf_token(client, "/")
        logout = client.post("/logout", data={"csrf_token": token})
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(client.get("/").status_code, 302)

    def test_dashboard_redirects_anonymous_users_to_login(self):
        response = app_module.app.test_client().get("/")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login")

    def test_file_routes_require_login(self):
        client = app_module.app.test_client()
        token = self._csrf_token(client, "/login")
        response = client.post(
            "/encrypt",
            data={
                "file": (io.BytesIO(b"private"), "notes.txt"),
                "password": "correct horse battery",
                "csrf_token": token,
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login")

    def test_post_requests_without_csrf_token_are_rejected(self):
        response = app_module.app.test_client().post(
            "/login",
            data={"username": "testuser", "password": "correct horse battery"},
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Invalid or missing CSRF token.", response.data)

    def test_users_only_see_their_own_activity(self):
        other_client = app_module.app.test_client()
        response = self._register_user(other_client, "anotheruser")
        self.assertEqual(response.status_code, 302)
        with other_client.session_transaction() as user_session:
            other_user_id = user_session["user_id"]

        app_module.record_activity("Encrypt", "mine.txt", 12, "Success", self.user_id)
        app_module.record_activity("Decrypt", "theirs.enc", 28, "Failed", other_user_id)

        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("mine.txt", page)
        self.assertNotIn("theirs.enc", page)
        self.assertRegex(page, r"<h2[^>]*>Total operations</h2>\s*<p[^>]*>\s*1\s*</p>")
        self.assertRegex(page, r"<h2[^>]*>Successful</h2>\s*<p[^>]*>\s*1\s*</p>")
        self.assertRegex(page, r"<h2[^>]*>Failed</h2>\s*<p[^>]*>\s*0\s*</p>")

    def test_database_initialization_migrates_existing_activity_table(self):
        legacy_database = os.path.join(self.temp_dir.name, "legacy_activity.db")
        with closing(sqlite3.connect(legacy_database)) as connection:
            connection.execute("""
                CREATE TABLE activity (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            connection.execute(
                "INSERT INTO activity (operation, filename, size, status) "
                "VALUES ('Encrypt', 'legacy.txt', 10, 'Success')"
            )
            connection.commit()

        with patch.object(app_module, "DATABASE", legacy_database):
            app_module.initialize_database()
            with closing(app_module.connect_database()) as connection:
                columns = {
                    row[1] for row in connection.execute("PRAGMA table_info(activity)")
                }
                legacy_row = connection.execute(
                    "SELECT filename, user_id FROM activity"
                ).fetchone()

        self.assertIn("user_id", columns)
        self.assertEqual(legacy_row, ("legacy.txt", None))

    def test_dashboard_statistics_reflect_recorded_operations(self):
        app_module.record_activity("Encrypt", "notes.txt", 12, "Success", self.user_id)
        app_module.record_activity("Decrypt", "archive.enc", 28, "Failed", self.user_id)

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        for label, count in (
            ("Total operations", 2),
            ("Successful", 1),
            ("Failed", 1),
            ("Encryptions", 1),
            ("Decryptions", 1),
        ):
            with self.subTest(label=label):
                self.assertRegex(
                    page,
                    rf"<h2[^>]*>{re.escape(label)}</h2>\s*"
                    rf"<p[^>]*>\s*{count}\s*</p>",
                )

    def test_activity_filter_returns_only_matching_rows(self):
        app_module.record_activity("Encrypt", "notes.txt", 12, "Success", self.user_id)
        app_module.record_activity("Decrypt", "archive.enc", 28, "Success", self.user_id)

        response = self.client.get("/?operation=Encrypt")

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("notes.txt", page)
        self.assertNotIn("archive.enc", page)

    def test_unfiltered_history_shows_only_ten_most_recent_rows(self):
        for index in range(11):
            app_module.record_activity(
                "Encrypt",
                "item-{}.txt".format(index),
                index,
                "Success",
                self.user_id,
            )

        page = self.client.get("/").get_data(as_text=True)

        self.assertIn("item-10.txt", page)
        self.assertIn("item-1.txt", page)
        self.assertNotIn("item-0.txt", page)

    def test_invalid_size_range_returns_validation_error(self):
        response = self.client.get("/?min_size=20&max_size=10")

        self.assertEqual(response.status_code, 400)
        self.assertIn(
            b"Minimum size cannot exceed maximum size.",
            response.data,
        )

    def test_request_over_configured_limit_is_rejected(self):
        with patch.dict(app_module.app.config, {"MAX_CONTENT_LENGTH": 64}):
            response = self.client.post(
                "/encrypt",
                data={
                    "file": (io.BytesIO(b"x" * 128), "large.txt"),
                    "password": "correct horse battery",
                    "csrf_token": self._csrf_token(self.client, "/"),
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 413)

    def test_short_password_route_records_failed_operation(self):
        response = self.client.post(
            "/encrypt",
            data={
                "file": (io.BytesIO(b"content"), "notes.txt"),
                "password": "short",
                "csrf_token": self._csrf_token(self.client, "/"),
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn("Password must be at least 8 characters.", page)
        self.assertRegex(page, r"<h2[^>]*>Failed</h2>\s*<p[^>]*>\s*1\s*</p>")

    def test_wrong_password_route_records_failure_and_renders_dashboard(self):
        package = encrypt_file(b"secret", "correct horse battery", "notes.txt")

        response = self.client.post(
            "/decrypt",
            data={
                "file": (io.BytesIO(package), "notes.txt.enc"),
                "password": "incorrect password",
                "csrf_token": self._csrf_token(self.client, "/"),
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn("Wrong password or the encrypted file was modified.", page)
        self.assertRegex(page, r"<h2[^>]*>Failed</h2>\s*<p[^>]*>\s*1\s*</p>")


if __name__ == "__main__":
    unittest.main()
