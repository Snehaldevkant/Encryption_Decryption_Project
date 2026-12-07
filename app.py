"""Flask application routes and SQLite-backed account and activity operations."""

import io
import hmac
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime
from functools import wraps

from cryptography.exceptions import InvalidTag
from flask import (
    Flask,
    abort,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from crypto_utils import (
    InvalidEncryptedFileError,
    decrypt_file,
    encrypt_file,
)


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB limit

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "activity.db")


def connect_database():
    """Open a SQLite connection with foreign-key enforcement enabled."""
    connection = sqlite3.connect(DATABASE)
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    """Create account/activity tables and migrate legacy activity databases."""
    with closing(connect_database()) as connection:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS activity (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER REFERENCES users(id),
                    operation TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(activity)")
            }
            if "user_id" not in columns:
                # Preserve old rows while leaving their ownership unassigned.
                connection.execute(
                    "ALTER TABLE activity ADD COLUMN user_id INTEGER REFERENCES users(id)"
                )


def record_activity(operation, filename, size, status, user_id):
    """Record a file operation while associating it with the signed-in account."""
    with closing(connect_database()) as connection:
        with connection:
            connection.execute(
                """INSERT INTO activity (user_id, operation, filename, size, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (user_id, operation, filename, size, status),
            )


def get_recent_activity(user_id, filters=None):
    """Return account-owned history, applying parameterized filters when supplied."""
    filters = filters or {}
    conditions = ["user_id = ?"]
    parameters = [user_id]

    if filters.get("operation"):
        conditions.append("operation = ?")
        parameters.append(filters["operation"])
    if filters.get("filename"):
        conditions.append("instr(lower(filename), lower(?)) > 0")
        parameters.append(filters["filename"])
    if filters.get("min_size") is not None:
        conditions.append("size >= ?")
        parameters.append(filters["min_size"])
    if filters.get("max_size") is not None:
        conditions.append("size <= ?")
        parameters.append(filters["max_size"])
    if filters.get("status"):
        conditions.append("status = ?")
        parameters.append(filters["status"])
    if filters.get("activity_date"):
        conditions.append("date(created_at) = ?")
        parameters.append(filters["activity_date"])

    query = """
        SELECT operation, filename, size, status, created_at
        FROM activity
        WHERE
    """
    query += " AND ".join(conditions)
    query += " ORDER BY id DESC"

    if not any(value not in ("", None) for value in filters.values()):
        query += " LIMIT 10"

    with closing(connect_database()) as connection:
        connection.row_factory = sqlite3.Row
        return connection.execute(query, parameters).fetchall()


def get_dashboard_stats(user_id):
    """Calculate dashboard totals from rows owned by one account."""
    with closing(connect_database()) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute("""
            SELECT
                COUNT(*) AS total_operations,
                COALESCE(SUM(CASE WHEN status = 'Success' THEN 1 ELSE 0 END), 0)
                    AS successful_operations,
                COALESCE(SUM(CASE WHEN status = 'Failed' THEN 1 ELSE 0 END), 0)
                    AS failed_operations,
                COALESCE(SUM(CASE WHEN operation = 'Encrypt' THEN 1 ELSE 0 END), 0)
                    AS encryptions,
                COALESCE(SUM(CASE WHEN operation = 'Decrypt' THEN 1 ELSE 0 END), 0)
                    AS decryptions
            FROM activity
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    return dict(row)


def csrf_token():
    """Reuse one per-session token for validating state-changing form requests."""
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_helpers():
    return {
        "csrf_token": csrf_token,
        "current_user": session.get("username"),
    }


@app.before_request
def protect_post_requests():
    """Reject POST requests that do not include the signed-in session CSRF token."""
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, description="Invalid or missing CSRF token.")


def login_required(view):
    """Redirect anonymous users away from account and file-operation routes."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def render_auth_page(mode, error=None, status=200):
    return render_template("auth.html", mode=mode, error=error), status


@app.route("/register", methods=["GET", "POST"])
def register():
    """Create an account and store only a one-way password hash."""
    if "user_id" in session:
        return redirect(url_for("index"))
    if request.method == "GET":
        return render_auth_page("register")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,32}", username):
        return render_auth_page(
            "register",
            "Username must be 3–32 characters using letters, numbers, underscores, or hyphens.",
            400,
        )
    if not 8 <= len(password) <= 128:
        return render_auth_page(
            "register",
            "Password must be between 8 and 128 characters.",
            400,
        )

    try:
        with closing(connect_database()) as connection:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username.lower(), generate_password_hash(password)),
                )
                user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        return render_auth_page("register", "That username is already taken.", 400)

    session.clear()
    session["user_id"] = user_id
    session["username"] = username.lower()
    return redirect(url_for("index"))


@app.route("/login", methods=["GET", "POST"])
def login():
    """Verify account credentials and establish a signed Flask session."""
    if "user_id" in session:
        return redirect(url_for("index"))
    if request.method == "GET":
        return render_auth_page("login")

    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    with closing(connect_database()) as connection:
        connection.row_factory = sqlite3.Row
        user = connection.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        return render_auth_page("login", "Invalid username or password.", 401)

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    return redirect(url_for("index"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


def show_error(message):
    return render_template(
        "index.html",
        error=message,
        history=get_recent_activity(session["user_id"]),
        stats=get_dashboard_stats(session["user_id"]),
        filters={
            "operation": "",
            "filename": "",
            "min_size": "",
            "max_size": "",
            "status": "",
            "activity_date": "",
        },
        has_filters=False,
    ), 400


@app.route("/")
@login_required
def index():
    filters = {
        "operation": request.args.get("operation", "").strip(),
        "filename": request.args.get("filename", "").strip(),
        "min_size": request.args.get("min_size", "").strip(),
        "max_size": request.args.get("max_size", "").strip(),
        "status": request.args.get("status", "").strip(),
        "activity_date": request.args.get("activity_date", "").strip(),
    }
    query_filters = filters.copy()

    try:
        if filters["operation"] not in ("", "Encrypt", "Decrypt"):
            raise ValueError("Choose a valid operation filter.")
        if filters["status"] not in ("", "Success", "Failed"):
            raise ValueError("Choose a valid status filter.")

        for field in ("min_size", "max_size"):
            if filters[field]:
                query_filters[field] = int(filters[field])
                if query_filters[field] < 0:
                    raise ValueError("File size filters cannot be negative.")
            else:
                query_filters[field] = None

        if (
            query_filters["min_size"] is not None
            and query_filters["max_size"] is not None
            and query_filters["min_size"] > query_filters["max_size"]
        ):
            raise ValueError("Minimum size cannot exceed maximum size.")

        if filters["activity_date"]:
            datetime.strptime(filters["activity_date"], "%Y-%m-%d")
    except ValueError as error:
        return render_template(
            "index.html",
            error=str(error),
            history=get_recent_activity(session["user_id"]),
            stats=get_dashboard_stats(session["user_id"]),
            filters=filters,
            has_filters=any(value not in ("", None) for value in filters.values()),
        ), 400

    has_filters = any(value not in ("", None) for value in filters.values())
    return render_template(
        "index.html",
        history=get_recent_activity(session["user_id"], query_filters),
        stats=get_dashboard_stats(session["user_id"]),
        filters=filters,
        has_filters=has_filters,
    )


@app.route("/encrypt", methods=["POST"])
@login_required
def encrypt():
    uploaded_file = request.files.get("file")
    password = request.form.get("password", "")

    if uploaded_file is None or not uploaded_file.filename:
        record_activity("Encrypt", "(no file)", 0, "Failed", session["user_id"])
        return show_error("Choose a file to encrypt.")

    filename = uploaded_file.filename.replace("\\", "/").rsplit("/", 1)[-1]
    file_data = uploaded_file.read()

    try:
        encrypted_data = encrypt_file(file_data, password, filename)
    except ValueError as error:
        record_activity("Encrypt", filename, len(file_data), "Failed", session["user_id"])
        return show_error(str(error))

    record_activity("Encrypt", filename, len(file_data), "Success", session["user_id"])

    return send_file(
        io.BytesIO(encrypted_data),
        as_attachment=True,
        download_name=filename + ".enc",
        mimetype="application/octet-stream",
    )


@app.route("/decrypt", methods=["POST"])
@login_required
def decrypt():
    uploaded_file = request.files.get("file")
    password = request.form.get("password", "")

    if uploaded_file is None or not uploaded_file.filename:
        record_activity("Decrypt", "(no file)", 0, "Failed", session["user_id"])
        return show_error("Choose an encrypted file to decrypt.")

    filename = uploaded_file.filename.replace("\\", "/").rsplit("/", 1)[-1]
    package = uploaded_file.read()

    try:
        original_filename, plaintext = decrypt_file(package, password)
    except InvalidTag:
        record_activity("Decrypt", filename, len(package), "Failed", session["user_id"])
        return show_error("Wrong password or the encrypted file was modified.")
    except InvalidEncryptedFileError as error:
        record_activity("Decrypt", filename, len(package), "Failed", session["user_id"])
        return show_error(str(error))

    record_activity("Decrypt", filename, len(package), "Success", session["user_id"])

    return send_file(
        io.BytesIO(plaintext),
        as_attachment=True,
        download_name=original_filename,
        mimetype="application/octet-stream",
    )


initialize_database()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5056, debug=False)