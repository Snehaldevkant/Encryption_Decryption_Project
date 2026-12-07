# File Encryption and Decryption

A local Flask application for password-based file encryption and decryption. Signed-in accounts are isolated from one another, files are processed in memory and returned as downloads, and plaintext passwords, derived keys, and file contents are not stored in the activity log.

## GitHub repository

Source repository: [Encryption Decryption Project](https://github.com/Snehaldevkant/Encryption_Decryption_Project)
License: [MIT License](./LICENSE)

## Requirements

- Python 3.10 or later
- Packages listed in `requirements.txt`
- Bootstrap 5.3.3 CSS is bundled locally under `static/vendor` (MIT License)

## Setup on Windows

Open PowerShell in the project folder and run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

If PowerShell prevents virtual environment activation, run the app with `.\.venv\Scripts\python.exe` instead.

## Run

Create and save a persistent secret key for signed sessions in PowerShell:

```powershell
$secret = py -c "import secrets; print(secrets.token_hex(32))"
[Environment]::SetEnvironmentVariable("FLASK_SECRET_KEY", $secret, "User")
$env:FLASK_SECRET_KEY = $secret
py app.py
```

Open <http://127.0.0.1:5056> in a browser. Create an account, then sign in to use the dashboard. Account passwords are stored as one-way hashes, and each account can only view its own activity. Use a password of at least 8 characters for file encryption and keep it safe; the application cannot recover a forgotten password. The maximum upload size is 50 MB.

If `FLASK_SECRET_KEY` is not set, the app generates an in-memory key each time it starts, so all users will need to sign in again after a restart. Use HTTPS and a securely managed secret key before exposing the app beyond a trusted local machine.

## Accounts

Create an account with a 3–32 character username and an 8–128 character account password. Werkzeug stores the account password as a one-way hash. The dashboard and file operations require sign-in, and all POST forms require a CSRF token. Activity history and statistics are scoped to the signed-in account.

## Cryptography

- AES-256-GCM encrypts and authenticates file data.
- PBKDF2-HMAC-SHA256 derives the encryption key from the password and a random salt.
- Every encrypted package contains its format marker, salt, nonce, original filename, and authenticated ciphertext.
- File-encryption passwords, derived keys, and file contents are not saved to SQLite; account passwords are stored as one-way hashes in the users table.

## Activity and dashboard

The SQLite database `activity.db` stores account usernames and one-way password hashes, plus operation type, filename, file size, status, timestamp, and account ownership. The dashboard totals and history are scoped to the signed-in account; legacy activity rows from before account support remain unassigned and are not displayed. The history table supports filters for operation, filename, size, status, and date.

The responsive interface uses locally bundled Bootstrap styles together with project-specific CSS. The dashboard layout and history filters work without loading frontend assets from an external CDN.

## Tests

Run the unit tests from the project folder:

```powershell
py -m unittest discover -s tests -v
```

The tests cover successful and empty-file round trips, password validation, filename path stripping, wrong passwords, modified or incomplete encrypted files, account registration and login, password hashing, CSRF protection, per-account activity isolation, database migration, dashboard totals, activity filters, upload-size rejection, failure logging, and local Bootstrap stylesheet serving.

## Screenshots for the project report

These screenshots use synthetic demo activity and contain no real passwords or file contents:

- [Architecture diagram](./architecture.svg)
- [Account sign-in](./screenshots/account-login.png)
- [Dashboard statistics](./screenshots/dashboard.png)
- [Successful encryption and decryption activity](./screenshots/successful-operations.png)
- [Filtered activity history](./screenshots/filtered-history.png)
- [Wrong-password error](./screenshots/wrong-password-error.png)
