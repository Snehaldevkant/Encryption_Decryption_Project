# File Encryption and Decryption Project

A local Flask web application for encrypting and decrypting files with password-derived keys and authenticated encryption. It provides account registration and sign-in, account-isolated activity, dashboard statistics, history filters, and Bootstrap-based responsive pages.

**GitHub repository:** [Snehaldevkant/Encryption_Decryption_Project](https://github.com/Snehaldevkant/Encryption_Decryption_Project)

## Problem statement

Sensitive files can be exposed or altered while they are stored or shared. This project provides a browser-based way to encrypt files with a password and detect incorrect passwords or modified encrypted data during decryption, while keeping each user's activity private from other accounts.

## Features

- AES-256-GCM encryption and authenticated decryption
- PBKDF2-HMAC-SHA256 password-based key derivation
- Random salt and nonce for every encryption operation
- Original filename preservation and directory-path removal
- Wrong-password and modified-file detection
- Account registration, sign-in, sign-out, and CSRF protection
- Per-account dashboard statistics and activity history
- Operation, filename, size, status, and date filters
- 50 MB maximum upload size
- Responsive Bootstrap 5 interface
- Automated unit and Flask route tests

## Architecture

![Application architecture](./screenshots/architecture.png)

The browser submits account and file requests to the Flask application. `app.py` validates requests, protects state-changing forms, manages account sessions, queries SQLite, and returns downloads or errors. `crypto_utils.py` derives keys and creates or authenticates encrypted packages. SQLite stores account credentials and account-owned operation metadata; it does not store file contents or file-encryption passwords.

## Project structure

```text
app.py                         Flask routes, sessions, CSRF, and dashboard
crypto_utils.py                AES-GCM and PBKDF2 cryptographic helpers
templates/auth.html            Registration and sign-in pages
templates/index.html           Dashboard and file-operation interface
static/style.css               Project-specific responsive styles
static/vendor/                 Bundled Bootstrap CSS and license
tests/test_project.py          Unit and route tests
screenshots/                   Report and README screenshots
architecture.svg               Editable architecture diagram
requirements.txt               Python dependencies
activity.db                    Runtime SQLite database, ignored by Git
.gitignore                     Local and generated-file exclusions
LICENSE                        MIT license
```

## Requirements

- Windows 10 or 11
- Python 3.10 or later
- Flask 3.1.3
- cryptography 51.0.1
- Bootstrap 5.3.3, bundled locally

## Windows setup

Open PowerShell in the project folder and create a virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

If virtual-environment activation is blocked by PowerShell policy, use the virtual environment's Python directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Start the application

Set a persistent secret key once for signed-in sessions:

```powershell
$secret = py -c "import secrets; print(secrets.token_hex(32))"
[Environment]::SetEnvironmentVariable("FLASK_SECRET_KEY", $secret, "User")
$env:FLASK_SECRET_KEY = $secret
```

Start the app:

```powershell
py app.py
```

Open [http://127.0.0.1:5056/login](http://127.0.0.1:5056/login). Create an account, sign in, and use the dashboard.

If `FLASK_SECRET_KEY` is not set, Flask creates an in-memory key at startup. Sessions end when the process is restarted.

## Troubleshooting

### The `py` command is unavailable

Install Python from the Windows installer or Microsoft Store, then reopen PowerShell and run:

```powershell
py --version
```

### The virtual environment cannot be activated

Run the app without activation:

```powershell
.\.venv\Scripts\python.exe app.py
```

If the virtual environment folder does not exist, create it first:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Port 5056 is already occupied

Stop the process using port 5056, or change the `port` value in the final `app.run(...)` call in `app.py`. Keep the browser URL and the Python port number the same.

### The browser shows an old or different application

Stop the terminal running the Flask server with **Ctrl+C**, return to the project folder, and start the app again:

```powershell
Set-Location "D:\Sclaria\Cyber Security\Encryption_Decreption_Project"
py app.py
```

Use [http://127.0.0.1:5056/login](http://127.0.0.1:5056/login), not the old port 5000 address.

## Use the application

### Create an account

1. Open the registration page.
2. Enter a 3–32 character username.
3. Enter an account password of 8–128 characters.
4. Create the account and continue to the dashboard.

### Encrypt a file

1. Select a file and enter a file password of at least eight characters.
2. Click **Encrypt and download**.
3. Save the downloaded `.enc` package.
4. Keep both the `.enc` file and file password safe.

### Decrypt a file

1. Select a compatible `.enc` file.
2. Enter the same file password used for encryption.
3. Click **Decrypt and download**.
4. Save the restored file.

Wrong passwords and modified encrypted packages are rejected. A forgotten file password cannot be recovered.

## Cryptographic format

| Section | Size |
|---|---:|
| Magic marker | 4 bytes |
| Random salt | 16 bytes |
| Random nonce | 12 bytes |
| Original filename length | 2 bytes |
| UTF-8 original filename | Variable |
| AES-GCM ciphertext and authentication tag | Variable |

The complete header is authenticated with AES-GCM as associated data. Any modification should make authentication fail.

## Activity and privacy

The runtime SQLite database stores account usernames, one-way account password hashes, operation names, filenames, sizes, statuses, timestamps, and account ownership. It does not store plaintext account passwords, file-passwords, derived keys, or file contents.

The dashboard and history are scoped to the signed-in account. Legacy activity rows created before account support remain unassigned and are not shown.

## Tests

Run all tests from the project folder:

```powershell
py -m unittest discover -s tests -v
```

The 23-test suite covers encryption/decryption, password validation, package integrity, filename handling, dashboard totals, filters, upload limits, account registration and login, CSRF protection, account isolation, database migration, failure logging, and the local Bootstrap asset.

## Screenshots

### Architecture

![Architecture diagram](./screenshots/architecture.png)

### Account sign-in

![Account sign-in](./screenshots/account-login.png)

### Dashboard and activity statistics

![Dashboard statistics](./screenshots/dashboard.png)

### Successful operations

![Successful operations](./screenshots/successful-operations.png)

### Filtered activity history

![Filtered activity history](./screenshots/filtered-history.png)

### Wrong-password handling

![Wrong-password handling](./screenshots/wrong-password-error.png)

The screenshots contain synthetic demonstration data and no real passwords or file contents.

## Security considerations

- AES-GCM provides encryption and integrity protection.
- Account passwords are stored using Werkzeug one-way password hashes.
- CSRF tokens protect state-changing POST requests.
- Session cookies use HttpOnly and SameSite settings.
- SQL values are parameterized.
- File uploads are limited to 50 MB.
- Debug mode is disabled in the application entry point.

The Flask development server is for local demonstration. HTTPS, rate limiting, secure secret-key management, and a production WSGI server are required before shared or public deployment.

## Future enhancements

- Configure a production WSGI server and HTTPS for shared deployments.
- Add rate limiting and operational monitoring for authentication and file routes.
- Add user-controlled activity retention and deletion.
- Consider secure account recovery and stronger account-security options.
- Explore streaming file processing to support larger files without loading them fully into memory.
- Arrange an independent security review before public deployment.

## Project report

A detailed project report is included:

- [File Encryption and Decryption Project Report](./File_Encryption_and_Decryption_Project_Report.docx)
- [Screen recording demonstration script](./DEMO_SCRIPT.md)

## License

This project is released under the [MIT License](./LICENSE).

## Project demonstration

[Watch or download the demonstration video](./demo/project-demonstration.mp4)
