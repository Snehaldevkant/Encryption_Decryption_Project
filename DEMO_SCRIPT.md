# Project Demonstration Script

Record a 3–5 minute project demonstration at **http://127.0.0.1:5056/login**.

## Before recording

1. Start the app with `py app.py`.
2. Open Microsoft Edge at `http://127.0.0.1:5056/login`.
3. Prepare a clean browser window and close unrelated tabs.
4. Use synthetic values only.

Suggested synthetic account:

- Username: `demo_user`
- Account password: `demo-account-2026`
- File password: `demo-file-2026`

Suggested text file:

- `demo-file.txt`
- Content: `This is a synthetic file used for a cybersecurity project demonstration.`

## Recording sequence

### 1. Introduction - 20 seconds

Briefly state the project name and purpose:

> This is a local file encryption and decryption web application. It uses AES-256-GCM for authenticated encryption and allows users to work with account-isolated activity.

### 2. Account registration - 20 seconds

1. Open the **Create account** link.
2. Enter `demo_user` and `demo-account-2026`.
3. Create the account.
4. Show that the dashboard opens after registration.

### 3. Dashboard - 20 seconds

Point out:

- Total operations
- Successful operations
- Failed operations
- Encryptions
- Decryptions
- Recent activity table

### 4. Encryption - 40 seconds

1. Select `demo-file.txt`.
2. Enter `demo-file-2026`.
3. Click **Encrypt and download**.
4. Save the downloaded `demo-file.txt.enc`.
5. Point out that the `.enc` package can be downloaded.

### 5. Decryption - 40 seconds

1. Select `demo-file.txt.enc`.
2. Enter `demo-file-2026`.
3. Click **Decrypt and download**.
4. Save and open the restored text file.

### 6. Filters - 30 seconds

1. Apply an operation filter such as **Encrypt**.
2. Show that the history list changes.
3. Clear the filter.

### 7. Wrong-password error - 30 seconds

1. Select `demo-file.txt.enc`.
2. Enter an incorrect password.
3. Click **Decrypt and download**.
4. Show the authentication error.
5. Point out that no plaintext is returned.

### 8. Account isolation and sign-out - 20 seconds

1. Show the signed-in username.
2. Sign out.
3. Show that the dashboard redirects to sign-in.

## Closing statement

> The project provides authenticated file encryption, secure account access, account-scoped activity, and clear handling of invalid passwords or modified files.
