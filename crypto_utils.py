"""Cryptographic helpers for building and authenticating encrypted file packages."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


MAGIC = b"FET1"
SALT_LENGTH = 16
NONCE_LENGTH = 12
KEY_LENGTH = 32
PBKDF2_ITERATIONS = 200_000
TAG_LENGTH = 16


class InvalidEncryptedFileError(ValueError):
    """Raised when an encrypted file has an invalid format."""


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(data: bytes, password: str, original_filename: str) -> bytes:
    """Encrypt file bytes and return a packaged .enc file."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")

    # Store only the filename, not any directory path.
    filename = original_filename.replace("\\", "/").rsplit("/", 1)[-1]
    if not filename or filename in {".", ".."}:
        raise ValueError("A valid filename is required.")

    filename_bytes = filename.encode("utf-8")
    if len(filename_bytes) > 65535:
        raise ValueError("Filename is too long.")

    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    key = _derive_key(password, salt)

    # The header is authenticated too, so it cannot be altered unnoticed.
    header = (
        MAGIC
        + salt
        + nonce
        + len(filename_bytes).to_bytes(2, "big")
        + filename_bytes
    )
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def decrypt_file(package: bytes, password: str) -> tuple[str, bytes]:
    """Return the original filename and decrypted file bytes."""
    minimum_length = len(MAGIC) + SALT_LENGTH + NONCE_LENGTH + 2 + TAG_LENGTH
    if len(package) < minimum_length:
        raise InvalidEncryptedFileError("Encrypted file is incomplete.")

    if package[:len(MAGIC)] != MAGIC:
        raise InvalidEncryptedFileError("Unrecognized encrypted file format.")

    salt_start = len(MAGIC)
    nonce_start = salt_start + SALT_LENGTH
    length_start = nonce_start + NONCE_LENGTH
    filename_length = int.from_bytes(package[length_start:length_start + 2], "big")

    header_end = length_start + 2 + filename_length
    if header_end + TAG_LENGTH > len(package):
        raise InvalidEncryptedFileError("Encrypted file is incomplete.")

    try:
        filename = package[length_start + 2:header_end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise InvalidEncryptedFileError("Invalid filename in encrypted file.") from error

    # Prevent a packaged filename from containing a directory path.
    filename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    if not filename or filename in {".", ".."}:
        raise InvalidEncryptedFileError("Invalid filename in encrypted file.")

    salt = package[salt_start:nonce_start]
    nonce = package[nonce_start:length_start]
    header = package[:header_end]
    ciphertext = package[header_end:]

    key = _derive_key(password, salt)

    # InvalidTag means the password is wrong or the encrypted data was changed.
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    return filename, plaintext