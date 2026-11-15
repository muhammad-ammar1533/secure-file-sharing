import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_PATH = Path(__file__).resolve().parent / "keys" / "aes_key.bin"
NONCE_SIZE = 12
TAG_SIZE = 16


def load_key(key_path=None):
    try:
        key = Path(key_path or KEY_PATH).read_bytes()
    except FileNotFoundError as error:
        raise RuntimeError("Encryption key not found.") from error

    if len(key) != 32:
        raise RuntimeError("Encryption key must be 32 bytes.")

    return key


def encrypt_bytes(data, file_reference, key_path=None):
    nonce = os.urandom(NONCE_SIZE)
    encrypted = AESGCM(load_key(key_path)).encrypt(
        nonce, data, file_reference.encode("utf-8")
    )
    return nonce + encrypted


def decrypt_bytes(encrypted_data, file_reference, key_path=None):
    if len(encrypted_data) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Encrypted data is incomplete.")

    nonce = encrypted_data[:NONCE_SIZE]
    encrypted = encrypted_data[NONCE_SIZE:]

    return AESGCM(load_key(key_path)).decrypt(
        nonce, encrypted, file_reference.encode("utf-8")
    )
