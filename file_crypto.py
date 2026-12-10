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


# Each new file gets its own random key, stored outside ciphertext and SQLite.
# There is no shared master encryption key for version-2 files.
def file_key_path(file_reference, legacy_key_path=None):
    import re
    if not re.fullmatch(r'[a-f0-9]{32}\.bin', file_reference):
        raise ValueError('Invalid file reference.')
    return Path(legacy_key_path or KEY_PATH).parent / 'file_keys' / (file_reference + '.key')


def encrypt_file_bytes(data, file_reference, legacy_key_path=None):
    path = file_key_path(file_reference, legacy_key_path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    encrypted = nonce + AESGCM(key).encrypt(nonce, data, file_reference.encode('utf-8'))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(key)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return encrypted


def decrypt_file_bytes(data, file_reference, legacy_key_path=None):
    return decrypt_bytes(data, file_reference, file_key_path(file_reference, legacy_key_path))
