import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main():
    project_folder = Path(__file__).resolve().parent
    key_folder = project_folder / "keys"
    key_folder.mkdir(mode=0o700, exist_ok=True)
    key_folder.chmod(0o700)
    key_path = key_folder / "aes_key.bin"

    try:
        descriptor = os.open(
            key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
    except FileExistsError:
        if key_path.stat().st_size != 32:
            raise RuntimeError("Existing key has an invalid size. It was not changed.")
        print("Existing encryption key kept.")
    else:
        with os.fdopen(descriptor, "wb") as file:
            file.write(AESGCM.generate_key(bit_length=256))
        print("Created a 256-bit encryption key.")

    key_path.chmod(0o600)
    print("Key location:", key_path)
    print("Key size:", key_path.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
