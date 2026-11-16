import csv
import os
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from file_crypto import decrypt_bytes, encrypt_bytes

REPEATS = 5
SIZES = [
    ("1 KiB", 1024),
    ("100 KiB", 100 * 1024),
    ("1 MiB", 1024 * 1024),
    ("5 MiB", 5 * 1024 * 1024),
    ("10 MiB", 10 * 1024 * 1024),
]


def main():
    warmup = encrypt_bytes(b"warm-up", "warm-up")
    decrypt_bytes(warmup, "warm-up")
    rows = []

    for label, size in SIZES:
        original = os.urandom(size)
        encryption_times = []
        decryption_times = []

        for run in range(REPEATS):
            reference = f"benchmark-{size}-{run}"

            start = perf_counter_ns()
            encrypted = encrypt_bytes(original, reference)
            encryption_times.append((perf_counter_ns() - start) / 1_000_000)

            start = perf_counter_ns()
            recovered = decrypt_bytes(encrypted, reference)
            decryption_times.append((perf_counter_ns() - start) / 1_000_000)

            if recovered != original:
                raise RuntimeError("Recovered content did not match the original.")

        encrypt_ms = median(encryption_times)
        decrypt_ms = median(decryption_times)
        extra_bytes = len(encrypted) - size

        rows.append(
            {
                "size": label,
                "file_size_bytes": size,
                "encrypt_ms": f"{encrypt_ms:.3f}",
                "decrypt_ms": f"{decrypt_ms:.3f}",
                "extra_bytes": extra_bytes,
                "content_verified": True,
            }
        )

        print(
            f"{label}: encrypt={encrypt_ms:.3f} ms, "
            f"decrypt={decrypt_ms:.3f} ms, extra={extra_bytes} bytes"
        )

    folder = Path(__file__).resolve().parent / "benchmark_results"
    folder.mkdir(exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = folder / f"crypto_{timestamp}.csv"

    with output.open("x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    print("Content checks passed:", True)
    print("Results saved:", output)


if __name__ == "__main__":
    main()
