"""Time real localhost HTTP uploads/downloads with temporary data and accounts."""

import argparse
import csv
import hashlib
import os
import platform
import secrets
from contextlib import ExitStack, nullcontext
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from statistics import median
from threading import Thread
from time import perf_counter_ns
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener
from unittest.mock import patch

import cryptography
from werkzeug.serving import WSGIRequestHandler, make_server

from benchmark_crypto import SIZES
from database import get_db
from test_support import TEST_PASSWORD, isolated_app, token_from_html


class QuietHandler(WSGIRequestHandler):
    def log(self, kind, message, *args):
        pass


def plaintext_control():
    """Disable only at-rest AES inside this temporary benchmark process.

    The real application has no plaintext-storage setting. Accounts, CSRF,
    permissions, database writes and audit logging still run through the same
    routes. This benchmark's server handles one request at a time.
    """
    stack = ExitStack()
    for target in ("encrypt_file_bytes", "decrypt_file_bytes"):
        stack.enter_context(
            patch(f"file_routes.{target}", lambda data, reference, key: data)
        )
    stack.enter_context(patch("file_routes.NONCE_SIZE", 0))
    stack.enter_context(patch("file_routes.TAG_SIZE", 0))
    return stack


def fetch(opener, url, data=None, headers=None):
    request = Request(url, data=data, headers=headers or {})
    with opener.open(request, timeout=60) as response:
        return response.status, response.read()


def form_post(opener, base, path, values):
    return fetch(opener, base + path, urlencode(values).encode("utf-8"))


def multipart(token, name, payload):
    boundary = "sharing-" + secrets.token_hex(16)
    prefix = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="csrf_token"\r\n\r\n'
        f"{token}\r\n--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    return prefix + payload + f"\r\n--{boundary}--\r\n".encode(), boundary


def run_benchmark(repeats=3, quick=False):
    summary, trials = [], []
    with isolated_app() as (application, root):
        application.config["USER_STORAGE_LIMIT"] = 2 * 1024 * 1024 * 1024
        server = make_server("127.0.0.1", 0, application, request_handler=QuietHandler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        opener = build_opener(HTTPCookieProcessor(CookieJar()))
        try:
            _, page = fetch(opener, base + "/register")
            _, page = form_post(
                opener,
                base,
                "/register",
                {
                    "csrf_token": token_from_html(page.decode()),
                    "username": "benchmarkuser",
                    "password": TEST_PASSWORD,
                    "confirm_password": TEST_PASSWORD,
                },
            )
            if b"Account created successfully." not in page:
                raise RuntimeError("Benchmark account registration failed.")
            _, page = fetch(opener, base + "/login")
            _, page = form_post(
                opener,
                base,
                "/login",
                {
                    "csrf_token": token_from_html(page.decode()),
                    "username": "benchmarkuser",
                    "password": TEST_PASSWORD,
                },
            )
            if b"Signed in as benchmarkuser." not in page:
                raise RuntimeError("Benchmark login failed.")

            def transfer(payload, name, plaintext=False):
                _, page = fetch(opener, base + "/upload")
                body, boundary = multipart(
                    token_from_html(page.decode()), name, payload
                )
                start = perf_counter_ns()
                status, page = fetch(
                    opener,
                    base + "/upload",
                    body,
                    {"Content-Type": f"multipart/form-data; boundary={boundary}"},
                )
                upload_ms = (perf_counter_ns() - start) / 1_000_000
                if status != 200 or b"File uploaded successfully." not in page:
                    raise RuntimeError("Benchmark upload failed.")
                with application.app_context():
                    file = (
                        get_db()
                        .execute(
                            "SELECT id, stored_filename FROM files WHERE original_filename = ? ORDER BY id DESC LIMIT 1",
                            (name,),
                        )
                        .fetchone()
                    )
                    if file is None:
                        raise RuntimeError("Uploaded benchmark file was not recorded.")
                    file_id = file["id"]
                start = perf_counter_ns()
                status, downloaded = fetch(opener, base + f"/files/{file_id}/download")
                download_ms = (perf_counter_ns() - start) / 1_000_000
                if (
                    status != 200
                    or hashlib.sha256(downloaded).digest()
                    != hashlib.sha256(payload).digest()
                ):
                    raise RuntimeError("Downloaded content did not match the original.")
                stored = (root / "uploads" / file["stored_filename"]).read_bytes()
                if plaintext and stored != payload:
                    raise RuntimeError(
                        "Plaintext control did not store the original bytes."
                    )
                if not plaintext and (
                    len(stored) != len(payload) + 28 or stored == payload
                ):
                    raise RuntimeError(
                        "Encrypted trial did not store the AES-GCM envelope."
                    )
                return upload_ms, download_ms

            transfer(b"warm-up", "warmup.bin")
            with plaintext_control():
                transfer(b"warm-up", "warmup-control.bin", plaintext=True)
            for label, size in SIZES[:1] if quick else SIZES:
                payload = os.urandom(size)
                timings = {
                    mode: {"upload": [], "download": []}
                    for mode in ("aes_gcm", "plaintext_control")
                }
                upload_deltas, download_deltas = [], []
                for run in range(repeats):
                    order = (
                        ("aes_gcm", "plaintext_control")
                        if run % 2 == 0
                        else ("plaintext_control", "aes_gcm")
                    )
                    pair = {}
                    for mode in order:
                        name = (
                            f"benchmark_{mode}_{size}_{run}_{secrets.token_hex(4)}.bin"
                        )
                        is_plaintext = mode == "plaintext_control"
                        with plaintext_control() if is_plaintext else nullcontext():
                            upload_ms, download_ms = transfer(
                                payload, name, plaintext=is_plaintext
                            )
                        pair[mode] = (upload_ms, download_ms)
                        timings[mode]["upload"].append(upload_ms)
                        timings[mode]["download"].append(download_ms)
                        trials.append(
                            {
                                "mode": mode,
                                "size": label,
                                "file_size_bytes": size,
                                "trial": run + 1,
                                "upload_http_ms": f"{upload_ms:.6f}",
                                "download_http_ms": f"{download_ms:.6f}",
                                "sha256_verified": True,
                            }
                        )
                    upload_deltas.append(
                        pair["aes_gcm"][0] - pair["plaintext_control"][0]
                    )
                    download_deltas.append(
                        pair["aes_gcm"][1] - pair["plaintext_control"][1]
                    )
                row = {
                    "size": label,
                    "file_size_bytes": size,
                    "repeats": repeats,
                    "upload_http_ms": f"{median(timings['aes_gcm']['upload']):.3f}",
                    "download_http_ms": f"{median(timings['aes_gcm']['download']):.3f}",
                    "plaintext_upload_http_ms": f"{median(timings['plaintext_control']['upload']):.3f}",
                    "plaintext_download_http_ms": f"{median(timings['plaintext_control']['download']):.3f}",
                    "paired_upload_delta_ms": f"{median(upload_deltas):.3f}",
                    "paired_download_delta_ms": f"{median(download_deltas):.3f}",
                    "sha256_verified": True,
                    "python_version": platform.python_version(),
                    "platform": platform.platform(),
                    "cryptography_version": cryptography.__version__,
                }
                summary.append(row)
                print(
                    f"{label}: upload={row['upload_http_ms']} ms, download={row['download_http_ms']} ms, match=True; "
                    f"AES delta: upload={row['paired_upload_delta_ms']} ms, download={row['paired_download_delta_ms']} ms"
                )
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
    return summary, trials


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--quick", action="store_true", help="1 KiB smoke check only")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "benchmark_results",
    )
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be at least 1")
    print(
        f"Localhost HTTP benchmark: {args.repeats} paired trials per size; two excluded warm-ups."
    )
    print(
        "Plaintext control uses temporary synthetic data only. Negative deltas can reflect measurement noise."
    )
    summary, trials = run_benchmark(args.repeats, args.quick)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    for suffix, rows in [("summary", summary), ("trials", trials)]:
        path = args.output_dir / f"http_{stamp}_{suffix}.csv"
        with path.open("x", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        print("Results saved:", path)


if __name__ == "__main__":
    main()
