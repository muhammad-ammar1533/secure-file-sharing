# Secure File Sharing

Network Security course project by Muhammad Ammar and Ayaan Ahmed.

Users can register, log in, upload encrypted files, share individual files with
other accounts, and revoke access. The owner or an explicitly allowed recipient
can download a file. Every download checks current permissions before decryption.

## Run on macOS

Use Python 3.12 or newer. The uploaded project was developed on an M1 Mac with
Python 3.15; the reviewed version was also tested on Linux with Python 3.12.

```bash
cd ~/Documents/secure-file-sharing
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python setup_project.py
python -m flask --app app run --port 5001
```

Open <http://127.0.0.1:5001>. Stop the server with Control+C. On an existing
checkout, activate the existing environment instead of recreating it. Setup can
be run again; it keeps existing accounts, settings and the encryption key.

For Windows PowerShell, replace virtual environment commands with:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe setup_project.py
.\.venv\Scripts\python.exe -m flask --app app run --port 5001
```

The latest review was not run on Windows. Restrictive POSIX file modes apply on
macOS/Linux; Windows requires its own filesystem access controls.

## Storage and request flow

| Location | Contents |
| --- | --- |
| `instance/app.sqlite3` | Users, password hashes, file metadata, permissions, activity logs |
| `uploads/<random-id>.bin` | Encrypted bytes: 12-byte nonce, ciphertext, 16-byte authentication tag |
| `keys/aes_key.bin` | One random 256-bit AES key, separate from the database and stored files |
| `.env` | Random Flask session/CSRF secret; independent of the AES key |

Registration stores a salted scrypt password hash. Login uses Flask-Login and a
signed session cookie. Forms use Flask-WTF CSRF tokens, including logout, upload,
grant and revoke. SQL uses bound parameters.

Uploads accept files up to 10 MiB (10,485,760 bytes); the whole request is limited
to 11 MiB to allow multipart fields. The displayed original name is sanitized.
The server generates the storage name and takes ownership from the logged-in
account, ignoring client-supplied ownership fields. A random nonce is generated
for each encryption. The random storage name is authenticated as associated data,
so moving ciphertext between file records does not make it decrypt successfully.

Downloads check ownership or a permission row, confirm the storage path and
expected length, then authenticate/decrypt. Modified content returns 409, denied
or nonexistent files return 404 to logged-in users, and missing storage/key
returns 503. Anonymous downloads are logged as denied and redirect to login.
Successful downloads are attachments with `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`. The home page redirects to login or the dashboard.

SQLite foreign key checks are enabled on each connection. Upload metadata and
its success log share a transaction. A failed upload removes its newly created
ciphertext. Existing files are opened with exclusive creation to prevent overwrite.

## Tests

```bash
python test_security.py --output-dir test_results
```

This runs 33 automated tests covering real login and CSRF form submissions,
password hashes, owner/recipient/outsider access, revocation of an existing URL,
tampering, wrong keys and file references, file size boundaries, private file
modes, huge IDs, invalid sessions, missing storage, and failed-upload rollback.
It uses synthetic accounts and temporary storage. It does not need an uploaded
file or access to your own accounts, key or database. A passing test suite gives
evidence for those cases; it is not proof against every possible attack.

`test_tampering.py` is the older optional demonstration. It needs your existing
database, original key and file ID 1. It modifies a temporary copy of the encrypted
file/database, then checks that the real originals are unchanged. Stop the server
before that older demonstration so other requests cannot change the live database.

## Performance

```bash
python benchmark_crypto.py
python benchmark_http.py
```

The crypto script uses the existing local AES key and records the median of five
encryptions and decryptions at each size, including key-file loading. It checks
recovered content. The included `crypto_20261115T230924445995Z.csv` is the original
Mac measurement supplied with the review ZIP.

The HTTP script launches a separate server on an automatically chosen localhost
port. It registers and logs in a synthetic account. It times complete upload and
download requests for 1 KiB, 100 KiB, 1 MiB, 5 MiB and 10 MiB. Upload timing includes
the POST and success-page redirect; download timing includes reading the complete
response. Crypto, disk operations, permission lookups and audit writes occur
inside the timed requests. Creating input bytes, fetching CSRF tokens, looking up
the new file ID, and SHA-256 verification occur outside the timers.

Each size has three paired trials by default. Each pair runs normal AES-GCM
storage and a plaintext-storage control in alternating order. The control changes
only storage encryption inside this temporary benchmark process; the same routes,
login, CSRF, permissions and logging still run. It verifies that the control
actually stored plaintext and normal storage added the 28-byte AES envelope.
One warm-up pair is excluded. Both modes verify each complete downloaded file.

Two CSVs record medians and raw trial timings. The paired deltas are the median
of each trial's encrypted-minus-control difference, which can differ from
subtracting the two separately reported medians. Deltas estimate the incremental
cost of AES storage and key loading in this implementation, not the combined cost
of all security features. Small negative values are measurement noise, not a claim
that encryption is free. Three trials are a small sample. For the final evaluation,
close busy apps and use `python benchmark_http.py --repeats 10`; retain raw trials
and describe variability instead of claiming a precise universal overhead.

The benchmark uses temporary keys, accounts and files, including temporary
plaintext controls. It deletes them on exit. The application has no configuration
option to enable plaintext storage. Timings are localhost development-server
measurements, not internet or production load tests. Benchmark CSVs are never
created until all downloads in the run pass verification.

## Key handling and limits

Keep `.env`, the database, uploads and keys out of Git and source ZIPs. Back up the
database, uploads and original key together in a private, access-controlled
location outside the repository. Losing the AES key makes the existing files
unreadable. Setup refuses to create a replacement key if ciphertext or file
records already exist. Restoring a different key will not recover old files.

The server can read the AES key and decrypt files. This is encryption at rest,
not end-to-end encryption. Database metadata is not encrypted. Separate folders
and file permissions do not protect against full compromise of the same server.
This version uses one shared storage key and has no key rotation. Revoking access
blocks future server downloads; it cannot delete copies already downloaded.

The demonstration binds to localhost over HTTP. It does not demonstrate TLS.
A public deployment would need HTTPS, a production server, suitable secret
management, login throttling, storage quotas, and operational review. Setting
`SESSION_COOKIE_SECURE=1` is appropriate with HTTPS, not the localhost HTTP demo.
Signed Flask session cookies are not encrypted; no passwords or file keys are
stored in them. Logout clears the current browser's session. There is no central
stolen-cookie revocation mechanism; sessions have a one-hour lifetime setting.

## Main files

| Files | Purpose |
| --- | --- |
| `app.py`, `setup_project.py` | Application configuration and safe local setup |
| `auth.py`, `forms.py`, `user_session.py` | Accounts, validation, sessions and CSRF forms |
| `database.py`, `init_db.py` | Database connections, schema and indexes |
| `file_routes.py`, `access_control.py` | Uploads, sharing, listing and permission-checked downloads |
| `file_crypto.py`, `init_key.py` | AES-GCM operations and private key initialization |
| `templates/` | Simple HTML pages |
| `test_security.py`, `test_support.py` | Isolated regression tests and temporary app fixtures |
| `benchmark_crypto.py`, `benchmark_http.py` | Crypto and real HTTP timing experiments |
| `package_submission.py` | Builds a source-only ZIP from an explicit allowlist |

See `SUBMISSION_CHECKLIST.md` for the remaining hand-in steps.
