# Code review and validation

Reviewed source: the uploaded `secure-file-sharing-review.zip`, exported after
commit `3ef5935` on `file-security`. Review date: November 15, 2026 (UTC).

## Changes

- Added a reusable application factory and configuration for isolated database,
  uploads and key paths. Existing `flask --app app` and helper imports still work.
- Changed the home page from the old setup message to login/dashboard redirects.
- Rejected SQLite IDs outside its signed 64-bit range before database queries,
  including malformed session IDs and sharing-removal targets.
- Added an upper bound on recorded file size before a download reads ciphertext.
- Added `setup_project.py` and `.env.example` for fresh, repeatable setup.
  Existing database, session settings and AES key are preserved. Database files
  receive private permissions on macOS/Linux.
- Prevented generating a replacement key when an existing key is missing but file
  records or encrypted uploads remain. Setup now asks for the original backup.
- Added global nosniff, framing and referrer headers. Existing account/file cache
  protection and CSRF checks remain in place.
- Consolidated imports and formatted Python files for easier reading.
- Added an isolated 33-case regression suite and JSON summary output.
- Added real localhost HTTP upload/download timing with a temporary plaintext
  control, paired trials, raw CSVs and downloaded-content verification.
- Added setup, report-planning, demo and submission guides and an explicit-allowlist
  source packager. These guides are not a completed report or PowerPoint.

## Checks actually run in review

Environment: Linux x86_64, Python 3.12.14, with the exact dependency versions in
the uploaded `requirements.txt` (including Flask 3.1.3 and cryptography 50.0.2).

| Check | Result |
| --- | --- |
| `python test_security.py --output-dir ...` | 33 tests passed; zero failures/errors |
| Full HTTP experiment, 3 paired trials at each of 5 sizes | All 30 measured transfers plus both warm-ups matched their original contents |
| Encrypted/control storage validation | Normal files had the 28-byte AES-GCM envelope; controls matched plaintext bytes |
| HTTP experiment cleanup | Synthetic accounts, keys and stored files were confined to a temporary directory |

The suite checks registration, hashing, login, logout, CSRF, cookie attributes,
invalid signed-session user IDs, owner/recipient/outsider access, owner-only
sharing, duplicate grants, revocation, file-scoped permissions, binary and empty
uploads, exact/over-limit sizes, filenames, ownership spoofing, download headers,
nonce/ciphertext/tag tampering, truncation, appended data, equal-length ciphertext
swaps, wrong keys/references, missing storage, huge IDs, storage-path checks,
transaction rollback, filename collisions and key/database preservation.

Review-host HTTP timing CSVs are not included as Mac measurements. The original
uploaded Mac crypto CSV is included unchanged. Run the new suite and HTTP
experiment on the Mac before recording final evaluation results.

## Work still belonging to the team

Run the Mac checks and capture demo evidence. Commit/push these updates, merge
the final code into `main`, write the report yourselves, build the PowerPoint,
rehearse and submit the required files. Confirm team registration and project
approval. Local review cannot confirm those course administration steps.

Passing tests do not make the app production-ready. See the README for limitations
including local HTTP, a trusted server holding one AES key, no login throttling,
no centralized session revocation and no way to erase previously downloaded copies.
