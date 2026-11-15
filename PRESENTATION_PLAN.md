# 12-minute presentation and demo plan

Use this to build your own PowerPoint. Fill in your own screenshots, diagrams and
measured results. Rehearse with a timer so the demo fits the course's 12 minutes.

| Time | Slide or action | Speaker |
| --- | --- | --- |
| 0:00–1:00 | Problem, team and proposal goals; identify the trusted server | Both |
| 1:00–3:00 | Accounts, password hashing, sessions and the owner/recipient permission rule | Ammar |
| 3:00–5:00 | AES-GCM layout, nonce, tag, associated data and separate key storage | Ayaan |
| 5:00–8:30 | Live demonstration below | Both |
| 8:30–10:30 | Test evidence and measured crypto/HTTP results, including the control and variability | Ayaan with Ammar |
| 10:30–12:00 | Limits, contributions and what you learned | Both |

## Prepare before class

1. Run `python test_security.py --output-dir test_results` and save the passing result.
2. Run `python benchmark_http.py --repeats 10` ahead of time, then use the CSVs in
   slides. Do not spend the presentation waiting for benchmarks.
3. Start Flask on port 5001. Use one browser window for the owner and a private
   window for the recipient. Create the accounts in advance.
4. Use a small harmless text file whose contents you can compare quickly.
5. Keep a readable screenshot of each demo result as a fallback.

## Live demo sequence

1. Owner logs in and uploads the sample file.
2. Recipient opens the owner's download URL before sharing: 404.
3. Owner grants access to the recipient.
4. Recipient refreshes the file list and downloads the matching file.
5. Recipient tries the sharing-management URL: 404.
6. Owner removes access. Recipient retries the same download URL: 404.
7. Show the saved tampering test evidence: normal download 200, changed encrypted
   data 409, restored copy 200. Do not damage the live demo file.
8. Show a short activity-log excerpt containing success, denied and failed cases.

## Questions both people should be able to answer

- Why hash passwords instead of encrypting them?
- What happens if a nonce is reused with the same GCM key?
- What binds ciphertext to its file record?
- Why must permissions be checked again on every download?
- Why can the server still decrypt? What does separate key storage protect against?
- What happens if someone loses the key or already downloaded a revoked file?
- What exactly was timed, and what does the plaintext control isolate?
- What additional controls would a public service need?

Keep backup slides for the database schema and detailed raw results. Show no
passwords, `.env` values, keys or session cookies.
