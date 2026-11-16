# Report planning prompts — write the report yourselves

The course guideline says not to generate the submitted report with AI. Use this
as a planning checklist, not report text to paste into your submission. Muhammad
Ammar and Ayaan should explain what they built and observed in their own words.

The guideline requires 10–25 pages, one column, font size 14 and single spacing.
The report deadline is December 9. Aim for about 12–15 pages with meaningful
explanations, figures and results, rather than filling pages with source code.

| Section | Questions to answer yourselves | Suggested writer |
| --- | --- | --- |
| Introduction and scope | What problem does the app solve? Who should be allowed to download? What did you promise in the proposal? | Together |
| Threats and boundaries | Can an outsider guess a download link? Can ciphertext be modified? Who can read the server key? What remains visible in the database? | Together |
| Design and database | How do users, files, permissions and logs connect? Why are owner IDs and file names generated or checked by the server? | Together |
| Accounts and sessions | What validates registration? Where is scrypt called? How does password verification differ from encryption? How do login, logout and CSRF work? | Ammar |
| Sharing and downloads | What exact condition allows a download? What can only an owner do? What changes when access is removed? Why return 404 for denied access? | Ammar |
| Encryption and key storage | What are key, nonce, ciphertext, tag and associated data? Why does each encryption use a new nonce? What happens with the wrong key or file reference? | Ayaan |
| Upload and download implementation | What happens from file selection to encrypted disk storage? When is permission checked? How are errors, size limits and rollback handled? | Ayaan, reviewed together |
| Security tests | Which allowed and denied cases did you test? What input did you change? Which HTTP codes and audit entries resulted? What does each screenshot demonstrate? | Split by feature |
| Performance | What hardware and Python/library versions did you use? What do the timers include? How many trials? What do medians, raw trials and paired AES deltas show? | Ayaan, reviewed together |
| Limits and improvements | Why is this not end-to-end encryption? What does revocation fail to undo? What if the key is lost or the server is compromised? What would a public deployment need? | Together |
| Contributions and conclusion | Which parts did each person implement, test and explain? Which proposal goals have evidence? What did you learn? | Together |
| References | Which original documentation did you actually use? Where does each factual explanation come from? | Together |

## Evidence to collect

- Registration and successful login without displaying passwords.
- Owner's file list and a successful download matching the original.
- Recipient can download after grant and gets 404 after revoke using the old URL.
- Another account cannot manage sharing, even when it knows the URL.
- Tampered ciphertext returns 409 and creates a failed download log.
- The terminal showing all 33 security tests passing on your Mac.
- Your Mac's crypto CSV and HTTP summary/trial CSVs.
- A small diagram of the request flow and the four database tables, drawn by you.

Keep screenshots readable and caption what each proves. Never show the AES key,
session cookie, `.env` secret or a real password. Use harmless sample files.

## Be precise about results

- Copy numeric results from your own saved CSVs; do not invent or round them into
  a stronger claim. Keep units and file sizes consistent (KiB/MiB for binary sizes).
- The 28-byte stored-file overhead is the 12-byte nonce plus the 16-byte GCM tag.
  It excludes SQLite metadata, filenames, filesystem allocation and HTTP traffic.
- Crypto timings include key loading. HTTP timings include the application work
  described in the README. They are different experiments.
- The plaintext control retains login, CSRF, permissions and audit logging. Its
  paired delta estimates the AES storage cost, not every security feature's cost.
- Negative or tiny deltas can be noise. Keep them, discuss variability and increase
  repeats before making an overhead claim. There is no internet-load measurement.
- A passing suite covers specific cases. Do not call this project production-ready
  or claim that tests prove it cannot be attacked.

Before submitting, each person should be able to explain the other person's main
flow and answer questions about every result shown.
