# Final checklist

## Course requirements to confirm yourselves

- [ ] Both Muhammad Ammar and Ayaan Ahmed are registered in the correct Brightspace
  team. The guideline says an unregistered member receives zero for the project.
- [ ] Instructor approval for the programming project was obtained. The proposal
  requests approval; the uploaded files do not prove that approval was received.
- [ ] Report is written by the team in its own words. The guideline forbids an
  AI-generated report.
- [ ] Report has 10–25 pages, font 14, one column and single spacing.
- [ ] Report covers introduction, design, implementation and performance, with
  sources and meaningful test evidence. Deadline: December 9.
- [ ] A PowerPoint supports the 12-minute week-12 presentation and live demo.
- [ ] Required files are submitted to Brightspace; a GitHub link alone is not enough.

## Code and evidence

| Area | Current evidence | Final action |
| --- | --- | --- |
| Accounts and hashing — Ammar | Registration/login/logout and scrypt verified; automated checks pass in review | Run the updated suite on the Mac |
| Sharing — Ammar | Grant/revoke, owner-only management, denied direct URLs and scoped permissions covered | Capture clear demo evidence |
| AES-GCM — Ayaan | Recovery, random nonce, tampering, AAD and wrong-key checks covered | Explain the design and keep the original key private |
| Upload/download — Ayaan and together | Encrypted storage, size limits, integrity, rollback and owner/recipient downloads covered | Run the updated browser demo |
| Database and activity logs — together | Four tables, foreign keys and upload/download/account events | Include schema and selected safe log evidence |
| Security regression suite — together | 33 checks passed in the review environment | Run `python test_security.py --output-dir test_results` on the Mac |
| Crypto performance — Ayaan | Original five-size Mac CSV included | Explain methodology and units |
| HTTP performance — Ayaan | Encrypted/control benchmark implemented and verified in review | Run on Mac with `--repeats 10`; retain both CSVs |
| Integration and handoff — together | Code and setup reviewed | Merge final branch into `main` and verify the merged checkout |
| Report and presentation — both | Planning guides provided | Write your report, build slides and rehearse |

## Before packaging

- [ ] Security suite prints 33 tests and `OK` on the Mac.
- [ ] All HTTP benchmark downloads match the original bytes.
- [ ] The recipient's old download URL fails after access is removed.
- [ ] The owner still downloads successfully after revocation.
- [ ] `git status` and staged diff have been reviewed; no private runtime data is staged.
- [ ] Final code, tests, safe CSVs and Mac test summary are committed and pushed.
- [ ] Final pull request is merged into `main`, which now contains the full app.
- [ ] Report numbers agree with saved Mac CSVs; review-host timings are not presented
  as Mac measurements.

Run `python package_submission.py` from the final checkout. It includes only known
source files, documentation and safe test/benchmark outputs. It excludes `.env`,
keys, uploads, databases, virtual environments and Git history.

Extract that source ZIP into a new temporary folder and follow the README setup
instructions there. A fresh reviewer should be able to create new local settings,
register new accounts and use the app without your private data. Do not copy your
real key or database into the submission to make the fresh setup work.

Submit the source ZIP, your own final report, the PowerPoint and any separately
required evidence. Keep a private backup of the original key/database/uploads
outside the submission. Check the actual Brightspace upload and receipt together.
