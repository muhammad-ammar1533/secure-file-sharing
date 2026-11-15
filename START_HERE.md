# Finish on your Mac

This package contains the reviewed code, automated tests and a new HTTP benchmark.
Your accounts, uploaded files, encryption key and local settings stay on your Mac.

## 1. Install this update

Stop Flask with **Control+C**. Save the ZIP in Downloads with the name
`Secure_File_Sharing_Update.zip`. Copy only the commands below into Terminal.

```bash
cd ~/Documents/secure-file-sharing
source .venv/bin/activate
ditto -x -k ~/Downloads/Secure_File_Sharing_Update.zip .
python -m pip install -r requirements.txt
python setup_project.py
```

Setup keeps the existing database, `.env` and encryption key. If a key is missing
while stored files exist, setup stops so you can restore the original key.
Never delete or replace your existing `keys/aes_key.bin` to solve a download error.

## 2. Run the checks

```bash
python test_security.py --output-dir test_results
python benchmark_http.py
```

Expect `Ran 33 tests` followed by `OK`. The benchmark prints five result lines and
saves two CSV files under `benchmark_results`. All downloads must show `match=True`.
It compares encrypted storage with a temporary plaintext control. Small negative
time differences can happen because of measurement noise.

These checks create their own temporary accounts, database, files and keys. The
plaintext control exists only inside the benchmark process and is deleted with
its temporary files. Normal application storage stays encrypted.

## 3. Check the browser

```bash
python -m flask --app app run --port 5001
```

Open <http://127.0.0.1:5001>. Log in, upload a harmless sample file, download it,
share it with `partneruser`, and check the shared download. Remove access and
confirm the partner's old download URL gives 404. Use a private browser window
for the partner account to keep both accounts open.

## 4. Finish the hand-in

Follow `SUBMISSION_CHECKLIST.md`. `REPORT_PROMPTS.md` helps you plan your own
writing; `PRESENTATION_PLAN.md` gives you a 12-minute demo plan. The submitted
report still needs to be written by you and Ayaan, as required by the guideline.

After the Mac checks pass, stop Flask and save the update to your branch:

```bash
git status
git add app.py auth.py forms.py database.py user_session.py access_control.py file_routes.py file_crypto.py init_db.py init_key.py setup_project.py .env.example test_security.py test_support.py benchmark_http.py package_submission.py README.md START_HERE.md REVIEW_NOTES.md REPORT_PROMPTS.md PRESENTATION_PLAN.md SUBMISSION_CHECKLIST.md test_tampering.py benchmark_crypto.py benchmark_results/ test_results/
git diff --cached --stat
git commit -m "Finish security checks setup and HTTP benchmarks"
git push origin file-security
```

Open a pull request from `file-security` into `main`, review it together and merge
it. This branch already includes the accounts work, so one final pull request can
bring both parts into `main`. Do not leave `main` as the old starter page.

After GitHub shows the pull request as merged:

```bash
git switch main
git pull --ff-only
python package_submission.py
```

The source ZIP is saved one folder above the project. Submit your own final
report and PowerPoint too. Do not submit this update ZIP as your complete project.
