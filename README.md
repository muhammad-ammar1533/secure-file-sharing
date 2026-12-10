# Secure File Sharing

A Network Security project by Muhammad Ammar and Ayaan Ahmed.

Use Python 3.11 or newer. Extract the project and open a terminal in the folder containing `app.py`.

## Windows

Run these commands in PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe setup_project.py
.\.venv\Scripts\python.exe -m flask --app app run --port 5001
```

If `py` is not available, use `python -m venv .venv` for the first command. Check that `python --version` is 3.11 or newer.

## macOS or Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python setup_project.py
python -m flask --app app run --port 5001
```

Open **http://127.0.0.1:5001**. Create an account to use the site. Press **Ctrl+C** in the terminal to stop it.

To run it again, use the same Flask command. On macOS or Linux, activate the environment first with `source .venv/bin/activate`.

## Antivirus setup

The site runs without ClamAV, but files will show **Not antivirus scanned**. Full scans need ClamAV and updated virus definitions.

### Windows

1. Install ClamAV from [the official download page](https://www.clamav.net/downloads).
2. Open PowerShell in the ClamAV installation folder and run:

```powershell
Copy-Item .\conf_examples\freshclam.conf.sample .\freshclam.conf
notepad .\freshclam.conf
```

3. Remove the line that says `Example`, save the file, then run:

```powershell
.\freshclam.exe
.\clamscan.exe --version
```

Wait for the virus definitions to finish downloading. If configuration or database errors appear, follow the [Windows configuration instructions](https://docs.clamav.net/manual/Usage/Configuration.html#windows).

4. Stop the website. Add the scanner's actual path to the project's `.env` file. For example:

```text
CLAMSCAN='C:/Program Files/ClamAV/clamscan.exe'
```

### macOS

With Homebrew installed:

```bash
brew install clamav
```

Create `freshclam.conf` using the installed sample file and remove its `Example` line. Follow the [ClamAV configuration instructions](https://docs.clamav.net/manual/Usage/Configuration.html#unix) for the file location. Then run:

```bash
freshclam
clamscan --version
```

### After installing ClamAV

Restart the website and upload a new harmless file to check the scan result. Keep the virus definitions updated with `freshclam` (`freshclam.exe` on Windows).

To block all unscanned uploads and downloads, add this to `.env` and restart the site:

```text
REQUIRE_ANTIVIRUS=1
```

Enable this only after scanning works. Files uploaded before scanning was available need to be uploaded again. Keep the existing `SECRET_KEY` in `.env`.

## Run the tests

Windows:

```powershell
.\.venv\Scripts\python.exe -m unittest test_security test_upgrades test_project_tools -v
```

macOS or Linux, with the environment activated:

```bash
python -m unittest test_security test_upgrades test_project_tools -v
```

The tests use temporary accounts and files.

## Updating an existing project

Stop the website and back up `.env`, `instance/`, `uploads/` and `keys/` together before replacing source files. Install the requirements and run `setup_project.py` again. Setup keeps existing accounts and converts older encrypted files to separate file keys.

Keep these private files out of GitHub. Do not delete or replace encryption keys: existing files need their matching keys to be opened.
