"""Build a source-only ZIP using an explicit allowlist; exclude private data."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent
SOURCE_FILES = (
    ".gitignore",
    ".github/workflows/tests.yml",
    "test_project_tools.py",
    "GITHUB_README.md",
    "WINDOWS_SETUP.md",
    "PROJECT_CHECKS.md",
    "test_results/github_ready_tests.txt",
    "test_results/github_ready_browser.txt",
    "test_results/github_ready_summary.json",
    ".env.example",
    "app.py",
    "file_safety.py",
    "request_limits.py",
    "migrate_files.py",
    "test_upgrades.py",
    "UPGRADE_GUIDE.md",
    "test_results/upgrade_test_output.txt",
    "test_results/upgrade_verification.json",
    "benchmark_results/per_file_keys.csv",
    "templates/download.html",
    "templates/delete.html",
    "templates/activity.html",
    "templates/error.html",
    "auth.py",
    "forms.py",
    "user_session.py",
    "database.py",
    "init_db.py",
    "access_control.py",
    "file_routes.py",
    "file_crypto.py",
    "init_key.py",
    "setup_project.py",
    "requirements.txt",
    "test_security.py",
    "test_support.py",
    "test_tampering.py",
    "benchmark_crypto.py",
    "benchmark_http.py",
    "package_submission.py",
    "README.md",
    "EVIDENCE_GUIDE.md",
    "requirements-tested.txt",
    "test_results/final_browser_checks.txt",
    "test_results/final_additional_checks.txt",
    "test_results/final_setup_checks.py",
    "START_HERE.md",
    "SUBMISSION_CHECKLIST.md",
    "static/style.css",
    "templates/base.html",
    "templates/_forms.html",
    "templates/dashboard.html",
    "templates/files.html",
    "templates/login.html",
    "templates/register.html",
    "templates/sharing.html",
    "templates/upload.html",
)


def build_package(output, root=ROOT):
    root = Path(root).resolve()
    output = Path(output).resolve()
    paths = [root / name for name in SOURCE_FILES]
    missing = [str(path.relative_to(root)) for path in paths if not path.is_file()]
    if missing:
        raise RuntimeError("Required source files are missing: " + ", ".join(missing))
    for pattern in ("crypto_*.csv", "http_*_summary.csv", "http_*_trials.csv"):
        paths.extend(sorted((root / "benchmark_results").glob(pattern)))
    summary = root / "test_results" / "security_test_summary.json"
    if summary.is_file():
        paths.append(summary)
    for path in paths:
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise RuntimeError(
                "Refusing to package a link or external file: " + path.name
            )
    if output in [path.resolve() for path in paths]:
        raise RuntimeError("The output ZIP must not replace a source file.")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation avoids silently replacing a previous submission.
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for path in paths:
            archive.write(path, path.relative_to(root).as_posix())
    return len(paths)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=ROOT.parent / "secure-file-sharing-source.zip"
    )
    args = parser.parse_args()
    count = build_package(args.output)
    print(f"Packaged {count} files:", args.output.resolve())
    print("Private settings, keys, databases and uploaded files are excluded.")
    print("Source package ready. Follow the current assignment instructions for report submission.")


if __name__ == "__main__":
    main()
