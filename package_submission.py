"""Build a source-only ZIP using an explicit allowlist; exclude private data."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent
SOURCE_FILES = (
    ".gitignore",
    ".env.example",
    "app.py",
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
    "START_HERE.md",
    "REVIEW_NOTES.md",
    "REPORT_PROMPTS.md",
    "PRESENTATION_PLAN.md",
    "SUBMISSION_CHECKLIST.md",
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
    print("Submit your own final report and PowerPoint separately.")


if __name__ == "__main__":
    main()
