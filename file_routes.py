import os
import sqlite3
from io import BytesIO
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    send_file,
    url_for,
    request,
)
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from access_control import (
    get_accessible_file,
    get_owned_file,
    list_accessible_files,
    valid_id,
)
from database import get_db
from file_crypto import (NONCE_SIZE, TAG_SIZE, decrypt_bytes, encrypt_bytes,
                         encrypt_file_bytes, decrypt_file_bytes, file_key_path)
from file_safety import inspect_upload
from request_limits import rate_limit
from forms import MAX_FILE_BYTES, ShareForm, UploadForm
from user_session import login_manager

files = Blueprint("files", __name__)


@files.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    form = UploadForm()

    if form.validate_on_submit():
        rate_limit('upload', current_user.id, 30, 600)
        uploaded = form.file.data
        original_filename = secure_filename(uploaded.filename)

        if not original_filename:
            form.file.errors.append("Please choose a file with a valid name.")
            return render_template("upload.html", form=form)

        stored_filename = uuid4().hex + ".bin"
        folder = Path(current_app.config["UPLOAD_FOLDER"])
        stored_path = folder / stored_filename
        database = get_db()
        file_created = False
        key_created = False

        try:
            folder.mkdir(mode=0o700, exist_ok=True)
            folder.chmod(0o700)

            uploaded.stream.seek(0)
            content = uploaded.read()
            scan_status, scan_detail = inspect_upload(content, original_filename, current_app.config['CLAMSCAN'])
            if scan_status == 'blocked' or (scan_status != 'clean' and current_app.config['REQUIRE_ANTIVIRUS']):
                with database:
                    database.execute("INSERT INTO activity_logs (user_id,action,result) VALUES (?, 'upload_blocked', 'denied')", (current_user.id,))
                form.file.errors.append(scan_detail if scan_status == 'blocked' else 'Upload blocked: antivirus scanning must complete first.')
                return render_template('upload.html', form=form), 400
            database.execute('BEGIN IMMEDIATE')
            used = database.execute('SELECT COALESCE(SUM(file_size),0) FROM files WHERE owner_id=?', (current_user.id,)).fetchone()[0]
            if used + len(content) > current_app.config['USER_STORAGE_LIMIT']:
                database.rollback()
                form.file.errors.append('Your storage is full (50 MiB limit). Delete a file first.')
                return render_template('upload.html', form=form), 413
            encrypted = encrypt_file_bytes(
                content, stored_filename, current_app.config["ENCRYPTION_KEY_FILE"]
            )

            key_created = True

            descriptor = os.open(
                stored_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
            file_created = True

            with os.fdopen(descriptor, "wb") as destination:
                destination.write(encrypted)

            with database:
                cursor = database.execute(
                    "INSERT INTO files "
                    "(owner_id, original_filename, stored_filename, file_size, crypto_version, scan_status, scan_detail) "
                    "VALUES (?, ?, ?, ?, 2, ?, ?)",
                    (current_user.id, original_filename, stored_filename, len(content), scan_status, scan_detail),
                )
                database.execute(
                    "INSERT INTO activity_logs (user_id, file_id, action, result) "
                    "VALUES (?, ?, ?, ?)",
                    (current_user.id, cursor.lastrowid, "upload", "success"),
                )
        except (OSError, RuntimeError, sqlite3.DatabaseError):
            database.rollback()
            if file_created:
                try:
                    stored_path.unlink(missing_ok=True)
                except OSError:
                    current_app.logger.exception(
                        "Could not remove an incomplete upload."
                    )

            if key_created:
                try:
                    file_key_path(stored_filename, current_app.config['ENCRYPTION_KEY_FILE']).unlink(missing_ok=True)
                except OSError:
                    current_app.logger.exception('Could not clean up unused file key.')
            current_app.logger.exception("Upload failed.")
            form.file.errors.append("Upload failed. Please try again.")
            return render_template("upload.html", form=form), 500

        flash("File uploaded successfully.")
        return redirect(url_for("files.upload"))

    return render_template("upload.html", form=form)


@files.after_request
def prevent_upload_page_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@files.route("/files/<int:file_id>/sharing", methods=["GET", "POST"])
@login_required
def manage_sharing(file_id):
    file = get_owned_file(file_id, current_user.id)
    if file is None:
        abort(404)

    database = get_db()
    form = ShareForm()

    if form.validate_on_submit():
        if file['reported'] or file['scan_status'] == 'blocked':
            abort(409, description='This file is blocked. Delete it and upload a trusted replacement.')
        recipient = database.execute(
            "SELECT id, username FROM users WHERE username = ?",
            (form.username.data,),
        ).fetchone()

        if recipient is None:
            form.username.errors.append("No account found with that username.")
        elif recipient["id"] == current_user.id:
            form.username.errors.append("You already have access as the owner.")
        else:
            with database:
                cursor = database.execute(
                    "INSERT INTO permissions (file_id, user_id) VALUES (?, ?) "
                    "ON CONFLICT(file_id, user_id) DO NOTHING",
                    (file_id, recipient["id"]),
                )
                added = cursor.rowcount > 0

                if added:
                    database.execute(
                        "INSERT INTO activity_logs (user_id, file_id, action, result) "
                        "VALUES (?, ?, ?, ?)",
                        (current_user.id, file_id, "give_access", "success"),
                    )

            if added:
                flash("Access given to " + recipient["username"] + ".")
            else:
                flash("This user already has access.")

            return redirect(url_for("files.manage_sharing", file_id=file_id))

    recipients = database.execute(
        "SELECT u.id, u.username FROM permissions AS p "
        "JOIN users AS u ON u.id = p.user_id "
        "WHERE p.file_id = ? ORDER BY u.username",
        (file_id,),
    ).fetchall()

    return render_template("sharing.html", file=file, form=form, recipients=recipients)


@files.route("/files/<int:file_id>/sharing/<int:user_id>/remove", methods=["POST"])
@login_required
def remove_access(file_id, user_id):
    if not valid_id(user_id) or get_owned_file(file_id, current_user.id) is None:
        abort(404)

    database = get_db()

    with database:
        cursor = database.execute(
            "DELETE FROM permissions WHERE file_id = ? AND user_id = ?",
            (file_id, user_id),
        )
        removed = cursor.rowcount > 0

        if removed:
            database.execute(
                "INSERT INTO activity_logs (user_id, file_id, action, result) "
                "VALUES (?, ?, ?, ?)",
                (current_user.id, file_id, "remove_access", "success"),
            )

    flash("Access removed." if removed else "No matching permission was found.")
    return redirect(url_for("files.manage_sharing", file_id=file_id))


@files.route("/files")
@login_required
def list_files():
    return render_template(
        "files.html", file_rows=list_accessible_files(current_user.id)
    )


def record_download(file_id, user_id, result):
    database = get_db()
    known_file = None

    if valid_id(file_id):
        known_file = database.execute(
            "SELECT id FROM files WHERE id = ?", (file_id,)
        ).fetchone()

    with database:
        database.execute(
            "INSERT INTO activity_logs (user_id, file_id, action, result) "
            "VALUES (?, ?, ?, ?)",
            (user_id, known_file["id"] if known_file else None, "download", result),
        )


@files.route("/files/<int:file_id>/download", methods=["GET", "POST"])
def download_file(file_id):
    if not current_user.is_authenticated:
        record_download(file_id, None, "denied")
        return login_manager.unauthorized()

    file = None
    if valid_id(file_id):
        file = get_accessible_file(file_id, current_user.id)

    if file is None:
        record_download(file_id, current_user.id, "denied")
        abort(404)

    if file['reported'] or file['scan_status'] == 'blocked':
        record_download(file_id, current_user.id, 'denied')
        abort(409, description='This file was blocked or reported as suspicious. Downloads are paused.')
    if current_app.config['REQUIRE_ANTIVIRUS'] and file['scan_status'] != 'clean':
        abort(409, description='This file needs a completed antivirus scan before downloading.')
    if file['crypto_version'] != 2:
        abort(409, description='This older file needs upgrading. Run python setup_project.py first.')
    if request.method in ('GET', 'HEAD') and current_app.config.get('DOWNLOAD_CONFIRMATION', True):
        return render_template('download.html', file=file)

    try:
        folder = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
        path = (folder / file["stored_filename"]).resolve()

        if path.parent != folder:
            raise ValueError("Invalid storage path.")

        if not 0 <= file["file_size"] <= MAX_FILE_BYTES:
            raise ValueError("Invalid file size record.")

        expected_size = file["file_size"] + NONCE_SIZE + TAG_SIZE

        with path.open("rb") as source:
            encrypted = source.read(expected_size + 1)

        if len(encrypted) != expected_size:
            raise ValueError("Encrypted file size does not match.")

        content = decrypt_file_bytes(
            encrypted,
            file["stored_filename"],
            current_app.config["ENCRYPTION_KEY_FILE"],
        )

        if len(content) != file["file_size"]:
            raise ValueError("Decrypted file size does not match.")

        response = send_file(
            BytesIO(content),
            as_attachment=True,
            download_name=file["original_filename"],
            mimetype="application/octet-stream",
            conditional=False,
            etag=False,
            max_age=0,
        )
    except (InvalidTag, ValueError):
        record_download(file_id, current_user.id, "failed")
        abort(409, description="File verification failed.")
    except (OSError, RuntimeError):
        current_app.logger.exception("Download failed.")
        record_download(file_id, current_user.id, "failed")
        abort(503, description="File is temporarily unavailable.")

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    record_download(file_id, current_user.id, "success")
    return response


@files.route('/files/<int:file_id>/report', methods=['POST'])
@login_required
def report_file(file_id):
    if get_accessible_file(file_id, current_user.id) is None:
        abort(404)
    db=get_db()
    with db:
        db.execute('UPDATE files SET reported=1 WHERE id=?', (file_id,))
        db.execute("INSERT INTO activity_logs (user_id,file_id,action,result) VALUES (?,?,'report','success')", (current_user.id,file_id))
    flash('File reported. Downloads and new sharing are now blocked for everyone, including the owner.')
    return redirect(url_for('files.list_files'))


@files.route('/files/<int:file_id>/delete', methods=['GET','POST'])
@login_required
def delete_file(file_id):
    file=get_owned_file(file_id,current_user.id)
    if file is None:
        abort(404)
    if request.method=='GET':
        return render_template('delete.html',file=file)
    folder=Path(current_app.config['UPLOAD_FOLDER']).resolve()
    path=(folder/file['stored_filename']).resolve()
    if path.parent!=folder:
        abort(409,description='Invalid storage path.')
    key=file_key_path(file['stored_filename'],current_app.config['ENCRYPTION_KEY_FILE'])
    db=get_db()
    with db:
        db.execute('DELETE FROM files WHERE id=?',(file_id,))
        db.execute("INSERT INTO activity_logs (user_id,action,result) VALUES (?,'delete','success')",(current_user.id,))
    try:
        path.unlink(missing_ok=True);key.unlink(missing_ok=True)
    except OSError:
        current_app.logger.exception('File record deleted, but private disk cleanup needs attention.')
        flash('Access removed, but disk cleanup failed. Ask the person running the app to check storage.')
    else:
        flash('File deleted. Sharing permissions and its file key were removed.')
    return redirect(url_for('files.list_files'))


@files.route('/activity')
@login_required
def activity():
    rows=get_db().execute('SELECT action,result,created_at FROM activity_logs WHERE user_id=? ORDER BY id DESC LIMIT 100', (current_user.id,)).fetchall()
    return render_template('activity.html',rows=rows)
