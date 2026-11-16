import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, redirect, url_for
from flask_login import current_user
from flask_wtf.csrf import CSRFProtect

from auth import auth
from database import init_app
from file_routes import files
from forms import MAX_FILE_BYTES
from user_session import login_manager

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")


def create_app(test_config=None):
    application = Flask(__name__)
    application.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=None,
        UPLOAD_FOLDER=ROOT / "uploads",
        ENCRYPTION_KEY_FILE=ROOT / "keys" / "aes_key.bin",
        MAX_CONTENT_LENGTH=MAX_FILE_BYTES + 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
        SESSION_REFRESH_EACH_REQUEST=False,
    )
    if test_config:
        application.config.update(test_config)

    secret = application.config["SECRET_KEY"]
    if not isinstance(secret, (str, bytes)) or len(secret) < 32:
        raise RuntimeError(
            "Set a random SECRET_KEY first. Run: python setup_project.py"
        )

    CSRFProtect(application)
    init_app(application)
    login_manager.init_app(application)
    application.register_blueprint(auth)
    application.register_blueprint(files)

    @application.route("/")
    def home():
        endpoint = "auth.dashboard" if current_user.is_authenticated else "auth.login"
        return redirect(url_for(endpoint))

    @application.errorhandler(413)
    def file_too_large(error):
        return "<h1>File too large</h1><p>Choose a file no larger than 10 MB.</p>", 413

    @application.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    return application


# Keeps the existing Flask command and earlier helper scripts compatible.
app = create_app()
