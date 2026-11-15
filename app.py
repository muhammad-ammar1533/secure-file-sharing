import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask
from flask_wtf.csrf import CSRFProtect

from auth import auth
from database import init_app
from user_session import login_manager

load_dotenv(Path(__file__).resolve().parent / ".env")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=1)
app.config["SESSION_REFRESH_EACH_REQUEST"] = False

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY is missing from your local settings.")

CSRFProtect(app)
init_app(app)
login_manager.init_app(app)
app.register_blueprint(auth)


@app.route("/")
def home():
    return "<h1>Secure File Sharing</h1><p>Flask is working.</p>"


from file_routes import files

app.config["UPLOAD_FOLDER"] = Path(app.root_path) / "uploads"
app.config["MAX_CONTENT_LENGTH"] = 11 * 1024 * 1024
app.register_blueprint(files)


@app.errorhandler(413)
def file_too_large(error):
    return (
        "<h1>File too large</h1><p>Choose a file no larger than 10 MB.</p>",
        413,
    )
