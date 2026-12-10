import secrets
import sqlite3

from flask import Blueprint, flash, redirect, render_template, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from request_limits import rate_limit
from flask import request
from database import get_db
from forms import LoginForm, RegistrationForm
from user_session import User

auth = Blueprint("auth", __name__)


@auth.route("/register", methods=["GET", "POST"])
def register():
    form = RegistrationForm()

    if form.validate_on_submit():
        rate_limit('register', request.remote_addr, 10, 3600)
        database = get_db()

        try:
            with database:
                cursor = database.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (
                        form.username.data,
                        generate_password_hash(form.password.data, method="scrypt"),
                    ),
                )
                database.execute(
                    "INSERT INTO activity_logs (user_id, action, result) "
                    "VALUES (?, ?, ?)",
                    (cursor.lastrowid, "register", "success"),
                )
        except sqlite3.IntegrityError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_UNIQUE:
                raise
            form.username.errors.append("That username is already taken.")
        else:
            flash("Account created successfully.")
            return redirect(url_for("auth.register"))

    return render_template("register.html", form=form)


DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32), method="scrypt")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))

    form = LoginForm()
    error = None

    if form.validate_on_submit():
        rate_limit('login-ip', request.remote_addr, 30, 600)
        rate_limit('login-account', form.username.data.casefold(), 10, 600)
        database = get_db()
        row = database.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (form.username.data,),
        ).fetchone()

        stored_hash = row["password_hash"] if row is not None else DUMMY_PASSWORD_HASH
        password_matches = check_password_hash(stored_hash, form.password.data)
        accepted = row is not None and password_matches

        with database:
            database.execute(
                "INSERT INTO activity_logs (user_id, action, result) VALUES (?, ?, ?)",
                (
                    row["id"] if accepted else None,
                    "login",
                    "success" if accepted else "failed",
                ),
            )

        if accepted:
            session.clear()
            login_user(User(row), remember=False)
            session.permanent = True
            flash("You are logged in.")
            return redirect(url_for("auth.dashboard"))

        error = "Incorrect username or password."

    return render_template("login.html", form=form, error=error)


@auth.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@auth.route("/logout", methods=["POST"])
@login_required
def logout():
    database = get_db()

    with database:
        database.execute(
            "INSERT INTO activity_logs (user_id, action, result) VALUES (?, ?, ?)",
            (current_user.id, "logout", "success"),
        )

    logout_user()
    session.clear()
    flash("You are logged out.")
    return redirect(url_for("auth.login"))


@auth.after_request
def prevent_account_page_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response
