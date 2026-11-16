import sqlite3
from pathlib import Path

from flask import current_app, g


def get_db():
    if "db" not in g:
        database_path = Path(
            current_app.config.get("DATABASE")
            or Path(current_app.instance_path) / "app.sqlite3"
        )

        if not database_path.is_file():
            raise RuntimeError("Database missing. Run: python init_db.py")

        database = sqlite3.connect(database_path)
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA foreign_keys = ON")
        g.db = database

    return g.db


def close_db(error=None):
    database = g.pop("db", None)

    if database is not None:
        database.close()


def init_app(app):
    app.teardown_appcontext(close_db)
