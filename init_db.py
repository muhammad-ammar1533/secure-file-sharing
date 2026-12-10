import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_size INTEGER NOT NULL CHECK (file_size >= 0),
    uploaded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS permissions (
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    shared_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (file_id, user_id)
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    file_id INTEGER REFERENCES files(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('success', 'denied', 'failed')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS files_by_owner ON files(owner_id);
CREATE INDEX IF NOT EXISTS logs_by_file ON activity_logs(file_id, action, result);
"""


def initialize_database(database_path):
    database_path = Path(database_path)
    database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    database_path.parent.chmod(0o700)

    with closing(sqlite3.connect(database_path)) as database:
        database.execute("PRAGMA foreign_keys = ON")
        database.executescript(SCHEMA)
        columns = {row[1] for row in database.execute('PRAGMA table_info(files)')}
        for name, definition in (
            ('crypto_version', 'INTEGER NOT NULL DEFAULT 1'),
            ('scan_status', "TEXT NOT NULL DEFAULT 'unscanned'"),
            ('scan_detail', "TEXT NOT NULL DEFAULT 'Existing file: no antivirus scan recorded.'"),
            ('reported', 'INTEGER NOT NULL DEFAULT 0'),
        ):
            if name not in columns:
                database.execute(f'ALTER TABLE files ADD COLUMN {name} {definition}')
        database.execute('CREATE TABLE IF NOT EXISTS rate_events (bucket TEXT NOT NULL, created_at REAL NOT NULL)')
        database.execute('CREATE INDEX IF NOT EXISTS rate_events_lookup ON rate_events(bucket, created_at)')
        database.commit()

        tables = database.execute(
            "SELECT name FROM sqlite_master " "WHERE type = 'table' ORDER BY name"
        ).fetchall()

    database_path.chmod(0o600)
    return [row[0] for row in tables]


def main():
    project_folder = Path(__file__).resolve().parent
    database_path = project_folder / "instance" / "app.sqlite3"
    tables = initialize_database(database_path)

    print("Database ready:", database_path)
    print("Tables:", ", ".join(tables))


if __name__ == "__main__":
    main()
