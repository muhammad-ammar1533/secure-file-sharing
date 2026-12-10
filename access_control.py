from database import get_db

MAX_DATABASE_ID = 9223372036854775807


def valid_id(value):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 < value <= MAX_DATABASE_ID
    )


def get_owned_file(file_id, user_id):
    if not valid_id(file_id) or not valid_id(user_id):
        return None
    return (
        get_db()
        .execute(
            "SELECT * FROM files WHERE id = ? AND owner_id = ?",
            (file_id, user_id),
        )
        .fetchone()
    )


def get_accessible_file(file_id, user_id):
    if not valid_id(file_id) or not valid_id(user_id):
        return None
    return (
        get_db()
        .execute(
            "SELECT f.* FROM files AS f "
            "WHERE f.id = ? AND ("
            "f.owner_id = ? OR EXISTS ("
            "SELECT 1 FROM permissions AS p "
            "WHERE p.file_id = f.id AND p.user_id = ?"
            "))",
            (file_id, user_id, user_id),
        )
        .fetchone()
    )


def list_accessible_files(user_id):
    if not valid_id(user_id):
        return []
    return (
        get_db()
        .execute(
            "SELECT f.id, f.owner_id, f.original_filename, f.file_size, f.crypto_version, f.scan_status, f.scan_detail, f.reported, "
            "f.uploaded_at, u.username AS owner_username "
            "FROM files AS f JOIN users AS u ON u.id = f.owner_id "
            "WHERE f.owner_id = ? OR EXISTS ("
            "SELECT 1 FROM permissions AS p "
            "WHERE p.file_id = f.id AND p.user_id = ?"
            ") ORDER BY f.uploaded_at DESC, f.id DESC",
            (user_id, user_id),
        )
        .fetchall()
    )
