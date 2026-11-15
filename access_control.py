from database import get_db


def get_owned_file(file_id, user_id):
    return get_db().execute(
        "SELECT * FROM files WHERE id = ? AND owner_id = ?",
        (file_id, user_id),
    ).fetchone()


def get_accessible_file(file_id, user_id):
    return get_db().execute(
        "SELECT f.* FROM files AS f "
        "WHERE f.id = ? AND ("
        "f.owner_id = ? OR EXISTS ("
        "SELECT 1 FROM permissions AS p "
        "WHERE p.file_id = f.id AND p.user_id = ?"
        "))",
        (file_id, user_id, user_id),
    ).fetchone()


def list_accessible_files(user_id):
    return get_db().execute(
        "SELECT f.id, f.owner_id, f.original_filename, f.file_size, "
        "f.uploaded_at, u.username AS owner_username "
        "FROM files AS f JOIN users AS u ON u.id = f.owner_id "
        "WHERE f.owner_id = ? OR EXISTS ("
        "SELECT 1 FROM permissions AS p "
        "WHERE p.file_id = f.id AND p.user_id = ?"
        ") ORDER BY f.uploaded_at DESC, f.id DESC",
        (user_id, user_id),
    ).fetchall()
