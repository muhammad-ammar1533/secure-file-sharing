from flask_login import LoginManager, UserMixin

from database import get_db
from access_control import valid_id

login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Please log in to access this page."


class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]


@login_manager.user_loader
def load_user(user_id):
    try:
        numeric_id = int(user_id)
    except (TypeError, ValueError):
        return None

    if not valid_id(numeric_id):
        return None

    row = (
        get_db()
        .execute(
            "SELECT id, username FROM users WHERE id = ?",
            (numeric_id,),
        )
        .fetchone()
    )

    return User(row) if row is not None else None
