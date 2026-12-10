"""Small SQLite-backed limits, shared by Flask workers and kept across restarts."""
import hashlib
import hmac
import time
from flask import abort, current_app, request
from database import get_db


def rate_limit(scope, identity, limit, seconds):
    if not current_app.config.get('RATE_LIMITS', True):
        return
    secret=current_app.secret_key
    secret=secret.encode() if isinstance(secret,str) else secret
    digest=hmac.new(secret, str(identity).encode(), hashlib.sha256).hexdigest()
    bucket=scope+':'+digest
    db=get_db();now=time.time()
    # Serialize the count and insert so concurrent requests cannot all pass.
    db.execute('BEGIN IMMEDIATE')
    try:
        db.execute('DELETE FROM rate_events WHERE created_at < ?', (now-3600,))
        count=db.execute('SELECT COUNT(*) FROM rate_events WHERE bucket=? AND created_at>?',
                         (bucket,now-seconds)).fetchone()[0]
        if count>=limit:
            db.rollback()
            abort(429, description='Too many attempts. Please wait before trying again.')
        db.execute('INSERT INTO rate_events VALUES (?,?)',(bucket,now));db.commit()
    except BaseException:
        db.rollback();raise
