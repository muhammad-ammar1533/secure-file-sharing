"""Upgrade legacy ciphertext without overwriting the old bytes before commit.
Stop Flask first. Back up instance/, uploads/, keys/ and .env together before use.
"""
import sqlite3
import os
from pathlib import Path
from uuid import uuid4
from file_crypto import decrypt_bytes, encrypt_file_bytes, file_key_path, load_key
from file_safety import inspect_upload
from init_db import initialize_database


def migrate(root=None, scanner='clamscan'):
    root=Path(root or Path(__file__).resolve().parent)
    initialize_database(root/'instance/app.sqlite3')
    db=sqlite3.connect(root/'instance/app.sqlite3');db.row_factory=sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    folder=(root/'uploads').resolve();legacy_key=root/'keys/aes_key.bin'
    count=0
    try:
        for row in db.execute('SELECT * FROM files ORDER BY id').fetchall():
            if row['crypto_version']==2:
                # Missing existing keys must never be replaced with new ones.
                load_key(file_key_path(row['stored_filename'],legacy_key))
                continue
            if row['crypto_version']!=1:
                raise RuntimeError('Unknown encryption format. Migration stopped.')
            old=(folder/row['stored_filename']).resolve()
            if old.parent!=folder or not 0<=row['file_size']<=10*1024*1024:
                raise RuntimeError('Invalid legacy file record. Migration stopped.')
            encrypted=old.read_bytes()
            if len(encrypted)!=row['file_size']+28:
                raise RuntimeError('Legacy file length failed verification.')
            content=decrypt_bytes(encrypted,row['stored_filename'],legacy_key)
            status,detail=inspect_upload(content,row['original_filename'],scanner)
            name=uuid4().hex+'.bin';new=folder/name;made_key=False;made_file=False
            try:
                fresh=encrypt_file_bytes(content,name,legacy_key);made_key=True
                with new.open('xb') as stream:
                    made_file=True;new.chmod(0o600);stream.write(fresh);stream.flush();os.fsync(stream.fileno())
                # Verify new bytes and key before changing the database reference.
                from file_crypto import decrypt_file_bytes
                if decrypt_file_bytes(new.read_bytes(),name,legacy_key)!=content:
                    raise RuntimeError('New file verification failed.')
                with db:
                    db.execute('UPDATE files SET stored_filename=?,crypto_version=2,scan_status=?,scan_detail=? WHERE id=?',
                               (name,status,detail,row['id']))
            except BaseException:
                if made_file:new.unlink(missing_ok=True)
                if made_key:file_key_path(name,legacy_key).unlink(missing_ok=True)
                raise
            # Database now points to the verified replacement. On a process crash
            # before commit the old file remains; after commit any old copy is an orphan.
            old.unlink()
            count+=1
    finally:
        db.close()
    return count

if __name__=='__main__':
    print('Files upgraded:',migrate())
