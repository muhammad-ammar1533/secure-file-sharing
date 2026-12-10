"""Focused final checks, separate from the 51 project regression tests."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import setup_project
from test_support import isolated_app, client_token, TEST_PASSWORD
from file_crypto import encrypt_file_bytes, decrypt_file_bytes, file_key_path
from database import get_db

class FinalChecks(unittest.TestCase):
    def test_fresh_setup_is_repeatable_and_preserves_private_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            with patch.object(setup_project,'__file__',str(root/'setup_project.py')), contextlib.redirect_stdout(io.StringIO()):
                setup_project.main()
                before={n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in ['.env','keys/aes_key.bin']}
                setup_project.main()
            self.assertEqual(before,{n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in before})
            with contextlib.closing(sqlite3.connect(root/'instance/app.sqlite3')) as db:
                self.assertEqual(len(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()),5)

    def test_setup_uses_configured_scanner_for_legacy_conversion(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'.env').write_text('SECRET_KEY='+'a'*64+'\nCLAMSCAN=/custom/scanner\n')
            clean_environment = {k: v for k, v in os.environ.items() if k not in {'SECRET_KEY', 'CLAMSCAN'}}
            with patch.dict(os.environ,clean_environment,clear=True), patch.object(setup_project,'__file__',str(root/'setup_project.py')), patch.object(setup_project,'migrate',return_value=0) as migration, contextlib.redirect_stdout(io.StringIO()):
                setup_project.main()
                migration.assert_called_once_with(root,scanner='/custom/scanner')

    def make_file(self,app):
        client=app.test_client()
        client.post('/register',data={'csrf_token':client_token(client,'/register'),'username':'auditowner','password':TEST_PASSWORD,'confirm_password':TEST_PASSWORD})
        client.post('/login',data={'csrf_token':client_token(client,'/login'),'username':'auditowner','password':TEST_PASSWORD})
        client.post('/upload',data={'csrf_token':client_token(client,'/upload'),'file':(io.BytesIO(b'audit content'),'audit.txt')})
        with app.app_context():row=dict(get_db().execute('SELECT * FROM files').fetchone())
        return client,row

    def test_strict_mode_blocks_already_unscanned_download(self):
        with isolated_app() as (app,root):
            client,row=self.make_file(app)
            app.config.update(REQUIRE_ANTIVIRUS=True, DOWNLOAD_CONFIRMATION=True)
            self.assertEqual(client.get(f"/files/{row['id']}/download").status_code,409)

    def test_recipient_cannot_delete_shared_file(self):
        with isolated_app() as (app,root):
            owner,row=self.make_file(app)
            recipient=app.test_client()
            recipient.post('/register',data={'csrf_token':client_token(recipient,'/register'),'username':'auditrecipient','password':TEST_PASSWORD,'confirm_password':TEST_PASSWORD})
            recipient.post('/login',data={'csrf_token':client_token(recipient,'/login'),'username':'auditrecipient','password':TEST_PASSWORD})
            path=f"/files/{row['id']}/sharing"
            owner.post(path,data={'csrf_token':client_token(owner,path),'username':'auditrecipient'})
            self.assertEqual(recipient.post(f"/files/{row['id']}/delete",data={'csrf_token':client_token(recipient)}).status_code,404)
            with app.app_context():self.assertIsNotNone(get_db().execute('SELECT id FROM files').fetchone())

    def test_owner_confirmed_download_matches_original(self):
        with isolated_app() as (app,root):
            client,row=self.make_file(app)
            app.config['DOWNLOAD_CONFIRMATION']=True
            path=f"/files/{row['id']}/download"
            response=client.post(path,data={'csrf_token':client_token(client,path)})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.data,b'audit content')

if __name__=='__main__':unittest.main(verbosity=2)
