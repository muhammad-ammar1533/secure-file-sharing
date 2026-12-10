"""Regression tests for the requested security upgrades; all data is temporary."""
import io
import json
import os
import sqlite3
import subprocess
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import test_security as original
from test_support import client_token
from file_crypto import (file_key_path, encrypt_bytes, decrypt_bytes,
                         decrypt_file_bytes)
from file_safety import inspect_upload
from migrate_files import migrate
from cryptography.exceptions import InvalidTag


class UpgradeTests(unittest.TestCase):
    setUpClass=classmethod(original.SecurityTests.setUpClass.__func__)
    setUp=original.SecurityTests.setUp
    rows=original.SecurityTests.rows
    execute=original.SecurityTests.execute
    login=original.SecurityTests.login
    upload=original.SecurityTests.upload
    uploaded=original.SecurityTests.uploaded
    share=original.SecurityTests.share
    remove=original.SecurityTests.remove

    def test_files_have_independent_keys_and_key_substitution_fails(self):
        self.login();a=self.uploaded(name='a.txt');b=self.uploaded(name='b.txt')
        ka=file_key_path(a['stored_filename'],self.app.config['ENCRYPTION_KEY_FILE'])
        kb=file_key_path(b['stored_filename'],self.app.config['ENCRYPTION_KEY_FILE'])
        self.assertNotEqual(ka.read_bytes(),kb.read_bytes())
        kb.write_bytes(ka.read_bytes())
        self.assertEqual(self.client.get(f"/files/{b['id']}/download").status_code,409)
        self.assertEqual(self.client.get(f"/files/{a['id']}/download").status_code,200)

    def test_new_files_do_not_depend_on_shared_legacy_key(self):
        self.login();row=self.uploaded();self.app.config['ENCRYPTION_KEY_FILE'].unlink()
        self.assertEqual(self.client.get(f"/files/{row['id']}/download").status_code,200)
        self.assertIn(b'File uploaded successfully',self.upload().data)

    def test_failed_upload_removes_key_as_well_as_ciphertext(self):
        self.login();self.execute("CREATE TRIGGER reject_upload BEFORE INSERT ON files BEGIN SELECT RAISE(ABORT,'no'); END")
        self.assertEqual(self.upload().status_code,500)
        self.assertEqual(list((self.root/'keys/file_keys').glob('*.key')),[])

    def test_dangerous_extensions_disguised_executable_and_eicar_blocked(self):
        self.login()
        for name,data in [('photo.jpg.exe',b'data'),('safe.txt',b'MZfake'),('test.txt',b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE'),('safe.txt',b'<script>alert(1)</script>'),('page.svg',b'image')]:
            with self.subTest(name=name):self.assertEqual(self.upload(data,name).status_code,400)
        self.assertEqual(self.rows('SELECT * FROM files'),[])
        self.assertEqual(len(self.rows("SELECT * FROM activity_logs WHERE action='upload_blocked'")),5)

    def test_docx_macro_and_archive_checks(self):
        def office(entries):
            b=io.BytesIO()
            with zipfile.ZipFile(b,'w') as z:
                for k,v in entries.items():z.writestr(k,v)
            return b.getvalue()
        regular=office({'[Content_Types].xml':'x','word/document.xml':'x'})
        self.assertEqual(inspect_upload(regular,'demo.docx','no-scanner')[0],'unscanned')
        macro=office({'[Content_Types].xml':'x','word/vbaProject.bin':'x'})
        self.assertEqual(inspect_upload(macro,'demo.docx','no-scanner')[0],'blocked')
        self.assertEqual(inspect_upload(regular,'archive.txt','no-scanner')[0],'blocked')

    def test_scanner_outcomes_and_timeout_are_not_mislabeled_clean(self):
        with patch('file_safety.shutil.which',return_value='/fake/clamscan'):
            for code,status in [(0,'clean'),(1,'blocked'),(2,'unscanned')]:
                with patch('file_safety.subprocess.run',return_value=SimpleNamespace(returncode=code)):
                    self.assertEqual(inspect_upload(b'hello','hello.txt')[0],status)
            with patch('file_safety.subprocess.run',side_effect=subprocess.TimeoutExpired('scan',45)):
                self.assertEqual(inspect_upload(b'hello','hello.txt')[0],'unscanned')

    def test_strict_antivirus_mode_refuses_unscanned_upload(self):
        self.login();self.app.config['REQUIRE_ANTIVIRUS']=True
        self.assertEqual(self.upload().status_code,400)
        self.assertEqual(self.rows('SELECT * FROM files'),[])

    def test_warning_confirmation_and_post_csrf(self):
        self.login();row=self.uploaded();self.app.config['DOWNLOAD_CONFIRMATION']=True
        url=f"/files/{row['id']}/download"
        page=self.client.get(url)
        self.assertIn(b'Not antivirus scanned',page.data)
        self.assertNotIn('Content-Disposition',page.headers)
        # HEAD must describe the warning page without decrypting or logging a download.
        with patch('file_routes.decrypt_file_bytes', side_effect=AssertionError('HEAD must not decrypt')):
            head = self.client.head(url)
        self.assertEqual(head.status_code, 200)
        self.assertNotIn('Content-Disposition', head.headers)
        self.assertEqual(self.rows("SELECT * FROM activity_logs WHERE action='download' AND result='success'"), [])
        self.assertEqual(self.client.post(url).status_code,400)
        response=self.client.post(url,data={'csrf_token':client_token(self.client,url)})
        self.assertEqual(response.data,b'private test contents\x00\xff')

    def test_post_download_rechecks_revoked_permission(self):
        self.login();row=self.uploaded();self.share(row['id']);other=self.app.test_client();self.login('partneruser',other)
        self.app.config['DOWNLOAD_CONFIRMATION']=True;url=f"/files/{row['id']}/download"
        token=client_token(other,url);self.remove(row['id'])
        self.assertEqual(other.post(url,data={'csrf_token':token}).status_code,404)

    def test_report_blocks_owner_recipient_and_further_sharing(self):
        self.login();row=self.uploaded();self.share(row['id']);other=self.app.test_client();self.login('partneruser',other)
        url=f"/files/{row['id']}/report"
        self.assertEqual(other.post(url).status_code,400)
        self.assertEqual(other.post(url,data={'csrf_token':client_token(other)}).status_code,302)
        for client in [self.client,other]:self.assertEqual(client.get(f"/files/{row['id']}/download").status_code,409)
        self.assertEqual(self.share(row['id'],'outsideruser').status_code,409)

    def test_report_and_delete_reject_outsider(self):
        self.login();row=self.uploaded();other=self.app.test_client();self.login('outsideruser',other)
        for action in ['report','delete']:
            self.assertEqual(other.post(f"/files/{row['id']}/{action}",data={'csrf_token':client_token(other)}).status_code,404)

    def test_delete_removes_file_key_permissions_and_preserves_audit(self):
        self.login();row=self.uploaded();self.share(row['id']);url=f"/files/{row['id']}/delete"
        key=file_key_path(row['stored_filename'],self.app.config['ENCRYPTION_KEY_FILE'])
        self.assertEqual(self.client.post(url).status_code,400)
        self.assertEqual(self.client.get(url).status_code,200)
        self.client.post(url,data={'csrf_token':client_token(self.client,url)})
        self.assertFalse(key.exists());self.assertFalse((self.root/'uploads'/row['stored_filename']).exists())
        self.assertEqual(self.rows('SELECT * FROM permissions'),[])
        self.assertTrue(self.rows("SELECT * FROM activity_logs WHERE action='delete'"))

    def test_storage_quota(self):
        self.login();self.app.config['USER_STORAGE_LIMIT']=5
        self.assertEqual(self.upload(b'123456').status_code,413)
        self.assertEqual(self.rows('SELECT * FROM files'),[])

    def test_login_throttle_is_persistent_across_clients(self):
        self.app.config['RATE_LIMITS']=True
        for _ in range(10):self.login(password='incorrect-password')
        self.assertEqual(self.login(client=self.app.test_client()).status_code,429)
        self.execute('DELETE FROM rate_events')
        self.assertEqual(self.login().status_code,200)

    def test_activity_is_private_and_csp_present(self):
        self.login();self.uploaded()
        other=self.app.test_client();self.login('outsideruser',other)
        self.assertNotIn(b'<td>upload</td>',other.get('/activity').data)
        self.assertIn(b'<td>upload</td>',self.client.get('/activity').data)
        self.assertIn("script-src 'none'",self.client.get('/files').headers['Content-Security-Policy'])

    def legacy(self):
        self.login();folder=self.root/'uploads';folder.mkdir(exist_ok=True)
        name='a'*32+'.bin';content=b'old contents'
        (folder/name).write_bytes(encrypt_bytes(content,name,self.app.config['ENCRYPTION_KEY_FILE']))
        self.execute('INSERT INTO files(owner_id,original_filename,stored_filename,file_size) VALUES(1,?,?,?)',('old.txt',name,len(content)))
        row=self.rows('SELECT * FROM files')[0];self.share(row['id']);return row,content

    def test_migration_preserves_bytes_accounts_permissions_and_is_idempotent(self):
        row,content=self.legacy();self.assertEqual(migrate(self.root,'no-scanner'),1)
        new=self.rows('SELECT * FROM files')[0]
        self.assertEqual(new['crypto_version'],2);self.assertEqual(new['owner_id'],1)
        self.assertEqual(len(self.rows('SELECT * FROM permissions')),1)
        self.assertEqual(len(self.rows('SELECT * FROM users')),3)
        self.assertEqual(self.client.get(f"/files/{row['id']}/download").data,content)
        self.assertEqual(migrate(self.root,'no-scanner'),0)

    def test_corrupt_legacy_migration_does_not_overwrite_original(self):
        row,_=self.legacy();path=self.root/'uploads'/row['stored_filename'];old=path.read_bytes()
        path.write_bytes(old[:-1])
        with self.assertRaises(RuntimeError):migrate(self.root,'no-scanner')
        self.assertEqual(path.read_bytes(),old[:-1]);self.assertEqual(self.rows('SELECT * FROM files')[0]['crypto_version'],1)

    def test_legacy_dangerous_file_migrates_but_remains_blocked(self):
        row,_=self.legacy();self.execute("UPDATE files SET original_filename='danger.exe'")
        migrate(self.root,'no-scanner')
        self.assertEqual(self.rows('SELECT * FROM files')[0]['scan_status'],'blocked')
        self.assertEqual(self.client.get(f"/files/{row['id']}/download").status_code,409)

if __name__=='__main__':unittest.main(verbosity=2)
