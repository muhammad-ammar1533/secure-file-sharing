"""Local checks only. Unavailable antivirus never counts as a clean scan."""
import io
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

DANGEROUS = {'.exe','.dll','.com','.scr','.msi','.bat','.cmd','.ps1','.sh','.py','.js','.vbs','.jar','.html','.htm','.svg','.lnk','.iso','.dmg','.app','.docm','.xlsm','.pptm','.zip','.rar','.7z'}
EICAR = b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE'


def inspect_upload(data, filename, scanner='clamscan'):
    suffixes = {s.lower() for s in Path(filename).suffixes}
    if suffixes & DANGEROUS:
        return 'blocked', 'Programs, scripts, active documents and archives are not allowed.'
    if EICAR in data or data.startswith((b'MZ', b'\x7fELF', b'#!')):
        return 'blocked', 'A test-virus signature or executable content was detected.'
    head = data[:8192].lstrip().lower()
    if any(x in head for x in (b'<script', b'<html', b'<!doctype html', b'<svg')):
        return 'blocked', 'Active web content is not allowed.'
    # Office documents are ZIP containers. Reject macros, embedded programs,
    # encrypted members and unexpectedly large expanded content before scanning.
    if data.startswith(b'PK'):
        if Path(filename).suffix.lower() not in {'.docx','.xlsx','.pptx'}:
            return 'blocked', 'Archive content is not allowed.'
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                info = z.infolist()
                if len(info)>2000 or sum(x.file_size for x in info)>50*1024*1024:
                    return 'blocked', 'The document expands beyond the allowed limit.'
                if '[Content_Types].xml' not in z.namelist():
                    return 'blocked', 'This is not a supported Office document.'
                for item in info:
                    name=item.filename.lower()
                    if item.flag_bits & 1 or 'vbaproject' in name or '/embeddings/' in name or set(Path(name).suffixes)&DANGEROUS:
                        return 'blocked', 'This document contains macros, encrypted content or embedded programs.'
        except (zipfile.BadZipFile, ValueError):
            return 'blocked', 'This document is damaged or invalid.'
    executable = shutil.which(scanner)
    if not executable:
        return 'unscanned', 'Antivirus is unavailable. Basic checks passed, but this file may still be harmful.'
    try:
        with tempfile.TemporaryDirectory(prefix='file-scan-') as folder:
            path=Path(folder)/'upload';path.write_bytes(data);path.chmod(0o600)
            result=subprocess.run([executable, '--no-summary', '--alert-exceeds-max=yes',
                '--alert-encrypted=yes', '--alert-macros=yes', '--fail-if-cvd-older-than=7', str(path)],
                capture_output=True, timeout=45, check=False)
        if result.returncode == 0:
            return 'clean', 'ClamAV found no known threat at upload. This is not a guarantee.'
        if result.returncode == 1:
            return 'blocked', 'Antivirus detected a threat or content it could not safely inspect.'
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 'unscanned', 'Antivirus could not complete its check. Treat this file as unverified.'
