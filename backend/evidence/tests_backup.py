# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Backup, restore and reset, done for real: two installations in two directories,
driven through manage.py as an operator would.

The earlier instructions for "starting again" kept the exhibit files and threw
away what made them evidence (audit of 28 Dec 2026, bug 10 and F-21).
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

PCAP = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)


class Installation:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.env = {**os.environ, 'SECRET_KEY': 'backup-test-' * 5, 'DEBUG': 'False',
                    'SQLITE_NAME': str(self.root / 'lab.sqlite3'), 'DB_NAME': '',
                    'MEDIA_ROOT': str(self.root / 'store'), 'UPDATES_ROOT': str(self.root / 'updates'),
                    'EVIDENCE_KEY_FILE': str(self.root / 'evidence.key'), 'PYTHONWARNINGS': 'ignore',
                    'SIGNING_KEY_FILE': str(self.root / 'signing.key'),
                    'EVIDENCE_ENCRYPTION_KEY': '', 'PACKAGE_SIGNING_KEY': ''}

    def manage(self, *arguments, code=0, stdin=None):
        done = subprocess.run([sys.executable, 'manage.py', *map(str, arguments)], input=stdin,
                              cwd=settings.BASE_DIR, env=self.env, capture_output=True, text=True)
        assert done.returncode == code, f'{arguments}: exit {done.returncode}\n{done.stdout}{done.stderr}'
        return done.stdout + done.stderr

    def shell(self, text):
        return self.manage('shell', '-v', '0', stdin=text).strip()


SEAL = '''
from accounts.models import User
from evidence.service import ingest_evidence, issue_certificate
from evidence import signing
u = User.objects.create_user(username="io", password=None, role="investigator", badge_id="B-1", is_approved=True)
for n in (1, 2):
    r = ingest_evidence({path!r}, exhibit_number=f"EX-{{n}}", collected_by=u, provenance="seized")
issue_certificate(r, part_a_user=u, part_a_name="R. Patel")
signing.load_private_key(create=True)
'''


class BackupTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        capture = cls.tmp / 'c.pcap'
        capture.write_bytes(PCAP)
        cls.lab = Installation(cls.tmp / 'lab')
        cls.lab.manage('migrate', '-v', '0')
        cls.lab.shell(SEAL.format(path=str(capture)))
        updates = cls.tmp / 'lab' / 'updates' / 'apk_engine' / 'v1'
        updates.mkdir(parents=True)
        (updates / 'data.json').write_text('{}')
        os.symlink('v1', updates.parent / 'current')
        cls.said = cls.lab.manage('backup_lab', cls.tmp / 'copy', '--keys-to', cls.tmp / 'safe')

    def altered_copy(self, name):
        shutil.copytree(self.tmp / 'copy', self.tmp / name, symlinks=True)
        return self.tmp / name

    def test_the_backup_says_what_it_holds_and_no_key_is_in_it(self):
        self.assertIn('2 exhibits', self.said)
        manifest = json.loads((self.tmp / 'copy' / 'manifest.json').read_text())
        self.assertEqual([e['exhibit_number'] for e in manifest['exhibits']], ['EX-1', 'EX-2'])
        self.assertEqual(manifest['exhibits_without_a_file'], [])
        keys = [(self.tmp / 'safe' / f'{k}.key').read_text().strip() for k in ('evidence', 'signing')]
        for path in (self.tmp / 'copy').rglob('*'):
            if path.is_file():
                for key in keys:
                    self.assertNotIn(key.encode(), path.read_bytes(), path)
        self.assertEqual((self.tmp / 'safe' / 'evidence.key').stat().st_mode & 0o777, 0o600)

    def test_restore_into_another_place_and_reset(self):
        other = Installation(self.tmp / 'other')
        said = other.manage('restore_lab', self.tmp / 'copy', '--keys-from', self.tmp / 'safe')
        self.assertIn('2 exhibits match their sealed hashes', said)
        # The store is somewhere else now, and the rows know it.
        self.assertEqual(other.shell(
            'from evidence.models import *\n'
            'print(all(r.stored_path.startswith(%r) for r in EvidenceRecord.objects.all()),'
            ' Section63Certificate.objects.get().pdf_path.startswith(%r))' % (
                (str(self.tmp / 'other'),) * 2)), 'True True')
        self.assertTrue((self.tmp / 'other' / 'updates' / 'apk_engine' / 'current' / 'data.json').exists())

        self.assertIn('not empty', other.manage(
            'restore_lab', self.tmp / 'copy', '--keys-from', self.tmp / 'safe', code=1))

        # Reset: refused while the backup is behind, then done, then restored again.
        other.shell('from evidence.models import *\nfrom evidence.service import record_custody\n'
                    'record_custody(EvidenceRecord.objects.first(), "viewed", detail="since")')
        self.assertIn('does not hold 1 exhibit', other.manage(
            'reset_lab', '--backup', self.tmp / 'copy', '--yes-delete-everything', code=1))
        other.manage('backup_lab', self.tmp / 'copy2', '--without-keys')
        self.assertIn('Stop the application', other.manage(
            'reset_lab', '--backup', self.tmp / 'copy2', code=1))
        other.manage('reset_lab', '--backup', self.tmp / 'copy2', '--yes-delete-everything')
        self.assertEqual(other.shell(
            'from evidence.models import *\nfrom evidence import log_guard\n'
            'print(EvidenceRecord.objects.count(), CustodyEvent.objects.count(), log_guard.in_place())'),
            '0 0 True')
        self.assertIn('2 exhibits match', other.manage('restore_lab', self.tmp / 'copy2'))

    def test_a_backup_with_one_byte_changed_is_refused(self):
        copy = self.altered_copy('bitflip')
        sealed = next((copy / 'store' / 'pcaps').glob('EX-1*'))
        data = bytearray(sealed.read_bytes())
        data[-1] ^= 1
        sealed.write_bytes(data)
        (copy / 'extra').write_text('x')
        said = Installation(self.tmp / 'fresh1').manage(
            'restore_lab', copy, '--keys-from', self.tmp / 'safe', code=1)
        self.assertIn('changed since the backup was made', said)
        self.assertIn('extra: not listed', said)
        self.assertFalse((self.tmp / 'fresh1' / 'store').exists())

    def test_the_wrong_key_or_none_is_refused_before_anything_is_written(self):
        fresh = Installation(self.tmp / 'fresh2')
        self.assertIn('no exhibit can be read', fresh.manage('restore_lab', self.tmp / 'copy', code=1))
        wrong = self.tmp / 'wrong'
        wrong.mkdir()
        (wrong / 'evidence.key').write_text('A' * 43 + '=')
        self.assertIn('is not the evidence key', fresh.manage(
            'restore_lab', self.tmp / 'copy', '--keys-from', wrong, code=1))
        self.assertFalse((self.tmp / 'fresh2' / 'store').exists())

    def test_the_keys_cannot_go_beside_the_backup(self):
        self.assertIn('cannot go inside the backup', self.lab.manage(
            'backup_lab', self.tmp / 'copy3', '--keys-to', self.tmp / 'copy3' / 'keys', code=1))
        self.lab.manage('backup_lab', self.tmp / 'copy3', code=2)
