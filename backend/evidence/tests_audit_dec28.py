# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Faults found by the audit of 28 December 2026 that made evidence look intact
when it was not, or put it somewhere it would be deleted. See research/172.
"""
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from accounts.models import AuditLog, User

from . import signing
from .case_package import build_case_package, verify_package
from .models import CustodyEvent, CustodyHead, EvidenceRecord, Section63Certificate
from .service import issue_certificate, record_custody, verify_custody_chain
from .tests_key_and_number_loss import StoreFixture

PART_A = {'part_a_name': 'R. Patel', 'part_a_designation': 'IO',
          'part_a_organisation': 'Cyber Crime PS', 'part_a_address': 'Ahmedabad'}


class Fixture(StoreFixture):
    def setUp(self):
        super().setUp()
        self.enterContext(override_settings(CERTIFICATE_ROOT=self.tmp / 'certificates'))
        self.examiner = User.objects.create_user(
            username='fsl', password='a-long-enough-password', badge_id='FSL-9',
            role=User.Role.EXPERT, is_approved=True)
        self.api = self.as_user(self.officer)

    @staticmethod
    def as_user(user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    @staticmethod
    def alter(record):
        path = Path(record.stored_path)
        data = bytearray(path.read_bytes())
        data[-1] ^= 0xFF
        path.write_bytes(bytes(data))

    def hide_key(self):
        hidden = self.key_file.with_suffix('.away')
        self.key_file.rename(hidden)
        return hidden

    def last_entry(self, record):
        return record.custody_events.order_by('-sequence').first()

    def pdf_text(self, path):
        try:
            done = subprocess.run(['pdftotext', '-raw', str(path), '-'],
                                  capture_output=True, text=True, check=True)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest('pdftotext unavailable')
        return ' '.join(done.stdout.split())


class RefusedCertificatesLeaveARecord(Fixture, TestCase):
    """The check used to run inside the transaction its own refusal rolled back."""

    def _assert_recorded(self, record, actor, audit_before):
        record.refresh_from_db()
        self.assertEqual(record.status, EvidenceRecord.Status.TAMPERED)
        entry = self.last_entry(record)
        self.assertEqual(entry.action, CustodyEvent.Action.VERIFIED)
        self.assertEqual(entry.actor, actor)
        self.assertIn('INTEGRITY FAILED', entry.detail)
        self.assertIn('Refusing to', entry.detail)
        self.assertEqual(verify_custody_chain(record), (True, []))
        rows = AuditLog.objects.filter(action=AuditLog.Action.VERIFY_EVIDENCE)
        self.assertEqual(rows.count(), audit_before + 1)
        self.assertIn('FAILED', rows.latest('pk').detail)
        public = APIClient().get(f'/api/verify/{record.exhibit_number}/').json()
        self.assertIs(public['content_intact'], False)

    def test_a_failed_check_while_issuing_is_recorded(self):
        record = self.seal('X-1')
        self.alter(record)
        reply = self.api.post(f'/api/evidence/{record.pk}/certificate/', PART_A, format='json')
        self.assertEqual(reply.status_code, 409)
        self._assert_recorded(record, self.officer, 0)
        self.assertFalse(Section63Certificate.objects.exists())

    def test_a_failed_check_while_countersigning_is_recorded(self):
        record = self.seal('X-1')
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        self.alter(record)
        reply = self.as_user(self.examiner).post(
            f'/api/certificates/{certificate.pk}/sign/', {'part_b_name': 'M. Shah'}, format='json')
        self.assertEqual(reply.status_code, 409)
        self._assert_recorded(record, self.examiner, 0)
        certificate.refresh_from_db()
        self.assertIsNone(certificate.part_b_signed_at)

    def test_a_check_that_could_not_be_made_is_recorded_and_is_not_a_failure(self):
        record = self.seal('X-1')
        self.hide_key()
        reply = self.api.post(f'/api/evidence/{record.pk}/certificate/', PART_A, format='json')
        self.assertEqual(reply.status_code, 409)
        record.refresh_from_db()
        self.assertEqual(record.status, EvidenceRecord.Status.SEALED)
        self.assertIn('NOT CHECKED', self.last_entry(record).detail)

    def test_a_document_that_fails_to_render_still_leaves_no_certificate(self):
        """The rest is still all or nothing."""
        record = self.seal('X-1')
        before = record.custody_events.count()
        with (mock.patch('evidence.certificate_pdf.render_certificate_pdf',
                         side_effect=RuntimeError('render')), self.assertRaises(RuntimeError)):
            issue_certificate(record, part_a_user=self.officer, **PART_A)
        self.assertFalse(Section63Certificate.objects.exists())
        self.assertEqual(record.custody_events.count(), before)


class AShortenedLogStaysMarked(Fixture, TestCase):
    """The next entry used to overwrite the only record that some were missing."""

    def _cut(self, record):
        record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer,
                       detail='handed to an unauthorised person')
        self.last_entry(record).delete()

    def test_the_next_entry_does_not_hide_the_removal(self):
        record = self.seal('X-1')
        self._cut(record)
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        ok, problems = verify_custody_chain(record)
        self.assertFalse(ok)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn('its recorded end was entry #3', problems[0])
        actions = list(record.custody_events.order_by('sequence').values_list('action', flat=True))
        self.assertEqual(actions[-2:], [CustodyEvent.Action.LOG_GAP, CustodyEvent.Action.VERIFIED])

    def test_an_untouched_log_never_gets_the_mark(self):
        record = self.seal('X-1')
        for _ in range(3):
            self.api.post(f'/api/evidence/{record.pk}/verify/')
        self.assertFalse(record.custody_events.filter(action=CustodyEvent.Action.LOG_GAP).exists())
        self.assertEqual(verify_custody_chain(record), (True, []))

    def test_removing_the_mark_is_marked_again(self):
        record = self.seal('X-1')
        self._cut(record)
        record_custody(record, CustodyEvent.Action.VIEWED, actor=self.officer)
        gap = record.custody_events.get(action=CustodyEvent.Action.LOG_GAP)
        record.custody_events.filter(sequence__gte=gap.sequence).delete()
        record_custody(record, CustodyEvent.Action.VIEWED, actor=self.officer)
        self.assertFalse(verify_custody_chain(record)[0])

    def test_a_replaced_last_entry_and_a_removed_head_are_marked(self):
        replaced = self.seal('X-1')
        last = self.last_entry(replaced)
        last.detail = 'another account'
        last.entry_hash = last.compute_hash()
        last.save(update_fields=['detail', 'entry_hash'])
        headless = self.seal('X-2')
        CustodyHead.objects.filter(evidence=headless).delete()
        for record in (replaced, headless):
            record_custody(record, CustodyEvent.Action.VIEWED, actor=self.officer)
            self.assertFalse(verify_custody_chain(record)[0], record.exhibit_number)

    def test_the_certificate_says_so(self):
        record = self.seal('X-1')
        self._cut(record)
        text = self.pdf_text(issue_certificate(record, part_a_user=self.officer, **PART_A).pdf_path)
        self.assertIn('CHAIN BROKEN', text)
        self.assertNotIn('Chain verified intact', text)

    def test_a_package_exported_afterwards_does_not_verify(self):
        record = self.seal('X-1')
        self._cut(record)
        record_custody(record, CustodyEvent.Action.EXPORTED, actor=self.officer)
        text, _ = build_case_package([record], private_key=signing.load_private_key(create=True))
        report = verify_package(text)
        self.assertFalse(report['ok'])
        failed = [c['text'] for c in report['checks'] if c['level'] == 'fail']
        self.assertEqual(len(failed), 1, failed)
        self.assertIn('records a break in this log', failed[0])


class TheAnnexurePrintsWhatEachCheckFound(Fixture, TestCase):
    """Every check was printed as "Integrity verified", whatever it had found."""

    def _certificate_text(self, record):
        return self.pdf_text(
            issue_certificate(record, part_a_user=self.officer, **PART_A).pdf_path)

    def test_a_failed_check_reads_as_failed(self):
        record = self.seal('X-1')
        good = Path(record.stored_path).read_bytes()
        self.alter(record)
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        Path(record.stored_path).write_bytes(good)      # restored from a backup
        text = self._certificate_text(record)
        self.assertIn('INTEGRITY FAILED', text)
        self.assertNotIn('Integrity verified', text)

    def test_a_check_that_was_not_made_reads_as_not_made(self):
        record = self.seal('X-1')
        hidden = self.hide_key()
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        hidden.rename(self.key_file)
        text = self._certificate_text(record)
        self.assertIn('Integrity NOT CHECKED', text)
        self.assertNotIn('Integrity verified', text)

    def test_a_passed_check_reads_as_passed(self):
        record = self.seal('X-1')
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        self.assertIn('Integrity verified', self._certificate_text(record))

    def test_an_entry_longer_than_a_page_still_prints_whole(self):
        record = self.seal('X-1')
        record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer,
                       detail='START <b> & ' + 'handed over at the station ' * 600 + 'FINISH')
        text = self._certificate_text(record)
        self.assertIn('START <b> &', text)
        self.assertIn('FINISH', text)

    def test_the_longest_entry_that_is_not_split_fits_on_a_page(self):
        record = self.seal('X-1')
        for text in ('W' * 400, 'handed over ' * 33):
            record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer, detail=text)
        self._certificate_text(record)

    def test_the_verify_answer_says_why_a_check_was_not_made(self):
        record = self.seal('X-1')
        self.hide_key()
        reply = self.api.post(f'/api/evidence/{record.pk}/verify/').json()
        self.assertIsNone(reply['verified'])
        self.assertEqual(reply['unchecked_reason'], 'no decryption key is configured')


class OnlyTheTestCommandUsesTheTemporaryStore(SimpleTestCase):
    """`--case test` sealed a real exhibit into a directory deleted at exit."""

    def _settings_for(self, *argv):
        code = (
            'import json, sys\n'
            f'sys.argv = {list(argv)!r}\n'
            'from netforensiq_backend import settings as s\n'
            'print(json.dumps([s.is_testing, str(s.EVIDENCE_ROOT), str(s.EVIDENCE_KEY_FILE)]))\n'
        )
        env = {k: v for k, v in os.environ.items()
               if k not in ('MEDIA_ROOT', 'EVIDENCE_KEY_FILE')}
        done = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True,
                              cwd=settings.BASE_DIR, env=env, check=True)
        return json.loads(done.stdout.splitlines()[-1])

    def test_an_argument_equal_to_test_is_not_the_test_command(self):
        testing, root, key = self._settings_for(
            'manage.py', 'import_pcap', 'x.pcap', '--case', 'test')
        self.assertFalse(testing)
        self.assertNotIn('netforensiq-test', root + key)

    def test_the_test_command_still_is(self):
        testing, root, key = self._settings_for('manage.py', 'test', 'evidence')
        self.assertTrue(testing)
        self.assertIn('netforensiq-test', root)
        self.assertIn('netforensiq-test', key)
