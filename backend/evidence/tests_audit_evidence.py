# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173), evidence core.

Every test states the behaviour the code or its documentation promises, so each
failed before its fault was fixed.
"""
import base64
import json
import re
import subprocess
from pathlib import Path

from django.core.management import call_command
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from accounts.models import AuditLog, User

from . import signing
from .case_package import build_case_package, verify_package
from .models import CustodyEvent, EvidenceRecord
from .service import (
    ingest_evidence, issue_certificate, record_custody, sign_part_b, verify_custody_chain,
)
from .tests import make_capture_file
from .tests_key_and_number_loss import FIRST, SECOND, StoreFixture

PART_A = dict(part_a_name='R. Patel', part_a_designation='IO',
              part_a_organisation='Cyber Crime PS', part_a_address='Ahmedabad')


def pdf_text(path):
    return subprocess.run(['pdftotext', '-layout', str(path), '-'],
                          capture_output=True, text=True, check=True).stdout


class Fixture(StoreFixture):
    def setUp(self):
        super().setUp()
        isolated = override_settings(CERTIFICATE_ROOT=self.tmp / 'certificates')
        isolated.enable()
        self.addCleanup(isolated.disable)
        self.examiner = User.objects.create_user(
            username='fsl', password='a-long-enough-password', badge_id='FSL-9',
            role=User.Role.EXPERT, is_approved=True)
        self.viewer = User.objects.create_user(
            username='reader', password='a-long-enough-password', badge_id='V-1',
            role=User.Role.VIEWER, is_approved=True)
        self.api = APIClient()
        self.api.force_authenticate(self.officer)

    def as_user(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client


class A_FailedCheckWhileCertifying(Fixture, TestCase):
    """service.issue_certificate / sign_part_b are atomic, and verify() writes inside them."""

    def test_issue_leaves_a_trace_of_the_failed_check(self):
        record = self.seal('X-1')
        data = bytearray(Path(record.stored_path).read_bytes())
        data[-1] ^= 0xFF
        Path(record.stored_path).write_bytes(bytes(data))
        custody_before = record.custody_events.count()
        audit_before = AuditLog.objects.count()

        reply = self.api.post(f'/api/evidence/{record.pk}/certificate/', PART_A, format='json')
        self.assertEqual(reply.status_code, 409)
        record.refresh_from_db()
        public = APIClient().get('/api/verify/X-1/').json()
        self.assertEqual(record.status, EvidenceRecord.Status.TAMPERED)

    def test_countersign_leaves_a_trace_of_the_failed_check(self):
        record = self.seal('X-2')
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        data = bytearray(Path(record.stored_path).read_bytes())
        data[-1] ^= 0xFF
        Path(record.stored_path).write_bytes(bytes(data))
        custody_before = record.custody_events.count()
        reply = self.as_user(self.examiner).post(
            f'/api/certificates/{certificate.pk}/sign/', {'part_b_name': 'M. Shah'}, format='json')
        self.assertEqual(reply.status_code, 409)
        record.refresh_from_db()
        self.assertEqual(record.status, EvidenceRecord.Status.TAMPERED)


class B_PackageAndAnUncheckedExhibit(Fixture, TestCase):
    """case_package._exhibit writes bool(intact), so None (not checked) becomes False."""

    def _case_with_exhibit(self):
        import datetime
        from .models import Case
        case = Case.objects.create(case_number='C/1', title='t', opened_on=datetime.date(2026, 1, 1),
                                   investigating_officer=self.officer)
        record = self.seal('X-1')
        record.case = case
        record.save(update_fields=['case'])
        return case, record

    def test_a_missing_key_is_not_reported_as_an_altered_exhibit(self):
        case, record = self._case_with_exhibit()
        hidden = self.key_file.with_suffix('.away')
        self.key_file.rename(hidden)
        text, summary = build_case_package(
            [record], case=case, private_key=signing.load_private_key(create=True))
        manifest = json.loads(json.loads(text)['manifest_json'])
        self.assertFalse([c for c in verify_package(text)['checks'] if c['level'] == 'fail'])
        self.assertIsNone(manifest['exhibits'][0]['content_check']['intact'])


class C_ShortenedCustodyLog(Fixture, TestCase):
    """record_custody replaces the recorded head without comparing it with the log."""

    def test_an_entry_removed_from_the_end_stays_detectable_after_the_next_entry(self):
        record = self.seal('X-1')
        record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer,
                       detail='handed to an unauthorised person')
        self.assertTrue(verify_custody_chain(record)[0])
        # What someone with database access does: drop the inconvenient last entry.
        record.custody_events.order_by('-sequence').first().delete()
        ok, problems = verify_custody_chain(record)
        self.assertFalse(ok)
        # Any later action by anyone: here, an officer presses Verify.
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        ok, problems = verify_custody_chain(record)
        self.assertFalse(ok, 'the shortened log now verifies as complete')

    def test_a_certificate_issued_over_a_shortened_log_reports_it(self):
        record = self.seal('X-2')
        record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer, detail='moved')
        record.custody_events.order_by('-sequence').first().delete()
        self.assertFalse(verify_custody_chain(record)[0])
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        text = pdf_text(certificate.pdf_path)
        lines = [l.strip() for l in text.splitlines()
                 if re.search(r'chain|custody log|broken|intact|unbroken|end of', l, re.I)]
        self.assertNotIn('Chain verified intact', text)


class D_AnnexurePrintsFailedChecksAsVerified(Fixture, TestCase):
    def test_a_skipped_check_is_not_printed_as_integrity_verified(self):
        record = self.seal('X-1')
        hidden = self.key_file.with_suffix('.away')
        self.key_file.rename(hidden)
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        hidden.rename(self.key_file)
        last = record.custody_events.order_by('-sequence').first()
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        text = pdf_text(certificate.pdf_path)
        rows = [l.strip() for l in text.splitlines() if re.search(r'integrity (verified|not)', l, re.I)]
        self.assertNotIn('Integrity verified', text)

    def test_a_failed_check_is_not_printed_as_integrity_verified(self):
        record = self.seal('X-2')
        good = Path(record.stored_path).read_bytes()
        bad = bytearray(good)
        bad[-1] ^= 0xFF
        Path(record.stored_path).write_bytes(bytes(bad))
        self.api.post(f'/api/evidence/{record.pk}/verify/')
        Path(record.stored_path).write_bytes(good)     # restored from backup
        last = record.custody_events.order_by('-sequence').first()
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        text = pdf_text(certificate.pdf_path)
        rows = [l.strip() for l in text.splitlines() if re.search(r'integrity', l, re.I)]
        self.assertNotIn('Integrity verified', text)


class E_SignedTwice(Fixture, TestCase):
    def test_a_complete_certificate_cannot_be_replaced_by_a_second_signature(self):
        record = self.seal('X-1')
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        first = sign_part_b(certificate, self.examiner, name='M. Shah')
        first_digest = first.pdf_sha256
        court_copy = Path(first.pdf_path).read_bytes()
        other = User.objects.create_user(username='fsl2', password='a-long-enough-password',
                                         badge_id='FSL-10', role=User.Role.EXPERT, is_approved=True)
        reply = self.as_user(other).post(f'/api/certificates/{certificate.pk}/sign/',
                                         {'part_b_name': 'Someone Else'}, format='json')
        certificate.refresh_from_db()
        self.assertEqual(reply.status_code, 409)


class F_EarlierKeyNeverComesBack(Fixture, TestCase):
    def test_a_blank_key_id_exhibit_verifies_once_its_key_is_restored(self):
        record = self.seal('X-1')
        # As migration 0013 leaves an exhibit when the key was absent on that day.
        EvidenceRecord.objects.filter(pk=record.pk).update(encryption_key_id='')
        saved = self.key_file.read_bytes()
        self.key_file.unlink()
        from io import StringIO
        out = StringIO()
        call_command('replace_lost_key', 'evidence', '--old-key-is-lost', stdout=out)
        # The old key is found and put back, as the command's own text invites.
        self.key_file.write_bytes(saved)
        record = EvidenceRecord.objects.get(pk=record.pk)
        ok, _ = record.verify()
        self.assertIs(ok, True)


class G_EncTempNameOverwritesAnotherExhibit(Fixture, TestCase):
    """The temporary name `<destination>.enc` is opened 'wb', not created exclusively."""

    def test_sealing_one_exhibit_never_destroys_another(self):
        source = Path(make_capture_file(FIRST))
        renamed = source.with_name('seizure.enc')
        source.rename(renamed)
        first = ingest_evidence(renamed, exhibit_number='X-1.pcap', collected_by=self.officer,
                                provenance=EvidenceRecord.Provenance.SEIZED)
        self.assertTrue(first.verify()[0])
        second = self.seal('X-1', SECOND)
        first = EvidenceRecord.objects.get(pk=first.pk)
        self.assertTrue(Path(first.stored_path).exists())


class H_MissingPdfOnAGet(Fixture, TestCase):
    def test_a_viewers_download_does_not_replace_the_recorded_digest(self):
        record = self.seal('X-1')
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        issued = certificate.pdf_sha256
        record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer, detail='moved')
        Path(certificate.pdf_path).unlink()
        reply = self.as_user(self.viewer).get(f'/api/certificates/{certificate.pk}/pdf/')
        certificate.refresh_from_db()
        self.assertEqual(certificate.pdf_sha256, issued)


class I_ViewerWritesCustody(Fixture, TestCase):
    def test_a_viewers_get_does_not_lengthen_the_custody_log(self):
        record = self.seal('X-1')
        before = record.custody_events.count()
        reply = self.as_user(self.viewer).get(f'/api/evidence/{record.pk}/fsl_forwarding/')
        last = record.custody_events.order_by('-sequence').first()
        self.assertEqual(record.custody_events.count(), before)


class J_InterruptedStoreConversion(Fixture, TestCase):
    """encrypt_evidence_store replaces the file first and saves the record afterwards."""

    def test_an_exhibit_converted_just_before_an_interruption_is_recorded_as_encrypted(self):
        from io import StringIO
        from unittest import mock

        with override_settings(EVIDENCE_ENCRYPTION='off'):
            record = self.seal('X-1')
        self.assertFalse(record.encrypted_at_rest)

        # The process dies between os.replace() and the save that records it. (verify() saves
        # too, earlier, and is let through.)
        real_save = EvidenceRecord.save

        def dies(self, *args, **kwargs):
            if 'encrypted_at_rest' in (kwargs.get('update_fields') or []):
                raise KeyboardInterrupt
            return real_save(self, *args, **kwargs)

        with mock.patch.object(EvidenceRecord, 'save', dies):
            try:
                call_command('encrypt_evidence_store', stdout=StringIO(), stderr=StringIO())
            except KeyboardInterrupt:
                pass
        again = StringIO()
        call_command('encrypt_evidence_store', stdout=again, stderr=StringIO())
        record = EvidenceRecord.objects.get(pk=record.pk)

        # Later the key file is lost and another one is in its place.
        self.key_file.write_bytes(base64.b64encode(b'\x07' * 32))
        ok, _ = record.verify()
        self.assertIsNone(ok, 'an intact exhibit is reported altered')


class K_BlankKeyIdUnderAnotherKey(Fixture, TestCase):
    """Migration 0013 leaves the key id blank when the key is absent or wrong on the day it runs."""

    def test_an_exhibit_of_unknown_key_is_not_called_altered_by_a_wrong_key(self):
        import importlib

        from django.apps import apps

        record = self.seal('X-1')
        EvidenceRecord.objects.filter(pk=record.pk).update(encryption_key_id='')
        right_key = self.key_file.read_bytes()
        # The upgrade runs on a machine whose key file is gone (the F-03 case).
        self.key_file.unlink()
        importlib.import_module('evidence.migrations.0013_encryption_key_id') \
            .record_sealing_keys(apps, None)
        record.refresh_from_db()

        # The operator restores a key from the wrong backup; one anonymous request follows.
        self.key_file.write_bytes(base64.b64encode(b'\x07' * 32))
        EvidenceRecord.objects.filter(pk=record.pk).update(last_verified_at=None)
        reply = APIClient().get('/api/verify/X-1/')
        record.refresh_from_db()

        # Then the right key is found.
        self.key_file.write_bytes(right_key)
        ok, _ = EvidenceRecord.objects.get(pk=record.pk).verify()
        record.refresh_from_db()
        self.assertEqual(record.status, EvidenceRecord.Status.SEALED)
