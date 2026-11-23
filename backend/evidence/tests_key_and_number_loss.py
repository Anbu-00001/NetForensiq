# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Two ways an exhibit was destroyed or falsely branded, from a field audit
(9 Nov 2026). Each test is the audit's reproduction, run the other way round.

F-01: an upload with an exhibit number already in use overwrote the existing
      exhibit's sealed file before the database refused the duplicate; the
      exhibit then read TAMPERED for good.
F-02: a missing evidence key was silently replaced on the next upload, after
      which every older exhibit read TAMPERED for good, even from the anonymous
      page; a missing signing key was silently replaced on the next export.
"""
import base64
import os
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.apps import apps as django_apps
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import User

from . import crypto, signing
from .models import CustodyEvent, EvidenceRecord
from .service import ingest_evidence, record_custody, verify_custody_chain
from .tests import make_capture_file

FIRST = b'\xd4\xc3\xb2\xa1 the first exhibit, as seized'
SECOND = b'\xd4\xc3\xb2\xa1 a different capture typed with the same number'


class StoreFixture:
    """A store, a key file and a signing key file of the test's own."""

    def setUp(self):
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)
        self.tmp = Path(tempfile.mkdtemp())
        self.store = self.tmp / 'pcaps'
        self.key_file = self.tmp / 'evidence.key'
        self.signing_file = self.tmp / 'signing.key'
        isolated = override_settings(
            EVIDENCE_ROOT=self.store, EVIDENCE_ENCRYPTION='on', EVIDENCE_ENCRYPTION_KEY='',
            EVIDENCE_KEY_FILE=self.key_file, PACKAGE_SIGNING_KEY='',
            SIGNING_KEY_FILE=self.signing_file)
        isolated.enable()
        self.addCleanup(isolated.disable)
        self.officer = User.objects.create_user(
            username='inv', password='a-long-enough-password', badge_id='GP-4001',
            role=User.Role.INVESTIGATOR, is_approved=True)

    def seal(self, number, content=FIRST):
        return ingest_evidence(make_capture_file(content), exhibit_number=number,
                               collected_by=self.officer,
                               provenance=EvidenceRecord.Provenance.SEIZED)

    def store_listing(self):
        return sorted(p.name for p in self.store.iterdir()) if self.store.exists() else []


class ATakenExhibitNumber(StoreFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.first = self.seal('X-1')
        self.sealed_bytes = Path(self.first.stored_path).read_bytes()

    def assert_first_untouched(self):
        self.assertEqual(Path(self.first.stored_path).read_bytes(), self.sealed_bytes)
        self.assertIs(self.first.verify()[0], True)
        self.first.refresh_from_db()
        self.assertEqual(self.first.status, EvidenceRecord.Status.SEALED)

    def test_is_refused_before_the_sealed_copy_is_touched(self):
        listing = self.store_listing()
        with self.assertRaisesRegex(ValueError, 'X-1 is already in use'):
            self.seal('X-1', SECOND)
        self.assert_first_untouched()
        self.assertEqual(self.store_listing(), listing)
        self.assertEqual(EvidenceRecord.objects.count(), 1)

    def test_is_refused_through_the_upload_and_the_exhibit_stays_intact(self):
        client = APIClient()
        client.force_authenticate(self.officer)
        response = client.post('/api/capture/upload/', {
            'file': SimpleUploadedFile('second.pcap', SECOND,
                                       content_type='application/octet-stream'),
            'provenance': 'seized', 'exhibit_number': 'X-1',
        }, format='multipart')
        self.assertEqual(response.status_code, 400, response.content)
        self.assertIn('already in use', response.json()['detail'])
        self.assert_first_untouched()

    def test_a_stray_file_in_the_store_is_never_overwritten(self):
        stray = self.store / 'X-2.pcap'
        stray.write_bytes(b'left here by an earlier failure')
        with self.assertRaisesRegex(ValueError, 'already in the evidence store'):
            self.seal('X-2', SECOND)
        self.assertEqual(stray.read_bytes(), b'left here by an earlier failure')
        self.assertFalse(EvidenceRecord.objects.filter(exhibit_number='X-2').exists())

    def test_a_failure_after_the_copy_leaves_nothing_behind(self):
        listing = self.store_listing()
        with mock.patch.object(EvidenceRecord.objects, 'create',
                               side_effect=RuntimeError('disk full')):
            with self.assertRaisesRegex(RuntimeError, 'disk full'):
                self.seal('X-3', SECOND)
        self.assertEqual(self.store_listing(), listing)
        # And the number can be used once the fault is cleared.
        self.assertEqual(self.seal('X-3', SECOND).exhibit_number, 'X-3')


class ALostEvidenceKey(StoreFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.assertFalse(self.key_file.exists())
        self.first = self.seal('K-1')

    def other_key(self):
        self.key_file.write_text(base64.b64encode(b'o' * 32).decode())

    def test_the_first_intake_still_generates_a_key_and_records_it(self):
        key = crypto.load_key()
        self.assertTrue(self.key_file.exists())
        self.assertTrue(self.first.encrypted_at_rest)
        self.assertEqual(self.first.encryption_key_id, crypto.key_id(key))

    def test_no_new_key_is_generated_while_exhibits_are_sealed_under_one(self):
        self.key_file.unlink()
        listing = self.store_listing()
        with self.assertRaisesRegex(crypto.EvidenceKeyLost, 'Restore the key'):
            self.seal('K-2', SECOND)
        self.assertFalse(self.key_file.exists())
        self.assertEqual(self.store_listing(), listing)
        self.assertFalse(EvidenceRecord.objects.filter(exhibit_number='K-2').exists())

    def test_the_status_page_says_the_key_is_missing_not_that_the_store_is_clear(self):
        self.key_file.unlink()
        state = crypto.describe()
        self.assertTrue(state['key_missing'])
        self.assertIn('cannot be read', state['reason'])
        self.assertNotIn('in the clear', state['reason'])

    def test_a_different_key_is_not_checked_rather_than_tampered(self):
        original = self.key_file.read_text()
        self.other_key()
        self.assertEqual(self.first.verify(), (None, None))
        self.assertIn(self.first.encryption_key_id, self.first.unchecked_reason)
        self.first.refresh_from_db()
        self.assertEqual(self.first.status, EvidenceRecord.Status.SEALED)
        self.key_file.write_text(original)
        self.assertIs(self.first.verify()[0], True)

    def test_the_officers_verify_records_why_it_was_not_checked(self):
        self.other_key()
        client = APIClient()
        client.force_authenticate(self.officer)
        response = client.post(f'/api/evidence/{self.first.id}/verify/')
        self.assertIsNone(response.json()['verified'])
        entry = self.first.custody_events.order_by('-sequence').first()
        self.assertIn('NOT CHECKED', entry.detail)
        self.assertIn('sealed under key', entry.detail)

    def test_the_anonymous_page_does_not_brand_it(self):
        self.other_key()
        EvidenceRecord.objects.filter(pk=self.first.pk).update(
            last_verified_at=timezone.now() - timedelta(days=1))
        body = APIClient().get('/api/verify/K-1/').json()
        self.assertIsNone(body['content_intact'])
        self.assertEqual(body['status'], EvidenceRecord.Status.SEALED)

    def test_altered_bytes_under_the_right_key_are_still_tampered(self):
        path = Path(self.first.stored_path)
        data = bytearray(path.read_bytes())
        data[-1] ^= 0xFF
        path.write_bytes(bytes(data))
        self.assertEqual(self.first.verify(), (False, None))
        self.first.refresh_from_db()
        self.assertEqual(self.first.status, EvidenceRecord.Status.TAMPERED)

    def test_a_successful_check_records_the_key_of_an_older_exhibit(self):
        EvidenceRecord.objects.filter(pk=self.first.pk).update(encryption_key_id='')
        self.first.refresh_from_db()
        self.assertIs(self.first.verify()[0], True)
        self.first.refresh_from_db()
        self.assertEqual(self.first.encryption_key_id, crypto.key_id(crypto.load_key()))

    def test_the_migration_records_a_key_only_when_the_exhibit_opens_under_it(self):
        from importlib import import_module
        migration = import_module('evidence.migrations.0013_encryption_key_id')
        EvidenceRecord.objects.filter(pk=self.first.pk).update(encryption_key_id='')
        original = self.key_file.read_text()

        self.other_key()
        migration.record_sealing_keys(django_apps, None)
        self.first.refresh_from_db()
        self.assertEqual(self.first.encryption_key_id, '')

        self.key_file.write_text(original)
        migration.record_sealing_keys(django_apps, None)
        self.first.refresh_from_db()
        self.assertEqual(self.first.encryption_key_id, crypto.key_id(crypto.load_key()))

    def test_replacing_the_key_needs_the_flag(self):
        self.key_file.unlink()
        with self.assertRaisesRegex(CommandError, '--old-key-is-lost'):
            call_command('replace_lost_key', 'evidence')
        self.assertFalse(self.key_file.exists())

    def test_replacing_a_present_key_is_refused(self):
        with self.assertRaisesRegex(CommandError, 'nothing to replace'):
            call_command('replace_lost_key', 'evidence', '--old-key-is-lost',
                         stdout=open(os.devnull, 'w'))

    def test_a_replaced_key_is_recorded_and_older_exhibits_read_not_checked(self):
        EvidenceRecord.objects.filter(pk=self.first.pk).update(encryption_key_id='')
        self.key_file.unlink()
        call_command('replace_lost_key', 'evidence', '--old-key-is-lost',
                     stdout=open(os.devnull, 'w'))
        self.assertTrue(self.key_file.exists())
        self.first.refresh_from_db()
        self.assertEqual(self.first.encryption_key_id, crypto.EARLIER_KEY)
        last = self.first.custody_events.order_by('-sequence').first()
        self.assertEqual(last.action, CustodyEvent.Action.KEY_REPLACED)
        ok, problems = verify_custody_chain(self.first)
        self.assertTrue(ok, problems)
        self.assertEqual(self.first.verify(), (None, None))
        self.assertIn('an earlier key', self.first.unchecked_reason)
        self.first.refresh_from_db()
        self.assertEqual(self.first.status, EvidenceRecord.Status.SEALED)
        # Intake works again, under the new key.
        second = self.seal('K-2', SECOND)
        self.assertIs(second.verify()[0], True)


class ALostSigningKey(StoreFixture, TestCase):
    def setUp(self):
        super().setUp()
        self.record = self.seal('S-1')
        self.client = APIClient()
        self.client.force_authenticate(self.officer)

    def export(self):
        return self.client.post(f'/api/evidence/{self.record.id}/package/')

    def test_the_first_export_still_generates_a_key(self):
        self.assertFalse(self.signing_file.exists())
        self.assertEqual(self.export().status_code, 200)
        self.assertTrue(self.signing_file.exists())

    def test_no_new_key_is_generated_once_a_package_has_left(self):
        first = self.export()
        fingerprint = first['X-NetForensiq-Key-Fingerprint']
        self.signing_file.unlink()
        with self.assertRaisesRegex(signing.SigningKeyError, fingerprint[:16]):
            signing.load_private_key(create=True)
        response = self.export()
        self.assertEqual(response.status_code, 500)
        self.assertIn('Restore the key', response.json()['detail'])
        self.assertFalse(self.signing_file.exists())

    def test_the_marker_is_the_text_the_export_writes(self):
        record_custody(self.record, CustodyEvent.Action.EXPORTED,
                       detail=f'{signing.EXPORT_DETAIL_PREFIX}0123456789abcdef)')
        self.assertEqual(signing.earlier_signer(), '0123456789abcdef')

    def test_replacing_it_deliberately_works_and_names_the_earlier_key(self):
        fingerprint = self.export()['X-NetForensiq-Key-Fingerprint']
        self.signing_file.unlink()
        with open(os.devnull, 'w') as quiet:
            with self.assertRaisesRegex(CommandError, '--old-key-is-lost'):
                call_command('replace_lost_key', 'signing', stdout=quiet)
        out = tempfile.TemporaryFile('w+')
        call_command('replace_lost_key', 'signing', '--old-key-is-lost', stdout=out)
        out.seek(0)
        self.assertIn(fingerprint[:16], out.read())
        self.assertEqual(self.export().status_code, 200)
