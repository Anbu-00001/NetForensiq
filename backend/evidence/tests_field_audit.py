# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""The field audit of 9 Nov 2026: what the record did not say, and what a crash left behind."""

import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import AuditLog, User
from capture.detection import analyse_session
from capture.models import CaptureSession, Detection

from . import case_package, crypto, scratch, service
from .custody_register import build_register
from .models import CustodyEvent, CustodyHead
from .service import ingest_evidence, issue_certificate, record_custody, verify_custody_chain
from .tests import make_capture_file
from .tests_cases import CaseFixtureMixin


class Base(CaseFixtureMixin, TestCase):
    def setUp(self):
        super().setUp()
        User.objects.filter(pk=self.io.pk).update(role='investigator', is_approved=True)
        self.io.refresh_from_db()
        self.record = self._ingest(exhibit_number='EX-1', collected_by=self.io)
        self.api = APIClient()
        self.api.force_authenticate(self.io)

    def last(self):
        return self.record.custody_events.order_by('-sequence').first()


class AnalysisOnRecord(Base):
    def setUp(self):
        super().setUp()
        self.session = CaptureSession.objects.create(
            name='c', source_type='pcap', state='completed', evidence=self.record)

    def found(self, title):
        return Detection.objects.create(
            session=self.session, rule_id='MANUAL', title=title, category='recon',
            severity='high', confidence=0.5, rationale='r', subject_ip='10.0.0.5')

    def test_every_run_is_entered_with_what_it_found(self):
        analyse_session(self.session, dispatch_alerts=False, actor=self.io)
        entry = self.last()
        self.assertEqual(entry.action, CustodyEvent.Action.ANALYSED)
        self.assertEqual(entry.actor, self.io)
        for part in (f'Capture session #{self.session.pk}', 'NetForensiq', 'Findings: 0 (none)',
                     service.findings_digest(self.session), 'Rule table SHA-256'):
            self.assertIn(part, entry.detail)
        analyse_session(self.session, dispatch_alerts=False)
        self.assertEqual(
            self.record.custody_events.filter(action=CustodyEvent.Action.ANALYSED).count(), 2)
        self.assertEqual(verify_custody_chain(self.record), (True, []))

    def test_a_live_window_is_not_an_entry(self):
        before = self.record.custody_events.count()
        analyse_session(self.session, dispatch_alerts=False, still_growing=True)
        self.assertEqual(self.record.custody_events.count(), before)

    def test_findings_changed_afterwards_are_noticed(self):
        finding = self.found('scan')
        self.assertEqual(service.recorded_analysis(self.session), (None, None))
        service.record_analysis(self.session, actor=self.io)
        self.assertTrue(service.recorded_analysis(self.session)[1])
        # An officer's decision about a finding is not a change to it.
        Detection.objects.filter(pk=finding.pk).update(triage_status='confirmed')
        self.assertTrue(service.recorded_analysis(self.session)[1])
        Detection.objects.filter(pk=finding.pk).update(subject_ip='10.0.0.99')
        self.assertFalse(service.recorded_analysis(self.session)[1])


class HandOver(Base):
    def test_a_hand_over_is_entered(self):
        response = self.api.post(f'/api/evidence/{self.record.pk}/transfer/', {
            'to': 'State FSL, Gandhinagar', 'reason': 'Examination', 'reference': 'FSL/12'},
            format='json')
        self.assertEqual(response.status_code, 201, response.data)
        entry = self.last()
        self.assertEqual((entry.action, entry.actor), (CustodyEvent.Action.TRANSFERRED, self.io))
        for part in ('State FSL, Gandhinagar', 'Examination', 'FSL/12'):
            self.assertIn(part, entry.detail)
        self.assertEqual(verify_custody_chain(self.record), (True, []))

    def test_who_and_why_are_required_and_a_viewer_cannot(self):
        url = f'/api/evidence/{self.record.pk}/transfer/'
        self.assertEqual(self.api.post(url, {'to': 'FSL'}, format='json').status_code, 400)
        viewer = User.objects.create_user(username='reader', password=None, role='viewer',
                                          badge_id='GP-7', is_approved=True)
        self.api.force_authenticate(viewer)
        self.assertEqual(self.api.post(url, {'to': 'FSL', 'reason': 'x'},
                                       format='json').status_code, 403)
        self.assertFalse(self.record.custody_events.filter(action='transferred').exists())

    def send(self, record, text):
        return self.api.post(f'/api/evidence/{record.pk}/receipt/', {
            'package': SimpleUploadedFile('p.nfcase.json', text.encode())}, format='multipart')

    def test_a_receipt_names_the_end_of_the_senders_log(self):
        text, summary = case_package.build_case_package([self.record])
        head = CustodyHead.objects.get(evidence=self.record)
        here = self._ingest(exhibit_number='FSL-1', collected_by=self.expert)   # the same bytes
        response = self.send(here, text)
        self.assertEqual(response.status_code, 201, response.data)
        for part in ('EX-1', f'#{head.entry_count}', head.head_hash, summary['key_fingerprint'],
                     'verified in full'):
            self.assertIn(part, response.data['detail'])

    def test_a_package_about_another_file_or_altered_is_refused(self):
        text, _ = case_package.build_case_package([self.record])
        other = self._ingest(source=make_capture_file(content=b'another file'),
                             exhibit_number='FSL-2', collected_by=self.expert)
        before = other.custody_events.count()
        self.assertIn('describes no file', str(self.send(other, text).data))
        self.assertIn('cannot be relied on',
                      str(self.send(self.record, text.replace('EX-1', 'EX-9')).data))
        self.assertEqual(self.send(other, 'not a package').status_code, 400)
        self.assertEqual(other.custody_events.count(), before)


class Clocks(Base):
    def test_an_entry_before_its_predecessor_is_reported_and_does_not_fail(self):
        with mock.patch('django.utils.timezone.now',
                        return_value=timezone.now() - timedelta(hours=1)):
            record_custody(self.record, CustodyEvent.Action.VIEWED, actor=self.io)
        [note] = service.clock_notes(self.record)
        self.assertIn('earlier than', note)
        self.assertIn('IST', note)
        self.assertEqual(verify_custody_chain(self.record), (True, []))
        self.assertEqual(build_register(self.record)['clock_notes'], [note])
        url = f'/api/evidence/{self.record.pk}/custody/'
        self.assertEqual(self.api.get(url).data['clock_notes'], [note])
        result = case_package.verify_package(case_package.build_case_package([self.record])[0])
        self.assertTrue(result['ok'])
        self.assertEqual([c['level'] for c in result['checks'] if c['id'] == 'clock:EX-1'], ['info'])

    def test_packets_later_than_custody_are_reported(self):
        CaptureSession.objects.create(name='c', source_type='pcap', state='completed',
                                      evidence=self.record,
                                      capture_end=timezone.now() + timedelta(days=2))
        self.assertIn('last packet', service.clock_notes(self.record)[0])

    def test_numbers_carry_the_date_in_india(self):
        # 20:30 UTC on 11 November is 02:00 on the 12th in India.
        moment = timezone.now().replace(year=2026, month=11, day=11, hour=20, minute=30)
        with mock.patch('django.utils.timezone.now', return_value=moment):
            record = self._ingest(collected_by=self.io)
            certificate = issue_certificate(record, part_a_user=self.io, part_a_name='A')
        self.assertIn('-20261112-', record.exhibit_number)
        self.assertIn('-20261112-', certificate.reference)


class Records(Base):
    def test_a_replaced_certificate_document_is_not_signed_for(self):
        certificate = issue_certificate(self.record, part_a_user=self.io, part_a_name='A')
        case_package.build_case_package([self.record])
        Path(certificate.pdf_path).write_bytes(b'%PDF-1.4 something else')
        with self.assertRaisesMessage(case_package.PackageError, 'not the one that was issued'):
            case_package.build_case_package([self.record])

    def test_editing_a_case_keeps_what_it_said(self):
        url = f'/api/cases/{self.case.pk}/'
        old = self.case.police_station
        self.assertEqual(self.api.patch(url, {'police_station': 'Elsewhere PS'},
                                        format='json').status_code, 200)
        row = AuditLog.objects.filter(action=AuditLog.Action.CHANGE_CASE).latest('id')
        self.assertIn(f'police_station: {old} -> Elsewhere PS', row.detail)
        count = AuditLog.objects.filter(action=AuditLog.Action.CHANGE_CASE).count()
        self.api.patch(url, {'police_station': 'Elsewhere PS'}, format='json')
        self.assertEqual(AuditLog.objects.filter(action=AuditLog.Action.CHANGE_CASE).count(), count)

    @override_settings(EVIDENCE_ENCRYPTION='off')
    def test_a_file_with_our_own_header_is_refused_when_encryption_is_off(self):
        source = make_capture_file(content=crypto.MAGIC + b'x' * 100)
        with self.assertRaisesMessage(ValueError, 'EVIDENCE_ENCRYPTION'):
            self._ingest(source=source, exhibit_number='EX-H', collected_by=self.io)
        self.assertEqual(list(Path(self.record.stored_path).parent.glob('EX-H*')), [])


class Accounts(TestCase):
    def setUp(self):
        cache.clear()       # the registration limit counts across tests

    def apply(self, badge, username='new'):
        return APIClient().post('/api/auth/register/', {
            'username': username, 'email': f'{username}@dept.gov.in', 'first_name': 'N',
            'badge_id': badge, 'department': 'D', 'role': 'investigator',
            'password': 'Long-enough-9x', 'confirm_password': 'Long-enough-9x'}, format='json')

    def test_a_badge_that_reads_like_another_is_refused(self):
        self.assertEqual(self.apply('PSI-4521', 'first').status_code, 201)
        for badge in ('\u0420SI-4521', 'psi-4521', 'PSI 4521', 'PSI4521', 'PSI-4521\u200b', '-'):
            cache.clear()
            with self.subTest(badge=badge):
                response = self.apply(badge)
                self.assertEqual(response.status_code, 400)
                self.assertIn('badge_id', response.data)
        self.assertEqual(self.apply('PSI-4522').status_code, 201)

    def test_a_departed_officers_badge_is_not_given_out_again(self):
        officer = User.objects.create_user(username='gone', password=None, badge_id='PSI-7',
                                           is_approved=True, role='investigator')
        ingest_evidence(make_capture_file(), exhibit_number='EX-B', collected_by=officer)
        officer.delete()
        self.assertEqual(self.apply('PSI-7').status_code, 400)

    def test_the_first_administrator_can_sign_in(self):
        with mock.patch.dict(os.environ, {'DJANGO_SUPERUSER_PASSWORD': 'Long-enough-9x'}):
            call_command('createsuperuser', interactive=False, username='chief',
                         email='chief@dept.gov.in', badge_id='A-1', verbosity=0)
        chief = User.objects.get(username='chief')
        self.assertEqual((chief.role, chief.is_approved), ('admin', True))
        response = APIClient().post('/api/auth/login/', {
            'username': 'chief', 'password': 'Long-enough-9x'}, format='json')
        self.assertEqual(response.status_code, 200, response.data)


class WorkingCopies(SimpleTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patch = mock.patch.object(tempfile, 'tempdir', folder.name)
        patch.start()
        self.addCleanup(patch.stop)

    def age(self):
        old = time.time() - 3600
        for path in self.folder.iterdir():
            os.utime(path, (old, old))

    def test_a_copy_in_use_stays_and_a_discarded_one_goes(self):
        file, folder = scratch.new_file('.pcap'), scratch.new_folder('upload')
        Path(folder, 'upload.pcap').write_bytes(b'x')
        self.age()
        self.assertEqual(scratch.sweep(), 0)
        self.assertTrue(os.path.exists(file) and os.path.exists(folder))
        scratch.discard(file)
        scratch.discard(folder)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_what_a_killed_process_left_is_deleted(self):
        code = ('import sys, time; sys.path.insert(0, sys.argv[1])\n'
                'from evidence import scratch\n'
                'from pathlib import Path\n'
                'Path(scratch.new_file(".pcap")).write_bytes(b"plain")\n'
                'Path(scratch.new_folder("upload"), "upload.pcap").write_bytes(b"plain")\n'
                'print("ready", flush=True); time.sleep(60)')
        child = subprocess.Popen(
            [sys.executable, '-c', code, str(Path(__file__).resolve().parent.parent)],
            stdout=subprocess.PIPE, env={**os.environ, 'TMPDIR': str(self.folder)})
        self.assertEqual(child.stdout.readline(), b'ready\n')
        self.age()
        self.assertEqual(scratch.sweep(), 0)            # its owner is alive
        child.send_signal(signal.SIGKILL)
        child.wait()
        child.stdout.close()
        (self.folder / 'someone-elses').write_bytes(b'x')
        self.age()
        self.assertEqual(scratch.sweep(), 2)
        self.assertEqual([p.name for p in self.folder.iterdir()], ['someone-elses'])

    def test_a_copy_just_made_is_left_alone(self):
        (self.folder / (scratch.PREFIX + 'new')).write_bytes(b'x')
        self.assertEqual(scratch.sweep(), 0)
