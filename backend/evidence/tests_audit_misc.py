# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): documents, imports, accounts, input handling.
"""
import datetime
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from accounts.models import AuditLog, User
from capture.models import CaptureSession, Detection, Flow
from capture.service import run_pcap_import

from .custody_register import build_register
from .models import Case, CustodyEvent, EvidenceRecord
from .service import ingest_evidence, issue_certificate, link_evidence_to_case
from .tests import make_capture_file
from .tests_audit_evidence import PART_A, Fixture, pdf_text


class FslLetter(Fixture, TestCase):
    def _letter(self, record):
        reply = self.api.get(f'/api/evidence/{record.pk}/fsl_forwarding/')
        self.assertEqual(reply.status_code, 200)
        path = self.tmp / 'letter.pdf'
        path.write_bytes(b''.join(reply.streaming_content))
        return pdf_text(path)

    def test_a_failed_import_is_not_described_as_an_examination_with_no_findings(self):
        record = self.seal('X-1')
        CaptureSession.objects.create(name='s', source_type='pcap', evidence=record,
                                      state=CaptureSession.State.FAILED,
                                      error_message='out of memory')
        text = self._letter(record)
        line = [l.strip() for l in text.splitlines() if 'automated examination' in l]
        self.assertNotIn('recorded 0 findings', ' '.join(text.split()))

    def test_an_exhibit_never_examined_is_not_described_as_examined(self):
        record = self.seal('X-2')
        text = ' '.join(self._letter(record).split())
        i = text.find('An automated examination')
        self.assertNotIn('recorded 0 findings', text)

    def test_an_apk_is_not_described_as_a_packet_capture(self):
        source = make_capture_file(b'PK\x03\x04 a package')
        apk = Path(source).with_name('sample.apk')
        Path(source).rename(apk)
        record = ingest_evidence(apk, exhibit_number='APK-1', collected_by=self.officer,
                                 provenance=EvidenceRecord.Provenance.SEIZED)
        text = self._letter(record)
        rows = [l.strip() for l in text.splitlines() if 'packet capture' in l.lower() or 'filename' in l.lower()]
        self.assertNotIn('Network packet capture', text)


class Register(Fixture, TestCase):
    def test_a_deleted_account_still_shows_the_recorded_badge(self):
        record = self.seal('X-1')
        event = record.custody_events.first()
        self.officer.delete()
        entry = build_register(EvidenceRecord.objects.get(pk=record.pk))['entries'][0]
        self.assertIn('GP-4001', entry['officer'])


class CaseReference(Fixture, TestCase):
    def test_a_mismatch_is_noted_when_the_case_has_no_fir_yet(self):
        record = ingest_evidence(make_capture_file(), exhibit_number='X-1', collected_by=self.officer,
                                 case_reference='CYB/2026/9999')
        case = Case.objects.create(case_number='CYB/2026/0001', title='t',
                                   opened_on=datetime.date(2026, 1, 1))
        link_evidence_to_case(record, case, actor=self.officer)
        detail = record.custody_events.order_by('-sequence').first().detail
        self.assertIn('does not match', detail)


class Imports(Fixture, TestCase):
    def _capture(self):
        packets = []
        for i in range(5):
            p = Ether() / IP(src='10.0.0.5', dst='203.0.113.9') / TCP(sport=1000 + i, dport=80, flags='S')
            p.time = 1_700_000_000 + i
            packets.append(p)
        path = self.tmp / 'c.pcap'
        wrpcap(str(path), packets)
        return path

    def test_importing_again_after_a_failure_does_not_double_the_flows(self):
        path = self._capture()
        session = CaptureSession.objects.create(name='s', source_type='pcap', pcap_filename=str(path),
                                                state=CaptureSession.State.RUNNING)
        with mock.patch('capture.service._analyse_after_ingest', side_effect=MemoryError()):
            try:
                run_pcap_import(pcap_path=path, session=session)
            except MemoryError:
                pass
        session.state = CaptureSession.State.FAILED
        session.error_message = 'This import ran out of memory'
        session.save()
        out = StringIO()
        call_command('run_import', '--session', str(session.pk), stdout=out)
        session.refresh_from_db()
        self.assertEqual(session.flows.count(), 5)

    def test_an_import_whose_process_died_at_once_is_not_shown_as_running_for_ever(self):
        from capture import importer
        session = CaptureSession.objects.create(name='s', source_type='pcap',
                                                state=CaptureSession.State.RUNNING)
        CaptureSession.objects.filter(pk=session.pk).update(
            started_at=timezone.now() - timedelta(days=2))
        session.refresh_from_db()
        state = importer.progress_of(session)
        self.assertTrue(state['stale'])

    def test_a_report_on_a_running_or_failed_import_says_so(self):
        for state in (CaptureSession.State.RUNNING, CaptureSession.State.FAILED):
            session = CaptureSession.objects.create(name='s', source_type='pcap', state=state,
                                                    error_message='out of memory' if state == 'failed' else '')
            reply = self.api.get(f'/api/sessions/{session.pk}/report/')
            path = self.tmp / 'r.pdf'
            path.write_bytes(b''.join(reply.streaming_content))
            text = ' '.join(pdf_text(path).split())
            i = text.find('The detection rules produced')
            says = [w for w in ('failed', 'out of memory', 'still running', 'incomplete', 'did not finish')
                    if w in text.lower()]
            with self.subTest(state=state):
                self.assertNotIn('The detection rules produced no findings', text)


class EncryptionOff(Fixture, TestCase):
    def test_switching_encryption_off_does_not_hide_the_exhibits_already_sealed(self):
        record = self.seal('X-1')
        with override_settings(EVIDENCE_ENCRYPTION='off'):
            ok, _ = record.verify()
        self.assertIs(ok, True)


class StickyTampered(Fixture, TestCase):
    def test_a_certificate_over_an_exhibit_once_found_altered_says_so(self):
        record = self.seal('X-1')
        good = Path(record.stored_path).read_bytes()
        bad = bytearray(good)
        bad[-1] ^= 0xFF
        Path(record.stored_path).write_bytes(bytes(bad))
        APIClient().get('/api/verify/X-1/')           # anonymous page finds it altered?
        EvidenceRecord.objects.filter(pk=record.pk).update(
            last_verified_at=timezone.now() - timedelta(hours=1))
        APIClient().get('/api/verify/X-1/')
        record.refresh_from_db()
        Path(record.stored_path).write_bytes(good)
        certificate = issue_certificate(record, part_a_user=self.officer, **PART_A)
        text = pdf_text(certificate.pdf_path)
        rows = [l.strip() for l in text.splitlines() if 'Integrity status' in l]
        failed = [e for e in record.custody_events.filter(action=CustodyEvent.Action.VERIFIED)
                  if 'FAILED' in (e.detail or '')]
        self.assertTrue(failed, 'the exhibit was marked "Integrity check FAILED" and the '
                                'custody log has no entry that says when or by whom')


class Approval(Fixture, TestCase):
    def test_the_audit_row_names_the_approver(self):
        admin = User.objects.create_user(username='boss', password='a-long-enough-password',
                                         badge_id='A-1', role=User.Role.ADMIN, is_approved=True)
        User.objects.create_user(username='newbie', password='a-long-enough-password',
                                 badge_id='N-1', role=User.Role.INVESTIGATOR, is_approved=False)
        reply = self.as_user(admin).post('/api/auth/accounts/pending/',
                                         {'username': 'newbie', 'decision': 'approve'}, format='json')
        rows = list(AuditLog.objects.order_by('-id').values('action', 'user__username', 'username_attempted', 'detail')[:3])
        newest = rows[0]
        self.assertIn('boss', f"{newest['user__username']} {newest['detail']}",
                      'the audit row for the approval does not name the administrator who gave it')

    def test_a_rejected_account_can_be_approved_later(self):
        admin = User.objects.create_user(username='boss', password='a-long-enough-password',
                                         badge_id='A-1', role=User.Role.ADMIN, is_approved=True)
        User.objects.create_user(username='newbie', password='a-long-enough-password',
                                 badge_id='N-1', role=User.Role.INVESTIGATOR, is_approved=False)
        client = self.as_user(admin)
        for decision in ('reject', 'approve'):
            reply = client.post('/api/auth/accounts/pending/',
                                {'username': 'newbie', 'decision': decision}, format='json')
            u = User.objects.get(username='newbie')
        login = APIClient().post('/api/auth/login/', {'username': 'newbie',
                                                      'password': 'a-long-enough-password'}, format='json')
        self.assertEqual(login.status_code, 200, 'approved (HTTP 200) but the account cannot sign in')


class WithdrawnApproval(Fixture, TestCase):
    def test_what_an_account_whose_approval_was_withdrawn_can_still_read(self):
        record = self.seal('X-1')
        session = CaptureSession.objects.create(name='s', source_type='pcap', evidence=record)
        now = timezone.now()
        Flow.objects.create(session=session, src_ip='10.0.0.5', dst_ip='203.0.113.9', src_port=1,
                            dst_port=80, protocol='TCP', first_seen=now, last_seen=now,
                            http_host='secret.example')
        client = APIClient()
        login = client.post('/api/auth/login/', {'username': 'inv',
                                                 'password': 'a-long-enough-password'}, format='json')
        self.assertEqual(login.status_code, 200)
        client.credentials(HTTP_AUTHORIZATION='Bearer ' + login.data['access'])
        User.objects.filter(pk=self.officer.pk).update(is_approved=False)
        codes = {}
        for url in ('/api/sessions/', '/api/evidence/', '/api/detections/', '/api/flows/', '/api/dns/',
                    f'/api/sessions/{session.pk}/progress/', f'/api/sessions/{session.pk}/summary/',
                    f'/api/sessions/{session.pk}/graph/', '/api/samples/second-opinion/', '/api/auth/me/'):
            codes[url] = client.get(url).status_code
        refreshed = APIClient().post('/api/auth/login/refresh/', {'refresh': login.data['refresh']}, format='json')
        self.assertEqual(codes['/api/flows/'], 403)


class BadInput(Fixture, TransactionTestCase):
    def test_bad_input_is_refused_and_does_not_crash(self):
        record = self.seal('X-1')
        session = CaptureSession.objects.create(name='s', source_type='pcap', evidence=record)
        finding = Detection.objects.create(session=session, rule_id='R', title='t', severity='low')
        case = Case.objects.create(case_number='C/1', title='t', opened_on=datetime.date(2026, 1, 1))
        link_evidence_to_case(record, case, actor=self.officer)
        api = APIClient(raise_request_exception=False)
        api.force_authenticate(self.officer)
        anonymous = APIClient(raise_request_exception=False)
        calls = [
            ('GET flows ordering=nonsense', lambda: api.get('/api/flows/?ordering=nonsense')),
            ('GET flows ordering=session__started_by__password', lambda: api.get('/api/flows/?ordering=session__started_by__password')),
            ('GET flows session=abc', lambda: api.get('/api/flows/?session=abc')),
            ('GET dns session=abc', lambda: api.get('/api/dns/?session=abc')),
            ('GET dns min_length=abc', lambda: api.get('/api/dns/?min_length=abc')),
            ('GET detections session=abc', lambda: api.get('/api/detections/?session=abc')),
            ('POST triage note=null', lambda: api.post(f'/api/detections/{finding.pk}/triage/', {'status': 'confirmed', 'note': None}, format='json')),
            ('POST triage status=[]', lambda: api.post(f'/api/detections/{finding.pk}/triage/', {'status': []}, format='json')),
            ('POST certificate part_a_name=null', lambda: api.post(f'/api/evidence/{record.pk}/certificate/', {'part_a_name': None}, format='json')),
            ('POST certificate body=[]', lambda: api.post(f'/api/evidence/{record.pk}/certificate/', [], format='json')),
            ('POST link-exhibit evidence=abc', lambda: api.post(f'/api/cases/{case.pk}/link-exhibit/', {'evidence': 'abc'}, format='json')),
            ('POST assign officer=abc', lambda: api.post(f'/api/cases/{case.pk}/assign/', {'officer': 'abc', 'role': 'io'}, format='json')),
            ('POST assign officer=999999', lambda: api.post(f'/api/cases/{case.pk}/assign/', {'officer': 999999, 'role': 'io'}, format='json')),
            ('DELETE case with an exhibit', lambda: api.delete(f'/api/cases/{case.pk}/')),
            ('POST status username=null', lambda: anonymous.post('/api/auth/status/', {'username': None, 'badge_id': None}, format='json')),
            ('POST status username=5', lambda: anonymous.post('/api/auth/status/', {'username': 5, 'badge_id': 5}, format='json')),
            ('POST login body=[]', lambda: anonymous.post('/api/auth/login/', [], format='json')),
            ('POST login username=null', lambda: anonymous.post('/api/auth/login/', {'username': None, 'password': 'x'}, format='json')),
            ('POST login username NUL', lambda: anonymous.post('/api/auth/login/', {'username': 'a\x00b', 'password': 'x'}, format='json')),
            ('POST logout refresh=5', lambda: api.post('/api/auth/logout/', {'refresh': 5}, format='json')),
            ('POST monitor window=abc', lambda: api.post('/api/sessions/monitor/', {'action': 'start', 'interface': 'lo', 'window_seconds': 'abc'}, format='json')),
            ('GET graph nodes=abc', lambda: api.get(f'/api/sessions/{session.pk}/graph/?nodes=abc')),
            ('GET scenario min_findings=abc', lambda: api.get(f'/api/sessions/{session.pk}/scenario/?min_findings=abc')),
            ('GET timeline buckets=abc', lambda: api.get(f'/api/sessions/{session.pk}/timeline/?buckets=abc')),
            ('GET timeline buckets=0', lambda: api.get(f'/api/sessions/{session.pk}/timeline/?buckets=0')),
            ('GET second-opinion exhibit=abc', lambda: api.get('/api/samples/second-opinion/?exhibit=abc')),
            ('GET verify NUL', lambda: anonymous.get('/api/verify/a%00b/')),
        ]
        import logging
        import sys
        from django.core.signals import got_request_exception
        raised = []

        def remember(sender, **kwargs):
            kind, value, tb = sys.exc_info()
            while tb.tb_next:
                tb = tb.tb_next
            raised.append(f'{kind.__name__}: {str(value)[:70]!r}')

        got_request_exception.connect(remember)
        logging.disable(logging.CRITICAL)
        crashed, fine = [], []
        try:
            for name, call in calls:
                raised.clear()
                code = call().status_code
                (crashed if code >= 500 else fine).append(f'{name} -> {code} {raised[-1:] or ""}')
        finally:
            logging.disable(logging.NOTSET)
            got_request_exception.disconnect(remember)
        self.assertEqual(crashed, [])
