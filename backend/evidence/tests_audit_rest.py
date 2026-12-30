# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): export after a cut, public check, live capture states.
"""
import json
from unittest import mock

from django.test import TestCase

from capture import service as capture_service
from capture.alerting import DeliveryResult
from capture.models import CaptureSession
from capture.tests_audit_live import LiveFixture
from capture.tests_live_monitor import FakeSniffer, scan_packets

from .case_package import verify_package
from rest_framework.test import APIClient

from .models import CustodyEvent, EvidenceRecord
from .posture import capture_heartbeat
from .service import record_custody
from .tests_audit_evidence import PART_A, Fixture


class ExportAfterACut(Fixture, TestCase):
    def test_a_package_exported_after_the_log_was_cut_does_not_verify(self):
        record = self.seal('X-1')
        record_custody(record, CustodyEvent.Action.TRANSFERRED, actor=self.officer,
                       detail='handed to an unauthorised person')
        record.custody_events.order_by('-sequence').first().delete()
        reply = self.api.post(f'/api/evidence/{record.pk}/package/')
        text = reply.content.decode()
        events = json.loads(json.loads(text)['manifest_json'])['exhibits'][0]['custody']['events']
        report = verify_package(text)
        self.assertFalse(report['ok'], 'the package verifies although an entry was cut off the end')


class PublicVerify(Fixture, TestCase):
    def test_a_number_is_answered_with_that_exhibit_and_no_other(self):
        first, second = self.seal('EX-7', b'the first capture'), self.seal('ex-7', b'another capture')
        answers = {}
        for asked in ('EX-7', 'ex-7'):
            body = self.api.get(f'/api/verify/{asked}/').json()
            answers[asked] = body['exhibit_number']
        self.assertNotEqual(first.sha256_hash, second.sha256_hash)
        self.assertEqual(answers, {'EX-7': 'EX-7', 'ex-7': 'ex-7'})


class ReferenceBanner(Fixture, TestCase):
    def test_an_origin_note_with_a_less_than_sign_does_not_stop_the_certificate(self):
        record = self.seal('REF-1')
        EvidenceRecord.objects.filter(pk=record.pk).update(
            provenance='reference', provenance_detail='Published capture, taken with snaplen <a 96 b> by <someone@example.org>')
        reply = APIClient(raise_request_exception=False)
        reply.force_authenticate(self.officer)
        answer = reply.post(f'/api/evidence/{record.pk}/certificate/', PART_A, format='json')
        self.assertEqual(answer.status_code, 201)


class LiveStates(LiveFixture):
    def test_a_running_watch_is_reported_as_running(self):
        seen = []

        def on_window(payload):
            s = CaptureSession.objects.get()
            seen.append((payload['window'], s.state, capture_heartbeat()['running']))
        self.run_monitor([scan_packets(5), scan_packets(5, start=1.0), []], on_window)
        self.assertTrue(all(row[2] for row in seen))

    def test_reading_a_file_is_not_reported_as_recording(self):
        CaptureSession.objects.create(name='import of a file', source_type='pcap', state='running')
        beat = capture_heartbeat()
        self.assertFalse(beat['running'])

    def test_a_live_capture_whose_analysis_failed_is_not_marked_completed(self):
        class OneShot(FakeSniffer):
            pass

        def sniff(prn=None, **_):
            for p in scan_packets(40):
                prn(p)
        with mock.patch.object(capture_service, 'sniff', sniff), \
             mock.patch('capture.detection.analyse_session', side_effect=RuntimeError('a rule crashed')):
            try:
                capture_service.run_live_capture(interface='lo', duration=1, name='one shot')
            except RuntimeError as exc:
                pass
        s = CaptureSession.objects.get()
        self.assertNotEqual(s.state, CaptureSession.State.COMPLETED)

    def test_an_alert_that_could_not_be_delivered_is_tried_again(self):
        sent = []

        def refuse_once(findings, session=None, observer=None):
            sent.append([f.title for f in findings])
            return [DeliveryResult('syslog', 'siem:514/tcp', len(findings), 0, 'Connection refused')]
        real = mock.patch
        pending = [scan_packets(40), [], []]

        def fake_sleep(_):
            if pending:
                FakeSniffer.instances[-1].deliver(pending.pop(0))
        clock = {'now': 0.0}

        def fake_monotonic():
            clock['now'] += 0.01
            return clock['now']
        with real.object(capture_service, 'AsyncSniffer', FakeSniffer, create=True), \
             real('scapy.sendrecv.AsyncSniffer', FakeSniffer), real('time.sleep', fake_sleep), \
             real('time.monotonic', fake_monotonic), real('capture.alerting.dispatch', side_effect=refuse_once):
            capture_service.run_live_capture(interface='lo', duration=0.03, window_seconds=0.01,
                                             home_net='10.0.0.0/8', name='audit', on_window=self.windows.append)
        self.assertGreater(len(sent), 1)
