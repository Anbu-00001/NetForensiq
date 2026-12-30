# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Live captures taken into evidence, live rows kept in place, newer feeds
replacing older ones, and dismissed findings (audit of 28 Dec 2026: bugs 20,
37 and 52, improvements 10, 12 and 13).
"""
import json
import os
import shutil
import tempfile
from datetime import date
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.utils import rdpcap

from accounts.models import User
from evidence.crypto import readable
from evidence.models import CustodyEvent, EvidenceRecord
from evidence.service import verify_custody_chain

from . import recorder, service
from .detection import analyse_session
from .models import CaptureSession, Detection, DNSRecord, Flow, IOCFeed
from .tests_audit_live import LiveFixture
from .tests_ioc import FEODO, write
from .tests_live_monitor import scan_packets


class Sealing(TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, True)
        settings = override_settings(EVIDENCE_ROOT=self.folder / 'store')
        settings.enable()
        self.addCleanup(settings.disable)
        self.officer = User.objects.create_user(
            username='inv', password=None, badge_id='GP-7', is_approved=True, role='investigator')
        self.packets = scan_packets(40)

    def capture(self, **over):
        def sniff(prn, stop_filter=None, **_ignored):
            for packet in self.packets:
                prn(packet)
                if stop_filter and stop_filter(packet):
                    break

        options = {'interface': 'lo', 'duration': 1, 'name': 'live', 'home_net': '10.0.0.0/8',
                   'user': self.officer, 'seal': {'provenance': 'seized', 'device_type': 'server'}}
        with mock.patch.object(service, 'sniff', sniff):
            return service.run_live_capture(**{**options, **over})[0]

    def test_the_exhibit_holds_the_packets_that_were_analysed(self):
        session = self.capture()
        record = session.evidence
        self.assertEqual((record.collected_by, record.provenance, record.device_type),
                         (self.officer, 'seized', 'server'))
        with readable(record.stored_path) as path:
            sealed = rdpcap(str(path))
        self.assertEqual([bytes(p) for p in sealed], [bytes(p) for p in self.packets])
        self.assertEqual(session.packet_count, len(sealed))
        self.assertIn('40 packets', record.acquisition_notes)
        self.assertEqual(verify_custody_chain(record), (True, []))
        entry = record.custody_events.get(action=CustodyEvent.Action.ANALYSED)
        self.assertIn(f'Findings: {session.detections.count()} ', entry.detail)

        # Read again from the exhibit, the same rules find the same things.
        again, _ = service.run_pcap_import(record.stored_path, evidence=record,
                                           home_net='10.0.0.0/8')
        titles = [sorted(s.detections.values_list('rule_id', 'title')) for s in (session, again)]
        self.assertTrue(titles[0])
        self.assertEqual(*titles)

    def test_nothing_is_kept_unless_asked(self):
        self.assertIsNone(self.capture(seal=None).evidence)
        self.assertFalse(EvidenceRecord.objects.exists())

    def test_packets_are_sealed_although_the_analysis_failed_and_no_analysis_is_entered(self):
        with mock.patch('capture.detection.RULES', [mock.Mock(side_effect=RuntimeError('boom'))]), \
                self.assertRaises(RuntimeError):
            self.capture()
        record = EvidenceRecord.objects.get()
        self.assertEqual(CaptureSession.objects.get().state, CaptureSession.State.FAILED)
        self.assertFalse(record.custody_events.filter(action='analysed').exists())

    def test_a_full_file_ends_the_capture_and_says_so(self):
        with mock.patch.object(recorder, 'MAX_BYTES', 500):
            session = self.capture()
        self.assertLess(session.packet_count, 40)
        self.assertIn('because the file reached', session.evidence.acquisition_notes)
        with readable(session.evidence.stored_path) as path:
            self.assertEqual(len(rdpcap(str(path))), session.packet_count)

    def test_packets_that_cannot_be_sealed_are_kept_and_named(self):
        with mock.patch('evidence.service.ingest_evidence', side_effect=OSError('disk full')), \
                self.assertRaises(recorder.SealingFailed):
            self.capture()
        message = CaptureSession.objects.get().error_message
        self.assertIn('disk full', message)
        path = message.split('unsealed, in ')[1].split('.pcap')[0] + '.pcap'
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        self.assertEqual(len(rdpcap(path)), 40)


class RowsInPlace(LiveFixture):
    def test_rows_keep_their_ids_and_a_late_answer_reaches_its_question(self):
        ask = IP(src='10.0.0.5', dst='10.0.0.1') / UDP(sport=5353, dport=53) / DNS(
            id=7, rd=1, qd=DNSQR(qname='site.example'))
        answer = IP(src='10.0.0.1', dst='10.0.0.5') / UDP(sport=53, dport=5353) / DNS(
            id=7, qr=1, qd=DNSQR(qname='site.example'),
            an=DNSRR(rrname='site.example', rdata='203.0.113.77'))
        # As they come off the wire: a packet only built has no counts filled in.
        ask, answer = IP(bytes(ask)), IP(bytes(answer))
        ask.time, answer.time = 100.0, 100.5
        seen = []

        def on_window(_payload):
            seen.append((sorted(Flow.objects.values_list('id', flat=True)),
                         list(DNSRecord.objects.values_list('id', 'response_ip'))))

        self.run_monitor([[ask], [answer], []], on_window)
        (first, unanswered), (second, answered) = seen[0], seen[1]
        self.assertEqual(first, second)
        self.assertEqual([r[1] for r in unanswered], [''])
        self.assertEqual(answered, [(unanswered[0][0], '203.0.113.77')])
        flow = Flow.objects.get()
        self.assertEqual(flow.packets_sent + flow.packets_received, 2)


class FeedVersions(TestCase):
    def load(self, text, day, name='Feodo'):
        return import_feed_on(text, day, name)

    def matched(self):
        session = CaptureSession.objects.create(name='c', source_type='pcap', state='completed',
                                                home_net='10.0.0.0/8')
        when = CaptureSession._meta.get_field('started_at') and session.started_at
        for host in ('203.0.113.50', '198.51.100.60'):
            Flow.objects.create(session=session, src_ip='10.0.0.5', dst_ip=host, src_port=50000,
                                dst_port=443, protocol='TCP', initiator_ip='10.0.0.5',
                                initiator_port=50000, first_seen=when, last_seen=when)
        analyse_session(session, dispatch_alerts=False)
        return set(session.detections.filter(rule_id='IOC_FEED_MATCH')
                   .values_list('flow__dst_ip', flat=True))

    def test_an_address_the_publisher_removed_stops_matching(self):
        old = self.load(FEODO, 1)
        self.assertEqual(self.matched(), {'203.0.113.50', '198.51.100.60'})
        self.load('\n'.join(line for line in FEODO.splitlines() if '198.51' not in line) + '\n', 2)
        self.assertEqual(self.matched(), {'203.0.113.50'})
        old.refresh_from_db()
        self.assertIsNotNone(old.retired_at)
        self.assertTrue(old.indicators.exists())        # still on record

    def test_an_older_version_is_refused_and_another_name_is_another_feed(self):
        self.load(FEODO, 5)
        with self.assertRaisesMessage(ValueError, 'newer version'):
            self.load(FEODO, 4)
        self.load(FEODO, 4, name='Other')
        self.assertEqual(IOCFeed.objects.filter(retired_at__isnull=True).count(), 2)


def import_feed_on(text, day, name):
    from .ioc import import_feed
    return import_feed(write(text), name=name, fmt=IOCFeed.Format.FEODO_IP,
                       retrieved_on=date(2026, 4, day))


class Dismissed(TestCase):
    def test_left_out_of_exports_and_listed_in_the_report(self):
        officer = User.objects.create_user(username='inv', password=None, badge_id='GP-7',
                                           is_approved=True, role='investigator')
        session = CaptureSession.objects.create(name='c', source_type='pcap', state='completed')
        for title, triage in (('kept', 'confirmed'), ('set aside', 'dismissed')):
            Detection.objects.create(
                session=session, rule_id='RECON_PORT_SCAN', title=title, category='recon',
                severity='high', severity_rank=3, confidence=0.5, rationale='r',
                subject_ip='10.0.0.5', triage_status=triage, reviewed_by=officer,
                review_note='our <own> scanner')
        api = APIClient()
        api.force_authenticate(officer)
        response = api.get(f'/api/sessions/{session.pk}/siem/?fmt=ecs')
        lines = b''.join(response.streaming_content).decode().splitlines()
        self.assertEqual(len([line for line in lines if json.loads(line)]), 1)
        self.assertNotIn('set aside', lines[0])
        self.assertEqual(response['X-NetForensiq-Dismissed-Left-Out'], '1')

        from evidence.certificate_pdf import _styles
        from evidence.investigation_report import _dismissed
        text = ' '.join(p.text for p in _dismissed(session, _styles()))
        self.assertIn('set aside', text)
        self.assertIn('Dismissed by inv', text)
        self.assertNotIn('kept', text)
