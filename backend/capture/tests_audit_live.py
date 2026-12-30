# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173), live monitor and re-analysis.
"""
from datetime import timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from accounts.models import User

from . import service
from .detection import analyse_session
from .models import CaptureSession, Detection, Flow
from .tests_live_monitor import FakeSniffer, scan_packets


@override_settings(ALERT_MIN_SEVERITY='low')
class LiveFixture(TestCase):
    def setUp(self):
        FakeSniffer.instances.clear()
        self.windows, self.dispatched = [], []
        self.officer = User.objects.create_user(
            username='inv', password='x', badge_id='GP-7', is_approved=True,
            role=User.Role.INVESTIGATOR)

    def run_monitor(self, deliveries, on_window=None):
        pending = list(deliveries)

        def fake_sleep(_seconds):
            if pending:
                FakeSniffer.instances[-1].deliver(pending.pop(0))

        clock = {'now': 0.0}

        def fake_monotonic():
            clock['now'] += 0.01
            return clock['now']

        def record(findings, session=None, observer=None):
            self.dispatched.append([f.title for f in findings])
            return []

        def window(payload):
            self.windows.append(payload)
            if on_window:
                on_window(payload)

        with mock.patch.object(service, 'AsyncSniffer', FakeSniffer, create=True), \
             mock.patch('scapy.sendrecv.AsyncSniffer', FakeSniffer), \
             mock.patch('time.sleep', fake_sleep), \
             mock.patch('time.monotonic', fake_monotonic), \
             mock.patch('capture.alerting.dispatch', side_effect=record):
            return service.run_live_capture(
                interface='lo', duration=len(deliveries) * 0.01, window_seconds=0.01,
                home_net='10.0.0.0/8', name='audit', on_window=window)


class LiveTriage(LiveFixture):
    def test_a_decision_on_a_live_finding_survives_the_next_window(self):
        seen = []

        def on_window(payload):
            finding = Detection.objects.filter(rule_id='RECON_PORT_SCAN').first()
            if payload['window'] == 1:
                finding.triage_status = Detection.Triage.DISMISSED
                finding.reviewed_by = self.officer
                finding.reviewed_at = timezone.now()
                finding.review_note = 'our own scanner'
                finding.save()
            seen.append((payload['window'], finding.pk, finding.title, finding.triage_status))

        # The same scan, nothing new in later windows: the claim does not change.
        self.run_monitor([scan_packets(30), [], []], on_window)
        final = Detection.objects.get(rule_id='RECON_PORT_SCAN')
        self.assertEqual(final.triage_status, Detection.Triage.DISMISSED)


class LiveAlerts(LiveFixture):
    def test_one_continuing_scan_is_announced_once(self):
        growing = [scan_packets(30), scan_packets(10, start=1.0), scan_packets(10, start=2.0)]
        # ports 1-30, then 31-40, then 41-50: one source, one target, one scan
        for i, batch in enumerate(growing[1:], start=1):
            for j, packet in enumerate(batch):
                packet[TCP].dport = 30 + (i - 1) * 10 + 1 + j
                packet[TCP].sport = 60000 + i * 100 + j
        self.run_monitor(growing)
        alerts = [t for batch in self.dispatched for t in batch if 'Port scan' in t]
        self.assertEqual(len(alerts), 1)

    def test_one_open_channel_is_announced_once(self):
        def talk(start):
            out = []
            for k in range(10):
                t = start + k * 20
                a = IP(src='10.0.0.5', dst='203.0.113.9') / TCP(sport=40000, dport=4444, flags='PA') / Raw(b'x' * 40)
                b = IP(src='203.0.113.9', dst='10.0.0.5') / TCP(sport=4444, dport=40000, flags='PA') / Raw(b'y' * 40)
                a.time, b.time = t + (k % 3), t + 5
                out += [a, b]
            return out
        self.run_monitor([talk(0), talk(200), talk(400), talk(600)])
        alerts = [t for batch in self.dispatched for t in batch if 'Unidentified' in t]
        self.assertEqual(len(alerts), 1)


class CarriedDecisions(TestCase):
    """_write_findings matches a finding to an earlier one by (rule, subject, title) only."""

    def setUp(self):
        self.officer = User.objects.create_user(
            username='inv', password='x', badge_id='GP-7', is_approved=True,
            role=User.Role.INVESTIGATOR)
        self.session = CaptureSession.objects.create(
            name='s', source_type=CaptureSession.Source.PCAP, home_net='10.0.0.0/8',
            state=CaptureSession.State.COMPLETED)
        start = timezone.now()
        for i in range(3):
            Flow.objects.create(
                session=self.session, src_ip='10.0.0.5', dst_ip='203.0.113.9',
                initiator_ip='10.0.0.5', src_port=0, dst_port=8 * 256, protocol='ICMP',
                packets_sent=50, bytes_sent=50 * 900, avg_packet_size=900.0,
                payload_entropy=1.0 + i, first_seen=start + timedelta(minutes=10 * i),
                last_seen=start + timedelta(minutes=10 * i + 1), duration_seconds=60.0)

    def test_a_decision_is_not_copied_to_findings_nobody_reviewed(self):
        analyse_session(self.session, dispatch_alerts=False)
        found = list(self.session.detections.filter(rule_id='ICMP_TUNNEL_OVERSIZED').order_by('flow__first_seen'))
        first = found[0]
        first.triage_status = Detection.Triage.DISMISSED
        first.reviewed_by = self.officer
        first.reviewed_at = timezone.now()
        first.review_note = 'checked this one conversation: our monitoring probe'
        first.save()
        summary = analyse_session(self.session, dispatch_alerts=False)
        after = self.session.detections.filter(rule_id='ICMP_TUNNEL_OVERSIZED').order_by('flow__first_seen')
        self.assertEqual(after.filter(triage_status=Detection.Triage.DISMISSED).count(), 1)

    def test_two_different_decisions_both_survive(self):
        analyse_session(self.session, dispatch_alerts=False)
        found = list(self.session.detections.filter(rule_id='ICMP_TUNNEL_OVERSIZED').order_by('flow__first_seen'))
        for f, status in zip(found, (Detection.Triage.ESCALATED, Detection.Triage.DISMISSED)):
            f.triage_status = status
            f.reviewed_by = self.officer
            f.reviewed_at = timezone.now()
            f.review_note = f'decided {status}'
            f.save()
        analyse_session(self.session, dispatch_alerts=False)
        after = [f.triage_status for f in
                 self.session.detections.filter(rule_id='ICMP_TUNNEL_OVERSIZED').order_by('flow__first_seen')]
        self.assertEqual(after, ['escalated', 'dismissed', 'new'])
