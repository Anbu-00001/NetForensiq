# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): phone capture, demo seeding, alerts,
SIEM export, feeds, host summaries.
"""
import io
import os
import socket
from datetime import date
from unittest import mock

from django.core.management import call_command
from django.test import override_settings
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from evidence.models import CustodyEvent, EvidenceRecord, Section63Certificate
from evidence.service import ingest_evidence

from .models import Detection, IOCFeed
from .tests_audit_ports import ABOVE, CLIENT, PortsFixture as Base, connection, tcp


class PhoneCapture(Base):
    def test_capture_phone_seals_what_it_captured(self):
        """Its help says: "Capture a tethered phone's traffic, seal it, and analyse it." """
        packets = []
        for i in range(5):
            packets += connection(ABOVE, 50000 + i, 443, 1_700_000_000 + i)

        def fake_sniff(prn=None, **kwargs):
            for p in packets:
                prn(p)

        out = io.StringIO()
        with mock.patch('capture.service.sniff', fake_sniff), \
                mock.patch('capture.privileges.can_capture', return_value=(True, '')), \
                mock.patch('capture.management.commands.capture_phone.find_tethered_interface',
                           return_value=('usb0', 'Tethered device on usb0.')):
            call_command('capture_phone', duration=1, provenance='seized', case='CR-1/2026', fir='FIR 12/2026',
                         seized_from='R. Shah', officer='inv', stdout=out)
        self.assertEqual(EvidenceRecord.objects.count(), 1)


class SeedDemo(Base):
    def test_seeding_a_demo_leaves_real_exhibits_alone(self):
        path = self.tmp / 'real.pcap'
        from scapy.utils import wrpcap
        wrpcap(str(path), connection(ABOVE, 50000, 443, 1_700_000_000))
        real = ingest_evidence(path, exhibit_number='REAL-1', collected_by=self.officer,
                               provenance=EvidenceRecord.Provenance.SEIZED)
        before = CustodyEvent.objects.filter(evidence=real).count()
        cwd = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, cwd)
        with override_settings(ALLOWED_HOSTS=['localhost', '127.0.0.1'], BASE_DIR=self.tmp):
            call_command('seed_demo', synthetic_only=True, skip_analysis=True, stdout=io.StringIO())
        real.refresh_from_db()
        self.assertIsNone(real.case)
        self.assertEqual(Section63Certificate.objects.filter(evidence=real).count(), 0)


class Alerts(Base):
    def test_a_truncated_batch_that_arrived_is_recorded_as_delivered(self):
        from . import alerting
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(('127.0.0.1', 0))
        self.addCleanup(receiver.close)
        session = self.load(connection(ABOVE, 50000, 443, 1_700_000_000))
        found = [Detection.objects.create(session=session, rule_id='X', title=f't{i}', category='c',
                                          severity='high', method='rule', confidence=1, subject_ip=CLIENT)
                 for i in range(101)]
        with override_settings(ALERT_SYSLOG_HOST='127.0.0.1', ALERT_SYSLOG_PORT=receiver.getsockname()[1],
                               ALERT_SYSLOG_PROTOCOL='udp', ALERT_WEBHOOK_URL='', ALERT_MIN_SEVERITY='high'):
            result = alerting.dispatch(found, session=session)[0]
        self.assertTrue(result.ok)


class Export(Base):
    def _tunnel(self, parent):
        packets = []
        for i in range(12):
            name = os.urandom(30).hex().encode()[:60]
            label = lambda b: bytes([len(b)]) + b
            query = label(name) + b''.join(label(p) for p in parent) + b'\x00' + b'\x00\x01\x00\x01'
            raw = i.to_bytes(2, 'big') + b'\x01\x00\x00\x01' + b'\x00' * 6 + query
            p = Ether() / IP(src=CLIENT, dst='192.168.1.1') / UDP(sport=40000 + i, dport=53) / raw
            p.time = 1_700_000_000 + i
            packets.append(p)
        return self.load(packets)

    def test_one_finding_is_one_line(self):
        from .siem import export
        session = self._tunnel([b'x\n<130>1 2026-12-28T00:00:00Z fw01 kernel - - - DENIED', b'com'])
        findings = list(session.detections.filter(rule_id='DNS_TUNNEL_LONG_LABEL'))
        self.assertTrue(findings, 'the tunnel rule did not fire, so this shows nothing')
        lines = {}
        for fmt in ('cef', 'syslog', 'ecs'):
            text = ''.join(export(findings, fmt))
            lines[fmt] = len(text.splitlines())
        self.assertEqual(lines, dict.fromkeys(lines, len(findings)))

    def test_an_ssh_upload_is_not_called_unencrypted(self):
        from .attack_mapping import classify
        t = 1_700_000_000
        packets = connection(ABOVE, 52000, 22, t, up=b'SSH-2.0-OpenSSH_9.6\r\n', down=b'SSH-2.0-OpenSSH_9.6\r\n')
        for i in range(400):
            packets.append(tcp(CLIENT, 52000, ABOVE, 22, t + 1 + i * .01, 'A', os.urandom(1400), seq=100 + 1400 * i))
        d = self.load(packets).detections.get(rule_id='EXFIL_VOLUME_ASYMMETRY')
        names = [f"{x['id']} {x['name']}" for x in classify(d)]
        self.assertFalse(any('Unencrypted' in n for n in names))


class Feeds(Base):
    def feed(self, text, fmt, name='F'):
        from .ioc import import_feed
        path = self.tmp / f'{name}.txt'
        path.write_text(text)
        return import_feed(path, name=name, fmt=fmt, retrieved_on=date(2023, 11, 1))

    def test_a_listed_name_is_matched_when_the_request_names_a_port(self):
        self.feed('evil.example\n', IOCFeed.Format.PLAIN_DOMAIN)
        found = {}
        for host in ('evil.example', 'evil.example:8080'):
            port = 8080 if ':' in host else 80
            session = self.load(connection(ABOVE, 50000, port, 1_700_000_000,
                                           up=f'GET /a HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode()))
            found[host] = session.detections.filter(rule_id='IOC_FEED_MATCH').count()
        self.assertEqual(found, {'evil.example': 1, 'evil.example:8080': 1})

    def test_an_ipv6_entry_matches_however_the_feed_writes_it(self):
        from scapy.layers.inet import TCP
        from scapy.layers.inet6 import IPv6
        found = {}
        for written in ('2001:db8::1', '2001:0DB8:0:0:0:0:0:1'):
            IOCFeed.objects.all().delete()
            self.feed(written + '\n', IOCFeed.Format.PLAIN_IP)
            p = Ether() / IPv6(src='fd00::5', dst='2001:db8::1') / TCP(sport=50000, dport=443, flags='S')
            p.time = 1_700_000_000
            found[written] = self.load([p], home='fd00::/8').detections.filter(rule_id='IOC_FEED_MATCH').count()
        self.assertEqual(set(found.values()), {1})

    def test_a_shared_hosting_name_from_urlhaus_does_not_flag_every_visitor(self):
        row = '"1","2023-10-30 10:00:00","https://github.com/someone/x/raw/main/a.exe","online","","malware_download","exe","https://urlhaus.abuse.ch/url/1/","r"\n'
        feed = self.feed(row, IOCFeed.Format.URLHAUS, name='URLhaus')
        query = lambda n, i: (i.to_bytes(2, 'big') + b'\x01\x00\x00\x01' + b'\x00' * 6 +
                              b''.join(bytes([len(p)]) + p for p in n.split(b'.')) + b'\x00\x00\x01\x00\x01')
        p = Ether() / IP(src=CLIENT, dst='192.168.1.1') / UDP(sport=40000, dport=53) / query(b'api.github.com', 1)
        p.time = 1_700_000_000
        ds = self.load([p]).detections.filter(rule_id='IOC_FEED_MATCH')
        self.assertEqual(ds.count(), 0)


class Hosts(Base):
    def test_a_web_server_two_machines_used_is_not_called_a_gateway(self):
        from .hosts import profile_hosts
        packets = connection(ABOVE, 50000, 443, 1_700_000_000)
        for p in connection(ABOVE, 50001, 443, 1_700_000_100):
            q = p.copy()
            if q[IP].src == CLIENT: q[IP].src = '192.168.1.51'
            if q[IP].dst == CLIENT: q[IP].dst = '192.168.1.51'
            q.time = p.time
            packets.append(q)
        result = profile_hosts(self.load(packets))
        hosts = result['hosts'] if isinstance(result, dict) else result[0]
        row = next(h for h in hosts if h['ip'] == ABOVE)
        self.assertNotEqual(row['role'], 'gateway')

    def test_a_host_whose_findings_were_all_dismissed_is_not_described_as_implicated(self):
        from .hosts import profile_hosts
        from .scenario import reconstruct
        session = self.beacon(ABOVE)
        Detection.objects.create(session=session, rule_id='EXFIL_VOLUME_ASYMMETRY', title='9 MB outbound', category='exfiltration',
                                 severity='high', method='rule', confidence=1, subject_ip=CLIENT, flow=session.flows.first())
        session.detections.update(triage_status='dismissed', review_note='backup server, confirmed')
        result = profile_hosts(session)
        hosts = result['hosts'] if isinstance(result, dict) else result[0]
        row = next(h for h in hosts if h['ip'] == CLIENT)
        story = reconstruct(session)['hosts']
        self.assertFalse(story)
