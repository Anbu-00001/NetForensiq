# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): conversations read back from an exhibit.
"""
import struct
import tempfile
from pathlib import Path

from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from accounts.models import User
from evidence.models import EvidenceRecord
from evidence.service import ingest_evidence

from .service import run_pcap_import

C, S = '10.0.0.5', '203.0.113.9'


class Conversation:
    """A TCP conversation written segment by segment, both directions acknowledged."""

    def __init__(self, sport, dport, start, isn=1000, syn=True):
        self.packets, self.sport, self.dport, self.t = [], sport, dport, start
        self.seq = {'c': isn, 's': isn + 500_000}
        if syn:
            self._send('c', b'', 'S'); self.seq['c'] += 1
            self._send('s', b'', 'SA'); self.seq['s'] += 1
            self._send('c', b'', 'A')

    def _send(self, who, data, flags='PA'):
        other = 's' if who == 'c' else 'c'
        src, dst, sp, dp = (C, S, self.sport, self.dport) if who == 'c' else (S, C, self.dport, self.sport)
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, seq=self.seq[who] % 2**32,
                                               ack=self.seq[other] % 2**32, flags=flags)
        if data:
            p = p / Raw(data)
        p.time = self.t
        self.t += 0.05
        self.packets.append(p)
        self.seq[who] += len(data)

    def client(self, data):
        self._send('c', data); return self

    def server(self, data):
        self._send('s', data); return self


class Fixture(TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        for setting in (override_settings(EVIDENCE_ROOT=self.tmp / 'store', EVIDENCE_ENCRYPTION='off'),):
            setting.enable()
            self.addCleanup(setting.disable)
        self.officer = User.objects.create_user(
            username='inv', password='x', badge_id='GP-7', is_approved=True, role=User.Role.INVESTIGATOR)
        self.api = APIClient()
        self.api.force_authenticate(self.officer)

    def load(self, *conversations):
        packets = sorted((p for c in conversations for p in c.packets), key=lambda p: float(p.time))
        path = self.tmp / 'c.pcap'
        wrpcap(str(path), packets)
        record = ingest_evidence(path, exhibit_number='X-1', collected_by=self.officer,
                                 provenance=EvidenceRecord.Provenance.SEIZED)
        session, _ = run_pcap_import(record.stored_path, evidence=record, home_net='10.0.0.0/8')
        return session

    def transcript(self, flow):
        reply = self.api.get(f'/api/flows/{flow.pk}/transcript/')
        self.assertEqual(reply.status_code, 200, reply.data)
        return reply.data


class PortReuse(Fixture):
    def test_each_conversation_is_read_back_as_itself(self):
        first = Conversation(50000, 80, 1_700_000_000, isn=1000)
        first.client(b'GET /first-visit HTTP/1.1\r\nHost: one.example\r\n\r\n').server(b'HTTP/1.1 200 OK\r\n\r\nA')
        second = Conversation(50000, 80, 1_700_000_000 + 3600, isn=900_000)
        second.client(b'GET /second-visit HTTP/1.1\r\nHost: two.example\r\n\r\n').server(b'HTTP/1.1 200 OK\r\n\r\nB')
        session = self.load(first, second)
        flows = list(session.flows.order_by('first_seen'))
        seen = []
        for f in flows:
            t = self.transcript(f)
            seen.append(t['request'].get('target'))
        self.assertEqual(seen, ['/first-visit', '/second-visit'])


class Ftp(Fixture):
    def _ftp(self):
        c = Conversation(50001, 21, 1_700_000_000)
        c.server(b'220 ready\r\n').client(b'USER admin\r\n').server(b'331 password\r\n')
        c.client(b'PASS wrong\r\n').server(b'530 Login incorrect\r\n')
        c.client(b'RETR payroll.xls\r\n').server(b'550 Permission denied\r\n')
        return self.transcript(self.load(c).flows.get())

    def test_a_refused_login_and_a_refused_download_are_not_reported_as_done(self):
        t = self._ftp()
        self.assertEqual((t['accounts_used'], t['files_transferred']), ([], []))

    def test_commands_and_replies_are_in_the_order_they_were_sent(self):
        t = self._ftp()
        order = [e.get('command') or e['code'] for e in t['events']]
        self.assertEqual(order, ['220', 'USER', '331', 'PASS', '530', 'RETR', '550'])


class HttpKeepAlive(Fixture):
    def test_later_requests_on_the_same_connection_are_not_left_out_silently(self):
        c = Conversation(50002, 80, 1_700_000_000)
        c.client(b'GET /index.html HTTP/1.1\r\nHost: h.example\r\n\r\n')
        c.server(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
        c.client(b'POST /upload HTTP/1.1\r\nHost: h.example\r\nAuthorization: Basic YWRtaW46c2VjcmV0\r\n'
                 b'Content-Length: 4\r\n\r\ndata')
        c.server(b'HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n')
        t = self.transcript(self.load(c).flows.get())
        self.assertTrue('/upload' in str(t) or 'request' in ' '.join(t['caveats']).lower())
        self.assertTrue(t['credentials_in_the_clear'])


class MidStream(Fixture):
    def test_an_earlier_segment_arriving_second_is_not_a_four_gigabyte_gap(self):
        c = Conversation(50003, 80, 1_700_000_000, syn=False)
        c.client(b'GET /a HTTP/1.1\r\n').client(b'Host: h.example\r\n\r\n').server(b'HTTP/1.1 200 OK\r\n\r\n')
        c.packets[0].time, c.packets[1].time = c.packets[1].time, c.packets[0].time   # reordered in transit
        t = self.transcript(self.load(c).flows.get())
        self.assertFalse(any('missing' in line for line in t['caveats']))


def client_hello(name, padding):
    """A TLS 1.3 ClientHello with a key share of `padding` bytes."""
    def ext(kind, body):
        return struct.pack('!HH', kind, len(body)) + body
    host = name.encode()
    sni = ext(0, struct.pack('!HBH', len(host) + 3, 0, len(host)) + host)
    versions = ext(43, b'\x02\x03\x04')
    share = ext(51, struct.pack('!HHH', padding + 4, 0x11EC, padding) + b'\x55' * padding)
    exts = share + versions + sni
    body = (b'\x03\x03' + b'\x11' * 32 + b'\x00' + struct.pack('!H', 2) + b'\x13\x01' + b'\x01\x00'
            + struct.pack('!H', len(exts)) + exts)
    handshake = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(handshake)) + handshake


class SplitClientHello(Fixture):
    def _sni(self, share):
        hello = client_hello('malware-c2.example', share)
        c = Conversation(50004, 443, 1_700_000_000)
        for i in range(0, len(hello), 1460):
            c.client(hello[i:i + 1460])
        c.server(b'\x16\x03\x03\x00\x02ab')
        flow = self.load(c).flows.get()
        return len(hello), flow.tls_sni, flow.ja4_fingerprint

    def test_a_hello_that_fits_one_segment(self):
        size, sni, ja4 = self._sni(32)
        self.assertEqual(sni, 'malware-c2.example')

    def test_a_hello_with_a_post_quantum_key_share(self):
        size, sni, ja4 = self._sni(1216)        # X25519MLKEM768 client share: 1184 + 32 bytes
        self.assertEqual(sni, 'malware-c2.example')

    def test_a_hello_split_over_two_segments(self):
        size, sni, ja4 = self._sni(1700)
        self.assertEqual(sni, 'malware-c2.example')


class RetransmittedSyn(Fixture):
    """processor._starts_new_flow calls any SYN on a used tuple a new connection."""

    def _beacon(self, retransmit, attempts=40):
        """A host calling a dead controller once a minute from a fresh port."""
        packets = []
        for i in range(attempts):
            t = 1_700_000_000 + i * 60
            for delay in ((0, 1, 3, 7) if retransmit else (0,)):    # Linux: 1 s, then doubling
                p = Ether() / IP(src=C, dst=S) / TCP(sport=40000 + i, dport=8443, seq=77 + i, flags='S')
                p.time = t + delay
                packets.append(p)
        holder = Conversation(1, 1, 0, syn=False)
        holder.packets = packets
        session = self.load(holder)
        return session.flows.count(), sorted(session.detections.values_list('rule_id', flat=True))

    def test_a_beacon_to_a_dead_server_is_found_when_the_client_retries(self):
        flows, rules = self._beacon(False)
        self.assertIn('C2_BEACON_PERIODIC', rules)

    def test_a_beacon_to_a_dead_server_is_found_when_its_syns_are_retransmitted(self):
        flows, rules = self._beacon(True)
        self.assertEqual(flows, 40)
        self.assertIn('C2_BEACON_PERIODIC', rules)


    def test_six_attempts_are_not_counted_as_twenty_four_connections(self):
        flows, rules = self._beacon(True, attempts=6)
        self.assertEqual(flows, 6)


class ExfilDirection(Fixture):
    def test_traffic_into_the_monitored_network_is_not_called_outbound(self):
        c = Conversation(50005, 445, 1_700_000_000)
        # An outside machine pushes 3 MB into the monitored network.
        flipped = []
        for i in range(2200):
            c.client(bytes([i % 251]) * 1400)
            if i % 100 == 0:
                c.server(b'ok')
        for p in c.packets:
            q = p.copy()
            q[IP].src, q[IP].dst = (S if p[IP].src == C else C), (S if p[IP].dst == C else C)
            q.time = p.time
            flipped.append(q)
        c.packets = flipped
        session = self.load(c)
        titles = [(d.rule_id, d.title, d.subject_ip) for d in session.detections.filter(rule_id='EXFIL_VOLUME_ASYMMETRY')]
        self.assertEqual(titles, [])
