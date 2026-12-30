# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): earlier findings F-16, F-17 and F-18 run for the first
time, and captures that are cut short, damaged or hold several link types.
"""
import struct
from unittest import mock

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.layers.ppp import PPP, PPPoE
from scapy.utils import wrpcap

from evidence.models import EvidenceRecord
from evidence.service import ingest_evidence

from . import fastparse
from .detection import describe_home_net
from .models import CaptureSession
from .service import create_import_session, run_pcap_import
from .tests_audit_ports import ABOVE, CLIENT, PortsFixture, connection, tcp

T0 = 1_700_000_000


def pad(b):
    return b + b'\0' * (-len(b) % 4)


def block(kind, body):
    n = 12 + len(pad(body))
    return struct.pack('<II', kind, n) + pad(body) + struct.pack('<I', n)


def pcapng(interfaces, packets):
    """interfaces: [(linktype, options bytes)], packets: [(interface, seconds, frame bytes)]."""
    out = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    for link, options in interfaces:
        out += block(1, struct.pack('<HHI', link, 0, 65535) + options)
    for i, t, data in packets:
        us = int(t * 1_000_000)
        out += block(6, struct.pack('<IIIII', i, us >> 32, us & 0xFFFFFFFF, len(data), len(data)) + data)
    return out


class Previous(PortsFixture):
    def load_bytes(self, data, name='c.pcapng', home='192.168.0.0/16'):
        path = self.tmp / f'{self.id().rsplit(".", 1)[1][:40]}-{name}'
        path.write_bytes(data)
        PortsFixture.n += 1
        record = ingest_evidence(path, exhibit_number=f'P-{PortsFixture.n}', collected_by=self.officer,
                                 provenance=EvidenceRecord.Provenance.SEIZED)
        session, _ = run_pcap_import(record.stored_path, evidence=record, home_net=home)
        session.refresh_from_db()
        return session

    # F-16 -------------------------------------------------------------------
    def test_f16_a_spoofed_source_is_mentioned_as_a_possible_explanation(self):
        real, neighbour, target = '198.51.100.5', '198.51.100.77', '192.168.1.10'
        packets = []
        for i in range(60):
            for src in (real, neighbour):         # nmap -D neighbour,ME
                t = T0 + i * 0.05
                packets.append(tcp(src, 50000 + i, target, 1 + i, t, 'S'))
                packets.append(tcp(target, 1 + i, src, 50000 + i, t + .001, 'RA'))
        session = self.load(packets)
        found = session.detections.filter(rule_id='RECON_PORT_SCAN')
        self.assertTrue(found.filter(subject_ip=neighbour).exists())
        text = ' '.join(d.rationale for d in found.filter(subject_ip=neighbour)).lower()
        self.assertRegex(text, 'spoof|decoy|forged')

    def test_refused_probes_are_counted_as_handshakes_that_never_completed(self):
        packets = []
        for i in range(60):          # nmap -sS against a live host: SYN, answered by RST/ACK
            t = T0 + i * 0.05
            packets.append(tcp('198.51.100.5', 50000 + i, '192.168.1.10', 1 + i, t, 'S'))
            packets.append(tcp('192.168.1.10', 1 + i, '198.51.100.5', 50000 + i, t + .001, 'RA'))
        d = self.load(packets).detections.get(rule_id='RECON_PORT_SCAN')
        self.assertEqual(d.evidence['syn_only_connections'], 60)

    def test_f16_one_crafted_name_is_not_a_high_finding_against_the_reader_of_a_mail(self):
        label = 'q7x2m9k4v8c1z6b3n5j0h2g7f4d9s1a6p3o8i5u2y7t4r9e1w6q3m8n2b5'
        q = Ether() / IP(src=CLIENT, dst='192.168.1.1') / UDP(sport=5353 + 40000, dport=53) / \
            DNS(id=7, rd=1, qd=DNSQR(qname=f'{label}.example.org'))
        q.time = T0
        session = self.load([q])
        self.assertFalse(session.detections.filter(subject_ip=CLIENT, severity__in=['high', 'critical']).exists())

    # F-17 -------------------------------------------------------------------
    def _pppoe(self):
        frames = []
        for p in connection(ABOVE, 50000, 443, T0):
            f = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02', type=0x8864) / PPPoE(sessionid=1) / PPP(proto=0x21) / p[IP]
            f.time = p.time
            frames.append(f)
        return frames

    def test_f17_pppoe_frames_are_read_or_at_least_counted(self):
        session = self.load(self._pppoe())
        with mock.patch.object(fastparse, 'supports', return_value=False):
            other = self.load(self._pppoe())
        self.assertEqual(session.packet_count, other.packet_count)

    # F-18 -------------------------------------------------------------------
    def test_f18_if_tsoffset_is_added_to_the_packet_times(self):
        frames = [(0, float(p.time), bytes(p)) for p in connection(ABOVE, 50000, 443, T0)]
        plain = self.load_bytes(pcapng([(1, b'')], frames), 'a.pcapng')
        shifted = self.load_bytes(pcapng([(1, struct.pack('<HHq', 14, 8, 3600) + struct.pack('<HH', 0, 0))], frames), 'b.pcapng')
        self.assertEqual((shifted.capture_start - plain.capture_start).total_seconds(), 3600)

    def test_f18_bytes_are_those_on_the_wire_when_the_capture_was_cut_to_headers(self):
        path = self.tmp / 'full.pcap'
        packets = connection(ABOVE, 50000, 443, T0, up=b'x' * 1400, down=b'y' * 1400)
        wrpcap(str(path), packets)
        raw, out = path.read_bytes(), b''
        out, pos = raw[:16] + struct.pack('<I', 96) + raw[20:24], 24
        while pos < len(raw):                      # the same capture taken with tcpdump -s 96
            sec, usec, cap, wire = struct.unpack('<IIII', raw[pos:pos + 16])
            data = raw[pos + 16:pos + 16 + cap]
            out += struct.pack('<IIII', sec, usec, min(cap, 96), wire) + data[:96]
            pos += 16 + cap
        full, cut = self.load_bytes(raw, 'full.pcap'), self.load_bytes(out, 'cut.pcap')
        self.assertEqual(full.byte_count, cut.byte_count)

    # damaged files ----------------------------------------------------------
    def _twelve(self):
        packets = []
        for i in range(12):
            packets += connection(ABOVE, 50000 + i, 443, T0 + i)
        path = self.tmp / 'twelve.pcap'
        wrpcap(str(path), packets)
        return path.read_bytes()

    def test_a_file_cut_in_the_middle_of_a_packet_says_so(self):
        raw = self._twelve()
        whole = self.load_bytes(raw, 'whole.pcap')
        cut = self.load_bytes(raw[:len(raw) // 2 + 7], 'cut.pcap')
        self.assertEqual(whole.unread, [])
        self.assertIn('warning', [item['level'] for item in cut.unread])

    def test_a_damaged_length_field_does_not_silently_end_the_reading(self):
        raw = bytearray(self._twelve())
        pos = 24
        for _ in range(5):
            pos += 16 + struct.unpack('<I', raw[pos + 8:pos + 12])[0]
        raw[pos + 8:pos + 12] = struct.pack('<I', 0x7FFFFFFF)
        session = self.load_bytes(bytes(raw), 'damaged.pcap')
        self.assertIn('warning', [item['level'] for item in session.unread])

    def test_a_second_interface_of_another_type_is_read_or_counted(self):
        eth = [(0, float(p.time), bytes(p)) for p in connection(ABOVE, 50000, 443, T0)]
        ppp = [(1, float(p.time) + 1, bytes(PPP(proto=0x21) / p[IP])) for p in connection(ABOVE, 50001, 443, T0)]
        alone = self.load_bytes(pcapng([(9, b'')], [(0, t, d) for _, t, d in ppp]), 'ppp.pcapng')
        both = self.load_bytes(pcapng([(1, b''), (9, b'')], eth + ppp), 'both.pcapng')
        first = self.load_bytes(pcapng([(1, b'')], eth), 'eth.pcapng')
        self.assertEqual(both.packet_count, alone.packet_count + first.packet_count)

    # the monitored network --------------------------------------------------
    def test_a_mistyped_monitored_network_is_refused_naming_the_entry(self):
        for typed, bad in (('203.0.113.0/33', '203.0.113.0/33'), ('203.0.113.10-20', '203.0.113.10-20'),
                           ('203.O.113.0/24', '203.O.113.0/24'),
                           ('203.0.113.0/24, 198.51.100.O/24', '198.51.100.O/24')):
            with self.subTest(typed=typed), self.assertRaises(ValueError) as caught:
                create_import_session('x', home_net=typed)
            self.assertIn(bad, str(caught.exception))
        self.assertFalse(CaptureSession.objects.exists())

    def test_networks_can_be_separated_by_a_semicolon(self):
        session = create_import_session('x', home_net='203.0.113.0/24; 198.51.100.0/24')
        self.assertEqual(describe_home_net(session), '203.0.113.0/24, 198.51.100.0/24')

    def test_an_older_session_with_an_unreadable_network_says_so(self):
        session = CaptureSession.objects.create(name='old', source_type='pcap', home_net='203.0.113.0/33')
        self.assertIn('203.0.113.0/33', describe_home_net(session))
        self.assertIn('not readable', describe_home_net(session))
