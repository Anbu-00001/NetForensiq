# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): which end of a conversation is which.

A Flow stores its two endpoints sorted as text (processor.flow_key), so
dst_port is the contacted service only when the client's address sorts first.
Every test here runs the same traffic twice, to a server whose address sorts
above the client's and to one whose address sorts below it, and asks for the
same answer.
"""
import os
import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from accounts.models import User
from evidence.models import EvidenceRecord
from evidence.service import ingest_evidence

from .service import run_pcap_import

CLIENT = '192.168.1.50'
ABOVE = '203.0.113.9'      # '203…' > '192…': the client is stored as src
BELOW = '104.16.1.10'      # '104…' < '192…': the server is stored as src


def tcp(src, sport, dst, dport, t, flags, data=b'', seq=1, ack=1):
    p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if data:
        p = p / Raw(data)
    p.time = t
    return p


def connection(server, sport, dport, t, up=b'x' * 200, down=b'y' * 300):
    return [tcp(CLIENT, sport, server, dport, t, 'S'),
            tcp(server, dport, CLIENT, sport, t + 0.01, 'SA'),
            tcp(CLIENT, sport, server, dport, t + 0.02, 'A', seq=2, ack=2),
            tcp(CLIENT, sport, server, dport, t + 0.03, 'PA', up, seq=2, ack=2),
            tcp(server, dport, CLIENT, sport, t + 0.05, 'PA', down, seq=2, ack=2 + len(up))]


class PortsFixture(TestCase):
    n = 0

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        s = override_settings(EVIDENCE_ROOT=self.tmp / 'store', EVIDENCE_ENCRYPTION='off')
        s.enable(); self.addCleanup(s.disable)
        self.officer = User.objects.create_user(
            username='inv', password='x', badge_id='GP-7', is_approved=True, role=User.Role.INVESTIGATOR)

    def load(self, packets, home='192.168.0.0/16'):
        PortsFixture.n += 1
        path = self.tmp / f'c{PortsFixture.n}.pcap'
        wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
        record = ingest_evidence(path, exhibit_number=f'X-{PortsFixture.n}', collected_by=self.officer,
                                 provenance=EvidenceRecord.Provenance.SEIZED)
        session, _ = run_pcap_import(record.stored_path, evidence=record, home_net=home)
        return session

    def beacon(self, server):
        packets = []
        for i in range(30):
            packets += connection(server, 50000 + i, 443, 1_700_000_000 + i * 60)
        return self.load(packets)


class Ports(PortsFixture):
    def test_a_beacon_names_the_port_it_calls(self):
        said = {}
        for label, server in (('above', ABOVE), ('below', BELOW)):
            d = self.beacon(server).detections.get(rule_id='C2_BEACON_PERIODIC')
            said[label] = d.rationale.split('(port(s) ')[1].split(')')[0]
        self.assertEqual(said, {'above': '443', 'below': '443'})

    def test_keepalives_to_one_service_are_one_finding(self):
        titles = {}
        for label, server in (('above', ABOVE), ('below', BELOW)):
            packets = []
            for c in range(4):
                t, sport = 1_700_000_000 + c * 5, 51000 + c
                packets += connection(server, sport, 8443, t)
                for k in range(1, 31):
                    packets += [tcp(CLIENT, sport, server, 8443, t + 45 * k, 'PA', b'ping', seq=300 + k),
                                tcp(server, 8443, CLIENT, sport, t + 45 * k + .05, 'PA', b'pong', seq=400 + k)]
            titles[label] = sorted(self.load(packets).detections.filter(
                rule_id='C2_BEACON_KEEPALIVE').values_list('title', flat=True))
        self.assertEqual(len(titles['below']), len(titles['above']))

    def test_an_upload_names_the_port_it_went_to(self):
        said = {}
        for label, server in (('above', ABOVE), ('below', BELOW)):
            t = 1_700_000_000
            packets = connection(server, 52000, 443, t)
            for i in range(400):
                packets.append(tcp(CLIENT, 52000, server, 443, t + 1 + i * .01, 'A', os.urandom(1400), seq=202 + 1400 * i))
            d = self.load(packets).detections.get(rule_id='EXFIL_VOLUME_ASYMMETRY')
            said[label] = d.rationale.split(' bytes to ')[1].split(' ')[0]
        self.assertEqual(said, {'above': f'{ABOVE}:443', 'below': f'{BELOW}:443'})

    def test_the_siem_record_names_the_port_that_was_contacted(self):
        from .siem import to_ecs
        said = {}
        for label, server in (('above', ABOVE), ('below', BELOW)):
            d = self.beacon(server).detections.get(rule_id='C2_BEACON_PERIODIC')
            doc = to_ecs(d)
            said[label] = doc['destination']
        self.assertEqual({k: v['port'] for k, v in said.items()}, {'above': 443, 'below': 443})

    def test_the_flow_list_shows_the_address_that_was_contacted(self):
        from rest_framework.test import APIClient
        api = APIClient(); api.force_authenticate(self.officer)
        shown = {}
        for label, server in (('above', ABOVE), ('below', BELOW)):
            session = self.beacon(server)
            row = api.get('/api/flows/', {'session': session.id}).data['results'][0]
            shown[label] = (row['initiator_ip'], row['dst_ip'], row['dst_port'])
        self.assertEqual(shown['below'][1:], (BELOW, 443))

    def test_a_package_address_is_found_in_a_capture_that_contacted_it(self):
        from .apk_correlation import correlate_with_captures
        found = {}
        for label, server in (('above', ABOVE), ('below', BELOW)):
            self.load(connection(server, 53000, 443, 1_700_000_000))
            with mock.patch('capture.apk_correlation.hosts_for_correlation', return_value=([], [server])):
                got = correlate_with_captures({'endpoints': {}})['matches']
            found[label] = [m['detail'] for m in got]
        self.assertEqual({k: len(v) for k, v in found.items()}, {'above': 1, 'below': 1})

    def test_icmp_errors_are_left_out_whichever_way_the_addresses_sort(self):
        quoted = IP(src='10.0.0.5', dst='10.0.0.9') / TCP(sport=1, dport=2) / Raw(b'q' * 500)
        found = {}
        for label, (src, dst) in {'sender sorts first': ('10.0.0.5', '192.168.1.1'),
                                  'sender sorts last': ('192.168.1.1', '10.0.0.5')}.items():
            packets = []
            for i in range(40):
                p = Ether() / IP(src=src, dst=dst) / ICMP(type=3, code=3) / Raw(bytes(quoted)[:520])
                p.time = 1_700_000_000 + i
                packets.append(p)
            ds = self.load(packets, home='10.0.0.0/8,192.168.0.0/16').detections.filter(rule_id='ICMP_TUNNEL_OVERSIZED')
            found[label] = [(d.title, d.severity, d.evidence['icmp_type_name']) for d in ds]
        self.assertEqual(found, {'sender sorts first': [], 'sender sorts last': []})
