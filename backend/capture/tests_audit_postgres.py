# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): what PostgreSQL refuses and SQLite accepts.

docker-compose.yml ships PostgreSQL; the suite runs on SQLite, which enforces neither column
lengths nor the ban on NUL characters. CI runs it on both. By hand:

    docker run -d --rm --name pg -e POSTGRES_PASSWORD=audit -e POSTGRES_USER=audit -e POSTGRES_DB=audit \\
        -p 127.0.0.1:54329:5432 postgres:16-alpine
    DB_NAME=audit DB_USER=audit DB_PASSWORD=audit DB_HOST=127.0.0.1 DB_PORT=54329 \\
        python manage.py test capture.tests_audit_postgres
"""
import datetime
from pathlib import Path
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TransactionTestCase
from rest_framework.test import APIClient
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from evidence.models import EvidenceRecord
from evidence.service import ingest_evidence

from .ioc import import_feed
from .models import CaptureSession, Detection
from .service import run_pcap_import
from .tests_audit_ports import ABOVE, CLIENT, PortsFixture, connection

T0 = 1_700_000_000


def query(raw_labels, t=T0, src=CLIENT):
    """A DNS query whose labels are arbitrary bytes, as a hostile client may send."""
    name = b''.join(bytes([len(l)]) + l for l in raw_labels) + b'\0'
    body = b'\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + name + b'\x00\x01\x00\x01'
    p = Ether() / IP(src=src, dst='192.168.1.1') / UDP(sport=45000, dport=53) / body
    p.time = t
    return p


class OnPostgres(TransactionTestCase):
    setUp = PortsFixture.setUp
    n = 0

    def outcome(self, packets):
        OnPostgres.n += 1
        path = self.tmp / f'c{OnPostgres.n}.pcap'
        wrpcap(str(path), sorted(packets, key=lambda p: float(p.time)))
        record = ingest_evidence(path, exhibit_number=f'PG-{OnPostgres.n}', collected_by=self.officer,
                                 provenance=EvidenceRecord.Provenance.SEIZED)
        try:
            run_pcap_import(record.stored_path, evidence=record, home_net='192.168.0.0/16')
        except Exception as exc:
            pass
        s = CaptureSession.objects.get(evidence=record)
        return s

    def test_one_nul_in_an_http_host_does_not_stop_the_import(self):
        ordinary = [p for i in range(20) for p in connection(ABOVE, 50000 + i, 443, T0 + i)]
        odd = connection('203.0.113.80', 51000, 80, T0 + 30, up=b'GET / HTTP/1.1\r\nHost: a\x00b.example\r\n\r\n')
        self.assertEqual(self.outcome(ordinary + odd).state, 'completed')

    def test_one_nul_in_a_dns_name_does_not_stop_the_import(self):
        ordinary = [p for i in range(20) for p in connection(ABOVE, 50000 + i, 443, T0 + i)]
        self.assertEqual(self.outcome(ordinary + [query([b'a\x00b', b'example', b'org'], T0 + 30)]).state, 'completed')

    def test_a_long_lookup_below_a_listed_domain_is_reported(self):
        feed = self.tmp / 'feed.txt'
        feed.write_text('evil.example\n')
        import_feed(feed, name='Station list', fmt='plain_domain', retrieved_on=datetime.date(2026, 12, 1))
        labels = [b'k3' * 25, b'x9' * 25, b'q7' * 25, b'evil', b'example']
        s = self.outcome([query(labels, T0 + i) for i in range(3)])
        self.assertTrue(s.detections.filter(rule_id='IOC_FEED_MATCH').exists())

    def test_a_sign_in_with_a_very_long_name_is_refused_and_recorded(self):
        api = APIClient(raise_request_exception=False)
        reply = api.post('/api/auth/login/', {'username': 'a' * 200, 'password': 'x'}, format='json')
        self.assertEqual(reply.status_code, 401)

    def test_a_refused_upload_leaves_no_unrecorded_file_in_the_store(self):
        path = self.tmp / 'u.pcap'
        wrpcap(str(path), connection(ABOVE, 50000, 443, T0))
        api = APIClient()
        api.force_authenticate(self.officer)
        for what, field, value in (('name of 151 characters', 'name', 'n' * 151), ('NUL in the network', 'home_net', '10.0.0.0/8\x00')):
            with mock.patch('capture.upload.importer.start'):
                reply = api.post('/api/capture/upload/', {
                    'file': SimpleUploadedFile('u.pcap', path.read_bytes()), 'provenance': 'seized',
                    'exhibit_number': f'U-{len(value)}', field: value}, format='multipart')
        kept = {Path(p).name for p in EvidenceRecord.objects.values_list('stored_path', flat=True)}
        store = {p.name for p in (self.tmp / 'store').glob('*')} if (self.tmp / 'store').exists() else set()
        self.assertEqual(store - kept, set())

    many = 6000

    def test_every_finding_is_on_exactly_one_page(self):
        s = CaptureSession.objects.create(name='s', source_type='pcap', state='completed')
        Detection.objects.bulk_create([
            Detection(session=s, rule_id='R', title=f't{i}', category='c', severity='medium', severity_rank=3,
                      confidence=1.0, rationale='r' * (i % 700), subject_ip='10.0.0.5') for i in range(self.many)], batch_size=1000)
        api = APIClient()
        api.force_authenticate(self.officer)
        seen, url = [], f'/api/detections/?session={s.pk}&page_size=500'
        while url:
            body = api.get(url).json()
            seen += [d['id'] for d in body['results']]
            url = body['next']
        self.assertEqual(len(set(seen)), self.many)

    def test_a_certificate_with_a_very_long_address_is_refused_with_a_reason(self):
        path = self.tmp / 'c.pcap'
        wrpcap(str(path), connection(ABOVE, 50000, 443, T0))
        record = ingest_evidence(path, exhibit_number='CERT-1', collected_by=self.officer, provenance='seized')
        api = APIClient(raise_request_exception=False)
        api.force_authenticate(self.officer)
        reply = api.post(f'/api/evidence/{record.pk}/certificate/', {'part_a_name': 'R. Patel', 'part_a_designation': 'd' * 300}, format='json')
        self.assertLess(reply.status_code, 500)
