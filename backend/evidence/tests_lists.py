# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
The registers can be read to the end and searched (audit of 28 Dec 2026, bug 32).

Fifty exhibits to a page, and the browser asked for the first page only: the
fifty-first exhibit was sealed, listed in the count, and impossible to open.
"""

from pathlib import Path

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from accounts.models import User

from .models import EvidenceRecord
from .service import ingest_evidence, issue_certificate, link_evidence_to_case
from .tests import make_capture_file
from .tests_cases import CaseFixtureMixin


class RegisterListTests(CaseFixtureMixin, TestCase):
    def setUp(self):
        super().setUp()
        User.objects.filter(pk=self.io.pk).update(role='investigator', is_approved=True)
        self.io.refresh_from_db()
        self.api = APIClient()
        self.api.force_authenticate(self.io)
        store = override_settings(EVIDENCE_ROOT=Path(self.tmp) / 'pcaps',
                                  CERTIFICATE_ROOT=Path(self.tmp) / 'certificates')
        store.enable()
        self.addCleanup(store.disable)

    def seal(self, number, content=None, **kwargs):
        path = make_capture_file(**({'content': content} if content else {}))
        return ingest_evidence(path, exhibit_number=number, collected_by=self.io, **kwargs)

    def listed(self, url):
        answer = self.api.get(url)
        self.assertEqual(answer.status_code, 200, answer.content)
        return answer.json()

    def test_every_exhibit_can_be_reached(self):
        first = self.seal('EX-FIRST')
        fields = {f.attname: getattr(first, f.attname) for f in EvidenceRecord._meta.concrete_fields
                  if f.attname not in ('id', 'exhibit_number', 'created_at', 'sha256_hash')}
        for n in range(60):
            EvidenceRecord.objects.create(
                **{**fields, 'exhibit_number': f'EX-{n:03}', 'sha256_hash': f'{n:064x}'})
        seen, url = [], '/api/evidence/'
        while url:
            page = self.listed(url)
            seen += [row['exhibit_number'] for row in page['results']]
            url = page['next']
        self.assertEqual(len(seen), 61)
        self.assertEqual(len(set(seen)), 61)
        self.assertEqual(
            [r['exhibit_number'] for r in self.listed('/api/evidence/?search=ex-first')['results']],
            ['EX-FIRST'])
        self.assertEqual(len(self.listed('/api/evidence/?page_size=100')['results']), 61)

    def test_an_exhibit_is_found_by_its_case_or_its_hash(self):
        one = self.seal('EX-1', b'first' * 20, police_station='Navrangpura PS')
        two = self.seal('EX-2', b'second' * 20)
        link_evidence_to_case(two, self.case, actor=self.io)

        def found(query):
            return [r['exhibit_number'] for r in self.listed(f'/api/evidence/?{query}')['results']]
        self.assertEqual(found('search=navrang'), ['EX-1'])
        self.assertEqual(found(f'search={one.sha256_hash[:20]}'), ['EX-1'])
        self.assertEqual(found('search=CYB/2026'), ['EX-2'])
        self.assertEqual(found(f'case={self.case.pk}'), ['EX-2'])
        self.assertEqual(found('search=nothing-like-this'), [])

    def test_a_search_never_hides_an_exhibit_that_is_opened_by_id(self):
        one = self.seal('EX-1')
        self.assertEqual(self.api.get(f'/api/evidence/{one.pk}/?search=zzz').status_code, 200)

    def test_the_same_file_sealed_twice_names_the_other_exhibit(self):
        self.seal('EX-1', b'same' * 20)
        self.seal('EX-2', b'same' * 20)
        self.seal('EX-3', b'other' * 20)
        rows = {r['exhibit_number']: r['same_file_as']
                for r in self.listed('/api/evidence/')['results']}
        self.assertEqual(rows, {'EX-1': ['EX-2'], 'EX-2': ['EX-1'], 'EX-3': []})

    def test_certificates_are_asked_for_by_exhibit(self):
        records = [self.seal(f'EX-{n}', bytes([n]) * 50) for n in range(1, 4)]
        for record in records:
            issue_certificate(record, part_a_user=self.io, part_a_name='R. Patel',
                              part_a_designation='IO', part_a_organisation='Cyber PS',
                              part_a_address='Ahmedabad')
        wanted = f'{records[0].pk},{records[2].pk}'
        rows = self.listed(f'/api/certificates/?evidence={wanted}')['results']
        self.assertEqual({r['exhibit_number'] for r in rows}, {'EX-1', 'EX-3'})
        rows = self.listed('/api/certificates/?search=EX-2')['results']
        self.assertEqual([r['exhibit_number'] for r in rows], ['EX-2'])

    def test_cases_are_searched_by_fir(self):
        self.assertEqual(self.listed('/api/cases/?search=0113')['count'], 1)
        self.assertEqual(self.listed('/api/cases/?search=9999')['count'], 0)

    def test_a_number_that_is_not_one_is_a_bad_request_and_not_a_crash(self):
        for url in ('/api/evidence/?case=abc', '/api/certificates/?evidence=abc'):
            self.assertEqual(self.api.get(url).status_code, 400, url)

    def test_a_viewer_reads_the_same_register(self):
        self.seal('EX-1')
        viewer = User.objects.create_user('reader', password='x', role='viewer',
                                          badge_id='B-7', is_approved=True)
        self.api.force_authenticate(viewer)
        self.assertEqual(self.listed('/api/evidence/?search=EX-1')['count'], 1)
