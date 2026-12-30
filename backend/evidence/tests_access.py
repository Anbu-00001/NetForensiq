# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
CASE_ACCESS=assigned: an officer sees their own cases and no trace of others.

The walk below asks every endpoint of the API for everything it will give, as an
officer on another case, and looks for the names and numbers of a case that is
not theirs. A new endpoint that forgets evidence/access.py fails it.
"""

import json
import shutil
import tempfile
from pathlib import Path

from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import AuditLog, User
from capture.apk_correlation import without_other_cases
from capture.models import (
    ApkExamination, CaptureSession, Detection, DNSRecord, Flow, ThirdPartyReport,
)

from .models import Case, CaseAssignment
from .service import ingest_evidence, issue_certificate, link_evidence_to_case
from .tests import make_capture_file

SECRET = 'KALAVAD'     # in every name that belongs to the other team's case


TMP = Path(tempfile.mkdtemp())


@override_settings(EVIDENCE_ROOT=TMP / 'pcaps', CASE_ACCESS='assigned',
                   CERTIFICATE_ROOT=TMP / 'certificates')
class TwoTeams(TestCase):
    @classmethod
    def setUpTestData(cls):
        shutil.rmtree(TMP, ignore_errors=True)
        cls.users = {
            name: User.objects.create_user(username=name, password=None, role=role,
                                           badge_id=f'B-{name}', is_approved=True)
            for name, role in (('mine', 'investigator'), ('theirs', 'investigator'),
                               ('reader', 'viewer'), ('lab', 'expert'), ('boss', 'admin'),
                               ('second', 'investigator'))}
        cls.theirs = cls.build(SECRET, cls.users['theirs'])
        cls.mine = cls.build('OURS', cls.users['mine'])

    @classmethod
    def build(cls, word, officer):
        case = Case.objects.create(case_number=f'{word}/1', title=f'{word} matter',
                                   police_station='PS', opened_on=timezone.localdate(),
                                   created_by=officer)
        record = ingest_evidence(make_capture_file(content=b'shared bytes' * 9),
                                 exhibit_number=f'{word}-EX', original_filename=f'{word}.pcap',
                                 collected_by=officer)
        link_evidence_to_case(record, case, actor=officer)
        now = timezone.now()
        session = CaptureSession.objects.create(
            name=f'{word} capture', source_type='pcap', state='completed', evidence=record,
            started_by=officer)
        flow = Flow.objects.create(
            session=session, src_ip='10.0.0.5', src_port=50000, dst_ip='203.0.113.9',
            dst_port=443, protocol='TCP', initiator_ip='10.0.0.5', initiator_port=50000,
            first_seen=now, last_seen=now, tls_sni=f'{word.lower()}.example')
        DNSRecord.objects.create(session=session, query_name=f'{word.lower()}.example',
                                 src_ip='10.0.0.5', timestamp=now)
        finding = Detection.objects.create(
            session=session, flow=flow, rule_id='EXFIL_VOLUME_ASYMMETRY', title=f'{word} transfer',
            category='exfiltration', severity='high', confidence=0.9, rationale='r',
            subject_ip='10.0.0.5')
        exam = ApkExamination.objects.create(
            evidence=record, examined_by=officer, package=f'{word}.app', tier=3,
            tier_label='t', analysed_sha256='a' * 64, report={'correlation': None})
        report = ThirdPartyReport.objects.create(
            tool='mobsf', subject_sha256='a' * 64, report_sha256=word[0].lower() * 64,
            report_bytes=1, stored_path='x', evidence=record, imported_by=officer,
            note=f'{word} note', summary={
                'score': None, 'package': f'{word}.app', 'permission_count': 0,
                'dangerous_permissions': [], 'components': {},
                'appsec_counts': {'high': 0, 'warning': 0}})
        certificate = issue_certificate(record, part_a_user=officer, part_a_name=f'{word} officer')
        return {'case': case, 'record': record, 'session': session, 'flow': flow,
                'finding': finding, 'exam': exam, 'report': report, 'certificate': certificate}

    def api(self, name):
        client = APIClient()
        client.force_authenticate(self.users[name])
        return client

    def pages(self, row):
        """Every GET the API answers, for the objects of one case."""
        r, s = row['record'].pk, row['session'].pk
        return {
            'case': [f'/api/cases/{row["case"].pk}/'],
            'exhibit': [f'/api/evidence/{r}/'] + [
                f'/api/evidence/{r}/{a}/' for a in ('custody', 'custody-register', 'fsl_forwarding')],
            'session': [f'/api/sessions/{s}/'] + [f'/api/sessions/{s}/{a}/' for a in (
                'progress', 'siem', 'report', 'summary', 'hosts', 'scenario', 'graph', 'timeline')],
            'flow': [f'/api/flows/{row["flow"].pk}/', f'/api/flows/{row["flow"].pk}/transcript/'],
            'finding': [f'/api/detections/{row["finding"].pk}/'],
            'certificate': [f'/api/certificates/{row["certificate"].pk}/',
                            f'/api/certificates/{row["certificate"].pk}/pdf/'],
            'examination': [f'/api/samples/examinations/{row["exam"].pk}/'],
            'dns': [f'/api/dns/{row["session"].dns_records.first().pk}/'],
        }


LISTS = ('/api/cases/', '/api/evidence/', '/api/certificates/', '/api/sessions/', '/api/flows/',
         '/api/dns/', '/api/detections/', '/api/samples/examinations/',
         '/api/samples/second-opinion/', '/api/evidence/posture/', '/api/evidence/store-status/',
         '/api/sessions/monitor/')


class AssignedAccessTests(TwoTeams):
    def test_no_list_names_the_other_case(self):
        for name in ('mine', 'reader', 'lab'):
            for url in LISTS:
                answer = self.api(name).get(url)
                self.assertEqual(answer.status_code, 200, (name, url))
                text = answer.content.decode()
                self.assertNotIn(SECRET.lower(), text.lower(), f'{url} as {name}')

    def test_narrowing_a_list_to_the_other_case_gives_nothing(self):
        t, api = self.theirs, self.api('mine')
        for url in (f'/api/flows/?session={t["session"].pk}', f'/api/dns/?session={t["session"].pk}',
                    f'/api/detections/?session={t["session"].pk}',
                    f'/api/evidence/?case={t["case"].pk}',
                    f'/api/certificates/?evidence={t["record"].pk}', f'/api/evidence/?search={SECRET}',
                    f'/api/samples/examinations/?exhibit={t["record"].pk}'):
            self.assertEqual(api.get(url).json()['count'], 0, url)

    def test_nothing_of_the_other_case_opens(self):
        for kind, urls in self.pages(self.theirs).items():
            for url in urls:
                self.assertEqual(self.api('mine').get(url).status_code, 404, (kind, url))

    def test_nothing_of_the_other_case_can_be_acted_on(self):
        t, m, api = self.theirs, self.mine, self.api('mine')
        for url, data in (
            (f'/api/evidence/{t["record"].pk}/verify/', {}),
            (f'/api/evidence/{t["record"].pk}/certificate/', {'part_a_name': 'x'}),
            (f'/api/evidence/{t["record"].pk}/package/', {}),
            (f'/api/cases/{t["case"].pk}/package/', {}),
            (f'/api/cases/{t["case"].pk}/assign/', {'username': 'mine', 'role': 'io'}),
            (f'/api/cases/{m["case"].pk}/link-exhibit/', {'evidence': t['record'].pk}),
            (f'/api/sessions/{t["session"].pk}/analyse/', {}),
            (f'/api/detections/{t["finding"].pk}/triage/', {'status': 'dismissed'}),
        ):
            self.assertEqual(api.post(url, data, format='json').status_code, 404, url)
        self.assertEqual(self.api('lab').post(
            f'/api/certificates/{t["certificate"].pk}/sign/', {}, format='json').status_code, 404)

    def test_their_own_case_works_as_before(self):
        api = self.api('mine')
        for kind, urls in self.pages(self.mine).items():
            for url in urls:
                self.assertIn(api.get(url).status_code, (200, 409), (kind, url))

    def test_an_administrator_sees_both(self):
        for url in ('/api/cases/', '/api/evidence/', '/api/sessions/', '/api/detections/'):
            self.assertEqual(self.api('boss').get(url).json()['count'], 2, url)

    def test_an_assignment_opens_the_case_and_ending_it_closes_it(self):
        case, boss = self.theirs['case'], self.api('boss')
        made = boss.post(f'/api/cases/{case.pk}/assign/',
                         {'username': 'reader', 'role': 'observer'}, format='json')
        self.assertEqual(made.status_code, 201, made.content)
        self.assertEqual(self.api('reader').get('/api/evidence/').json()['count'], 1)
        self.assertEqual(self.api('reader').get(
            f'/api/sessions/{self.theirs["session"].pk}/summary/').status_code, 200)
        gone = boss.post(f'/api/cases/{case.pk}/unassign/', {'assignment': made.json()['id']},
                         format='json')
        self.assertEqual(gone.status_code, 204)
        self.assertEqual(self.api('reader').get('/api/evidence/').json()['count'], 0)
        self.assertTrue(AuditLog.objects.filter(detail__contains='Took reader (observer) off').exists())

    def test_the_same_file_elsewhere_is_said_without_its_number(self):
        row = self.api('mine').get(f'/api/evidence/{self.mine["record"].pk}/').json()
        self.assertEqual(row['same_file_as'], ['an exhibit outside your cases'])
        row = self.api('boss').get(f'/api/evidence/{self.mine["record"].pk}/').json()
        self.assertEqual(row['same_file_as'], [f'{SECRET}-EX'])

    def test_a_stored_report_does_not_name_captures_of_other_cases(self):
        both = {'matches': [{'session_id': self.theirs['session'].pk, 'session_name': SECRET},
                            {'session_id': self.mine['session'].pk, 'session_name': 'OURS'}]}
        self.assertNotIn(SECRET, json.dumps(without_other_cases(both, self.users['mine'])))
        self.assertIn(SECRET, json.dumps(without_other_cases(both, self.users['boss'])))

    @override_settings(CASE_ACCESS='open')
    def test_open_is_unchanged(self):
        for name in ('mine', 'reader', 'lab'):
            self.assertEqual(self.api(name).get('/api/evidence/').json()['count'], 2)


class ExpertOnOneCaseTests(TwoTeams):
    """The expert capacity in a case file, which nobody could use (31 Oct 2026, L3)."""

    def assign(self, by, username, role='expert'):
        return self.api(by).post(f'/api/cases/{self.mine["case"].pk}/assign/',
                                 {'username': username, 'role': role}, format='json')

    def test_only_an_administrator_makes_an_investigator_an_expert(self):
        self.assertEqual(self.assign('mine', 'second').status_code, 403)
        self.assertEqual(self.assign('mine', 'lab').status_code, 201)
        self.assertEqual(self.assign('boss', 'second').status_code, 201)

    def test_that_officer_signs_on_that_case_and_no_other(self):
        self.assign('boss', 'second')
        CaseAssignment.objects.create(case=self.theirs['case'], officer=self.users['second'],
                                      role='io')
        api = self.api('second')
        ours, theirs = self.mine['certificate'], self.theirs['certificate']
        offered = {c['id']: c['may_countersign'] for c in api.get('/api/certificates/').json()['results']}
        self.assertEqual(offered, {ours.pk: True, theirs.pk: False})
        self.assertEqual(api.post(f'/api/certificates/{ours.pk}/sign/', {'part_b_name': 'S'},
                                  format='json').status_code, 200)
        self.assertEqual(api.post(f'/api/certificates/{theirs.pk}/sign/', {'part_b_name': 'S'},
                                  format='json').status_code, 409)

    def test_a_change_of_clearance_is_recorded(self):
        user = User.objects.get(username='second')
        user.role = 'expert'
        user._decided_by = self.users['boss']
        user.save()
        row = AuditLog.objects.get(action=AuditLog.Action.CHANGE_ROLE)
        self.assertEqual(row.user, self.users['boss'])
        self.assertIn('from investigator to expert by boss', row.detail)
