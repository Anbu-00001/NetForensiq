# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
The database itself refuses to change or remove a custody entry, and what
leaves the laboratory says where the log ended (audit of 28 Dec 2026, I11).
"""

from pathlib import Path

from django.db import DatabaseError, connection, transaction
from django.test import TestCase, override_settings

from accounts.models import User

from . import log_guard
from .fsl_forwarding import build_package
from .custody_register import build_register
from .models import CustodyEvent, CustodyHead, Section63Certificate
from .service import issue_certificate, record_custody, verify_custody_chain
from .tests_cases import CaseFixtureMixin


class LogGuardTests(CaseFixtureMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.record = self._ingest(exhibit_number='EX-1', collected_by=self.io)
        log_guard.install()      # undone with the test's transaction

    def refused(self, act):
        with self.assertRaisesMessage(DatabaseError, log_guard.REFUSED), transaction.atomic():
            act()

    def test_an_entry_cannot_be_changed(self):
        entry = self.record.custody_events.get(sequence=1)
        rows = CustodyEvent.objects.filter(pk=entry.pk)
        for change in ({'detail': 'something else'}, {'actor_badge': 'GP-9'},
                       {'action': 'viewed'}, {'sequence': 9}, {'previous_hash': 'a' * 64},
                       {'entry_hash': 'b' * 64}, {'actor': self.expert},
                       {'actor_ip': '10.0.0.1'}, {'timestamp': entry.timestamp.replace(year=2020)}):
            with self.subTest(change=next(iter(change))):
                self.refused(lambda c=change: rows.update(**c))
        self.assertTrue(verify_custody_chain(self.record)[0])

    def test_an_entry_cannot_be_removed(self):
        self.refused(lambda: self.record.custody_events.filter(sequence=2).delete())
        self.refused(lambda: self.record.delete())

    def test_entries_are_still_added(self):
        record_custody(self.record, CustodyEvent.Action.VIEWED, actor=self.io, detail='read')
        self.assertEqual(verify_custody_chain(self.record), (True, []))

    def test_an_officers_account_can_still_be_deleted(self):
        User.objects.filter(pk=self.io.pk).delete()
        entry = self.record.custody_events.first()
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.actor_badge, 'GP-1001')
        self.assertTrue(verify_custody_chain(self.record)[0])

    def test_a_missing_guard_is_noticed(self):
        self.assertTrue(log_guard.in_place())
        log_guard.remove()
        self.assertFalse(log_guard.in_place())

    def test_migrate_puts_it_back(self):
        log_guard.before_migrate(None, 'default', plan=['one'])
        self.assertFalse(log_guard.in_place())
        log_guard.after_migrate(None, 'default')      # switched off for the suite
        self.assertFalse(log_guard.in_place())
        with override_settings(CUSTODY_LOG_GUARD=True):
            log_guard.after_migrate(None, 'default')
        self.assertTrue(log_guard.in_place())

    def test_every_column_is_covered(self):
        with connection.cursor() as cursor:
            columns = {c.name for c in connection.introspection.get_table_description(
                cursor, log_guard.TABLE)}
        self.assertEqual(columns, {*log_guard.FIXED, 'actor_id', 'entry_hash'})


class EndOfLogTests(CaseFixtureMixin, TestCase):
    def test_the_register_and_the_letter_say_where_the_log_ends(self):
        record = self._ingest(exhibit_number='EX-1', collected_by=self.io)
        head = CustodyHead.objects.get(evidence=record)
        end = f'{head.entry_count} entries, last entry hash {head.head_hash}'
        self.assertEqual(build_register(record)['integrity']['end_of_log'], end)
        self.assertEqual(build_package(record)['custody']['end_of_log'], end)


class DeclaredTicksTests(CaseFixtureMixin, TestCase):
    """
    The form ticked "Computer/Storage Media" and "Operated" on every
    certificate, because those were the columns' defaults and nothing asked.
    """

    def test_nothing_is_ticked_that_nobody_declared(self):
        record = self._ingest(exhibit_number='EX-1', collected_by=self.io)
        self.assertEqual(record.device_type, '')
        with override_settings(EVIDENCE_ROOT=Path(self.tmp) / 'pcaps',
                               CERTIFICATE_ROOT=Path(self.tmp) / 'certificates'):
            made = issue_certificate(record, part_a_user=self.io, part_a_name='R. Patel')
            said = issue_certificate(record, part_a_user=self.io, part_a_name='R. Patel',
                                     part_a_relationship='managed')
        self.assertEqual(Section63Certificate.objects.get(pk=made.pk).part_a_relationship, '')
        self.assertEqual(said.part_a_relationship, 'managed')
