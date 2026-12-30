# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Regression tests for the audit of 28 Dec 2026 (research/173): deployment and administration.
"""
import tempfile
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings

from accounts.models import AuditLog
from capture import updates
from capture.ioc import parse
from capture.models import CaptureSession, Detection, IOCFeed, UpdateBundle
from capture.tests_updates import (FEED, NOW, TLDS, Isolated, engine_item, feed_item, make)

DIST = Path(tempfile.mkdtemp())
(DIST / 'index.html').write_text('<!doctype html><div id="root"></div>')
(DIST / 'nfverify.html').write_text('<!doctype html><title>verifier</title>')


@override_settings(FRONTEND_DIST=str(DIST))
class VerifierPageCaching(SimpleTestCase):
    def test_the_offline_verifier_can_be_updated(self):
        """spa.py:69-73 allows a year's immutable caching because Vite hashes asset names.
        nfverify.html has no hash in its name, so a corrected verifier is not fetched."""
        header = self.client.get('/nfverify.html').headers['Cache-Control']
        self.assertNotIn('immutable', header)


class UpdateIsWhollyOrNotAtAll(Isolated, TestCase):
    def setUp(self):
        super().setUp()
        self.trust()

    def bundle(self, sequence=1):
        return make({'t.txt': TLDS, 'feed.txt': FEED}, sequence=sequence,
                    items=[engine_item('t.txt', 'tlds.txt'), feed_item()])

    def test_a_failed_switch_leaves_nothing_applied(self):
        """`current` is a real directory after a restore that follows links (cp -rL, rsync -L,
        a ZIP): os.replace() then refuses, after the database transaction has committed."""
        current = updates._engine_root() / 'current'
        current.mkdir(parents=True)
        (current / 'tlds.txt').write_bytes(b'old\n')
        with self.assertRaises(OSError) as raised:
            updates.apply_bundle(self.bundle(), now=NOW)
        self.assertEqual(UpdateBundle.objects.count(), 0, 'the bundle is recorded as applied')

    def test_the_same_bundle_can_then_be_applied_after_the_fault_is_repaired(self):
        current = updates._engine_root() / 'current'
        current.mkdir(parents=True)
        with self.assertRaises(OSError):
            updates.apply_bundle(self.bundle(), now=NOW)
        current.rmdir()
        updates.apply_bundle(self.bundle(), now=NOW)          # BundleRefused: already applied
        self.assertTrue((current / 'tlds.txt').exists())


class FeedParsing(SimpleTestCase):
    def test_a_hosts_file_line_is_not_read_as_the_domain_0_0_0_0(self):
        found, _ = parse('0.0.0.0 evil.example\n0.0.0.0 worse.example\n', IOCFeed.Format.PLAIN_DOMAIN)
        self.assertNotIn('0.0.0.0', [f['value'] for f in found], found)

    def test_a_domain_list_with_trailing_dots_or_wildcards_is_imported(self):
        text = 'evil.example.\n*.worse.example\n||bad.example^\nfine.example\n'
        found, _ = parse(text, IOCFeed.Format.PLAIN_DOMAIN)
        self.assertEqual(sorted(f['value'] for f in found),
                         ['bad.example', 'evil.example', 'fine.example', 'worse.example'])


class AdminDeletion(TestCase):
    def test_deleting_a_session_in_the_admin_is_recorded_in_the_audit_log(self):
        root = get_user_model().objects.create_superuser('root', 'r@example.org', 'pw-for-test-9')
        session = CaptureSession.objects.create(name='s', source_type='pcap')
        Detection.objects.create(session=session, rule_id='X', title='t', severity='high',
                                 confidence=0.5, subject_ip='10.0.0.1')
        self.client.force_login(root)
        before = AuditLog.objects.count()
        reply = self.client.post(f'/admin/capture/capturesession/{session.pk}/delete/', {'post': 'yes'})
        self.assertEqual(Detection.objects.count(), 0)
        self.assertGreater(AuditLog.objects.count(), before)
