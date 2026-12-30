# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Padding must not be a way to a clean result, and neither must a borrowed
certificate (audit of 28 Dec 2026, bugs 14 and 15).
"""
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from unittest import mock

from apk_engine import frameworks, identity, intel, native
from apk_engine.reference_set import check
from apk_engine.verdict import decide

ANDROID = '{http://schemas.android.com/apk/res/android}'


def package(entries):
    handle = tempfile.NamedTemporaryFile(suffix='.apk', delete=False)
    with zipfile.ZipFile(handle, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return handle.name


class PaddingTests(unittest.TestCase):
    def survey(self, entries, function):
        path = package(entries)
        self.addCleanup(os.remove, path)
        unread = []
        return function(path, unread), unread

    def manifest(self, activities):
        root = ET.Element('manifest')
        application = ET.SubElement(root, 'application')
        for index in range(activities):
            ET.SubElement(application, 'activity', {ANDROID + 'name': f'.P{index}'})
        ET.SubElement(application, 'receiver', {ANDROID + 'name': '.Sms'})
        return root

    def test_components_after_400_empty_activities_are_read(self):
        unread = []
        found = identity._components(self.manifest(400), unread)
        self.assertIn('.Sms', [c['name'] for c in found])
        self.assertEqual(unread, [])

    def test_a_limit_that_is_reached_is_said(self):
        unread = []
        with mock.patch.object(identity, 'MAX_COMPONENTS', 10):
            identity._components(self.manifest(20), unread)
        self.assertEqual(len(unread), 1)

    def test_a_payload_behind_small_or_large_files_is_found(self):
        payload = [('assets/config.dat', b'dex\n035\0' + bytes(2000)),
                   ('assets/data.pak', os.urandom(1_200_000))]
        padding = ([(f'assets/a{i}.txt', b'x' * 1024) for i in range(400)]
                   + [(f'assets/b{i}.bin', bytes(1_000_000)) for i in range(64)])
        bundled, unread = self.survey(padding + payload, frameworks.bundled_payloads)
        self.assertEqual(len(bundled), 1)
        opaque, more = self.survey(padding + payload, frameworks.opaque_payloads)
        self.assertEqual([p['name'] for p in opaque], ['assets/data.pak'])
        self.assertEqual(unread + more, [])

    def test_the_other_limits_are_said_too(self):
        entries = [(f'assets/a{i}.txt', b'x' * 1024) for i in range(5)]
        with mock.patch.object(frameworks, 'MAX_ENTRIES_CHECKED', 3):
            self.assertEqual(len(self.survey(entries, frameworks.bundled_payloads)[1]), 1)
        libraries = package([(f'lib/arm64-v8a/lib{i}.so', b'\x7fELF' + bytes(100))
                             for i in range(5)])
        self.addCleanup(os.remove, libraries)
        with mock.patch.object(native, 'MAX_ELF_ENTRIES', 3):
            self.assertEqual(len(native.unread(native.survey(libraries))), 1)
        self.assertEqual(native.unread(native.survey(libraries)), [])

    def test_tier_1_is_not_available_when_something_was_not_reached(self):
        clean = decide({'findings': []}, [], None, True, True)
        cut = decide({'findings': []}, [], None, True, True, unread=['The rest was not read.'])
        self.assertEqual((clean['tier'], cut['tier']), (1, 0))
        self.assertIn('The rest was not read.', cut['summary'])
        self.assertIn('The rest was not read.', cut['gaps'])


GENUINE, FORGER = 'a' * 64, 'b' * 64


def signed(*certificates):
    return {'package': 'com.example.bank', 'label': 'Bank', 'signing': {'certificates': [
        {'sha256': sha256, 'sha1': sha256[:40].upper(), 'not_after': '2045-01-01',
         'schemes': schemes, 'signs_this_file': decisive}
        for sha256, schemes, decisive in certificates]}}


REFERENCE = {'entries': {'com.example.bank': {
    'label': 'Bank', 'certificates_sha256': [GENUINE], 'authority': 'publisher',
    'source': {'note': 'Google Play'}}}}


class LeftoverSignatureTests(unittest.TestCase):
    def finding(self, *certificates):
        found = check(signed(*certificates), REFERENCE)['findings']
        return found[0] if found else None

    def test_the_genuine_certificate_left_in_meta_inf_does_not_make_it_genuine(self):
        found = self.finding((FORGER, ['v2'], True), (GENUINE, ['v1'], False))
        self.assertEqual(found['id'], 'identity.signer_not_authorised')
        self.assertEqual(found['tier'], 3)
        self.assertEqual(found['observed_sha256'], [FORGER])
        self.assertEqual(found['also_present_sha256'], [GENUINE])
        self.assertIn('older signature', found['statement'])

    def test_a_key_change_under_v3_is_put_less_strongly(self):
        found = self.finding((FORGER, ['v3'], True), (GENUINE, ['v2', 'v1'], False))
        self.assertEqual(found['tier'], 2)
        self.assertIn('publisher changing its key', found['statement'])

    def test_the_genuine_app_is_not_accused(self):
        self.assertIsNone(self.finding((GENUINE, ['v2', 'v1'], True)))

    def test_a_borrowed_certificate_does_not_attribute_a_file_to_a_product(self):
        products = {'products': [{'name': 'Spy', 'certificates_sha1': [GENUINE[:40].upper()]}]}
        with mock.patch.object(intel.reference, 'stalkerware', return_value=products):
            borrowed = intel.match('', signed((FORGER, ['v2'], True), (GENUINE, ['v1'], False)), [])
            owned = intel.match('', signed((GENUINE, ['v2'], True)), [])
        self.assertFalse(borrowed['identity_match'])
        self.assertEqual(borrowed['matches'][0]['strength'], 'supporting')
        self.assertTrue(owned['identity_match'])

    def test_the_newest_scheme_decides(self):
        class Certificate:
            def __init__(self, name):
                self.name = name

        apk = mock.Mock()
        genuine, forger = Certificate('genuine'), Certificate('forger')
        apk.get_certificates_v31.return_value = []
        apk.get_certificates_v3.return_value = []
        apk.get_certificates_v2.return_value = [forger]
        apk.get_certificates_v1.return_value = [genuine]
        with mock.patch.object(identity, '_certificate', side_effect=lambda c: {'sha256': c.name}):
            found = identity._signers(apk, lambda label, fn: fn())
        self.assertEqual([(c['sha256'], c['signs_this_file']) for c in found],
                         [('forger', True), ('genuine', False)])


if __name__ == '__main__':
    unittest.main()
