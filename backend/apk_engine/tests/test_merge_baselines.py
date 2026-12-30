# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""Re-measuring must not clear a signal by losing the apps it fired on."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / 'tools' / 'merge_baselines.py'


def table(benign, **signals):
    return {'measured_at': f'corpus of {benign}', 'corpus': {'benign': benign}, 'notes': [],
            'signals': {name: {'benign_fired': b, 'malicious_fired': m, 'benign_examples': ['a'] * b}
                        for name, (b, m) in signals.items()}}


@unittest.skipUnless(TOOL.exists(), 'the image carries backend/ only')
class MergeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('merge_baselines', TOOL)
        cls.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.tool)

    def test_an_earlier_firing_is_kept_and_never_removed(self):
        old = table(31, lost=(6, 0), still=(3, 1), clean=(0, 4), dropped=(2, 0))
        new = table(201, lost=(0, 11), still=(9, 1), clean=(0, 5), fresh=(1, 0))
        merged, carried = self.tool.merge(old, new)
        signals = merged['signals']
        self.assertEqual(carried, ['dropped', 'lost'])
        self.assertEqual((signals['lost']['benign_fired'], signals['lost']['malicious_fired']), (6, 11))
        self.assertEqual(signals['lost']['carried_forward']['from_corpus_benign'], 31)
        self.assertEqual(signals['still']['benign_fired'], 9)
        self.assertEqual(signals['clean']['benign_fired'], 0)
        self.assertNotIn('carried_forward', signals['clean'])
        self.assertEqual(new['signals']['lost']['benign_fired'], 0)
        for name, record in new['signals'].items():
            self.assertGreaterEqual(signals[name]['benign_fired'], record['benign_fired'])

    def test_a_count_carried_twice_names_where_it_was_measured(self):
        once, _ = self.tool.merge(table(31, lost=(6, 0)), table(201, lost=(0, 1)))
        twice, _ = self.tool.merge(once, table(300, lost=(0, 2)))
        self.assertEqual(twice['signals']['lost']['carried_forward']['from_corpus_benign'], 31)

    def test_the_shipped_table_holds_what_the_rule_gives(self):
        shipped = json.loads((ROOT / 'backend/apk_engine/data/baselines.json').read_text('utf-8'))
        measured = json.loads(json.dumps(shipped))
        measured['signals']['cert.debug_certificate'].update(benign_fired=0, benign_examples=[])
        measured['signals']['cert.debug_certificate'].pop('carried_forward')
        merged, carried = self.tool.merge(shipped, measured)
        self.assertEqual(carried, ['cert.debug_certificate'])
        self.assertEqual(merged['signals'], shipped['signals'])
