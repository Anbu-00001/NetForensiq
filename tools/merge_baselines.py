#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Merge a newly measured APK baseline table with the one it replaces.

    python -m apk_engine evaluate ... --out new.json          (in backend/)
    python tools/merge_baselines.py backend/apk_engine/data/baselines.json new.json --out merged.json

A signal may raise a tier only if it fired on no legitimate app. Measuring
again on a corpus that no longer holds the apps it fired on would give it a
zero it did not earn. So a signal that fired on legitimate apps before and on
none now keeps its earlier count, marked `carried_forward`. The merge can keep
a signal out of validated status and can never put one in.

The script that made the shipped table was named in the table and in
research/154 and was never committed (blind audit, L8). This one was written
on 29 Dec 2026 to the rule stated there.
"""
import argparse
import copy
import json
import sys
from pathlib import Path

WHY = ('These apps fired this signal in the previous corpus and are no longer on disk, so the '
       'larger corpus cannot contradict them. Kept so re-measuring cannot validate a signal by '
       'losing the evidence against it.')


def merge(previous, new):
    """The merged table and the ids carried forward. Neither argument is changed."""
    merged = copy.deepcopy(new)
    carried = []
    for signal, before in sorted(previous['signals'].items()):
        now = merged['signals'].get(signal)
        if not before.get('benign_fired') or (now and now['benign_fired']):
            continue
        record = merged['signals'].setdefault(
            signal, {'benign_fired': 0, 'malicious_fired': 0, 'benign_examples': []})
        record['benign_fired'] = before['benign_fired']
        record['benign_examples'] = list(before.get('benign_examples', []))
        # A count carried twice still names the corpus it was measured on.
        record['carried_forward'] = before.get('carried_forward') or {
            'from_corpus_benign': previous['corpus']['benign'],
            'measured_at': previous['measured_at'], 'why': WHY}
        carried.append(signal)
    if carried:
        merged['notes'] = list(merged.get('notes') or []) + [
            f'Benign firing counts for {len(carried)} signal(s) were carried forward from an '
            f'earlier corpus, because the apps that fired them are no longer on disk. See '
            f'tools/merge_baselines.py.']
    return merged, carried


def main(argv=None):
    parser = argparse.ArgumentParser(description='Merge two APK baseline tables.')
    parser.add_argument('previous', type=Path)
    parser.add_argument('new', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    options = parser.parse_args(argv)
    if options.out.exists():
        parser.error(f'{options.out} exists; name a new file')
    merged, carried = merge(json.loads(options.previous.read_text(encoding='utf-8')),
                            json.loads(options.new.read_text(encoding='utf-8')))
    options.out.write_text(json.dumps(merged, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'{len(carried)} signal(s) carried forward: {", ".join(carried) or "none"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
