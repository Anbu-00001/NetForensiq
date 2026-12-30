# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Case packages that no copy of NetForensiq would write, for the two verifiers.

Each is made and signed here with a key that is not secret, and each is wrong,
or unusual, in one way: a number written `1.0`, a missing field, a list where an
object belongs. The Python and JavaScript verifiers must say the same about
every one. The audit of 28 Dec 2026 found that they agreed on 29 of these and
gave opposite verdicts on 12 (bug 44).
"""
import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import case_package as cp
from . import signing

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUB = signing.public_key_bytes(KEY)
FP = signing.fingerprint(PUB)


def entry(n, prev, eid=7, **over):
    e = {'sequence': n, 'action': 'verified', 'actor_badge': 'GP-1', 'actor_ip': '10.0.0.1',
         'detail': f'entry {n}', 'timestamp': f'2026-12-28T10:00:0{n}+00:00', 'previous_hash': prev}
    e.update(over)
    e['entry_hash'] = cp.entry_hash(eid, e)
    return e


def manifest():
    a = entry(1, ''); b = entry(2, a['entry_hash'])
    return {'schema': cp.MANIFEST_SCHEMA, 'generated_at': '2026-12-28T10:00:00+00:00',
            'tool': {'name': 'NetForensiq'}, 'case': None,
            'exhibits': [{'evidence_id': 7, 'exhibit_number': 'EX-1', 'sha256': 'a' * 64,
                          'content_check': {'computed_sha256': 'a' * 64, 'intact': True},
                          'custody': {'event_count': 2, 'head_hash': b['entry_hash'], 'events': [a, b]},
                          'certificates': [{'reference': 'C-1', 'certified_sha256': 'a' * 64}]}]}


def seal(manifest_text, key=KEY, **sig):
    pub = signing.public_key_bytes(key)
    raw = manifest_text.encode('utf-8', 'surrogatepass')
    s = {'algorithm': 'ed25519', 'public_key': base64.b64encode(pub).decode(),
         'key_fingerprint': signing.fingerprint(pub),
         'value': base64.b64encode(key.sign(cp.CONTEXT + raw)).decode()}
    s.update(sig)
    return {'format': cp.FORMAT, 'manifest_json': manifest_text, 'signature': s}


cases = {}
def add(name, envelope_or_text, fp=''):
    cases[name] = (envelope_or_text if isinstance(envelope_or_text, str)
                   else json.dumps(envelope_or_text), fp)


def signed(name, change=None, text_change=None, fp=''):
    m = manifest()
    if change:
        r = change(m)
        m = m if r is None else r
    text = json.dumps(m, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    if text_change:
        text = text_change(text)
    add(name, seal(text), fp)


# ---- controls
signed('ok')
signed('ok-with-fingerprint', fp=FP)
signed('control-altered', lambda m: m['exhibits'][0]['custody']['events'][0].update(detail='x'))

# ---- envelope
add('env-empty-object-signature', {'format': cp.FORMAT, 'manifest_json': '{}', 'signature': {}})
add('env-no-signature', {'format': cp.FORMAT, 'manifest_json': '{}'})
add('env-list-signature', {'format': cp.FORMAT, 'manifest_json': '{}', 'signature': [1]})
add('env-string-signature', {'format': cp.FORMAT, 'manifest_json': '{}', 'signature': 'abc'})
add('env-number-public-key', {'format': cp.FORMAT, 'manifest_json': '{}', 'signature': {'public_key': 5, 'value': 'AAAA'}})
add('env-null-public-key', {'format': cp.FORMAT, 'manifest_json': '{}', 'signature': {'public_key': None, 'value': 'AAAA'}})
add('env-nan', cases['ok'][0][:-1] + ', "extra": NaN}')
add('env-infinity', cases['ok'][0][:-1] + ', "extra": Infinity}')
add('env-bom', '\ufeff' + cases['ok'][0])
add('env-duplicate-manifest-key', cases['ok'][0][:-1] + ', "manifest_json": "{}"}')
add('env-trailing-text', cases['ok'][0] + ' x')
add('env-huge-integer', cases['ok'][0][:-1] + ', "extra": ' + '9' * 5000 + '}')
add('env-deep-nesting', cases['ok'][0][:-1] + ', "extra": ' + '[' * 20000 + ']' * 20000 + '}')
add('env-fingerprint-number', {**json.loads(cases['ok'][0]), 'signature': {**json.loads(cases['ok'][0])['signature'], 'key_fingerprint': 5}})
add('env-fingerprint-empty-list', {**json.loads(cases['ok'][0]), 'signature': {**json.loads(cases['ok'][0])['signature'], 'key_fingerprint': []}})
add('env-fingerprint-uppercase', {**json.loads(cases['ok'][0]), 'signature': {**json.loads(cases['ok'][0])['signature'], 'key_fingerprint': FP.upper()}})
b = json.loads(cases['ok'][0]); v = b['signature']['value']
# the last base64 character before '==' carries four unused bits
alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
b['signature']['value'] = v[:-3] + alphabet[alphabet.index(v[-3]) | 1] + '=='
add('env-base64-unused-bits', b)
b = json.loads(cases['ok'][0]); b['signature']['value'] = v + '\n'
add('env-base64-newline', b)

# ---- manifest that is not an object
for name, text in [('null', 'null'), ('list', '[]'), ('number', '5'), ('string', '"x"'), ('notjson', '{')]:
    add(f'man-{name}', seal(text))
add('man-nan', seal(json.dumps(manifest())[:-1] + ', "x": NaN}'))
signed('man-other-schema', lambda m: m.update(schema='netforensiq.case-manifest/2'))
signed('man-no-schema', lambda m: m.pop('schema') and None)
add('man-lone-surrogate-escape', seal(json.dumps({**manifest(), 'note': 'x'}).replace('"x"', '"\\ud800"')))

# ---- exhibits
signed('exh-missing', lambda m: m.pop('exhibits') and None)
signed('exh-null', lambda m: m.update(exhibits=None))
signed('exh-empty', lambda m: m.update(exhibits=[]))
signed('exh-object', lambda m: m.update(exhibits={}))
signed('exh-object-full', lambda m: m.update(exhibits={'0': m['exhibits'][0]}))
signed('exh-string', lambda m: m.update(exhibits='none'))
signed('exh-null-item', lambda m: m.update(exhibits=[None]))
def ex(name, **kw):
    signed(name, lambda m: m['exhibits'][0].update(**kw))
ex('exh-no-number', exhibit_number='')
ex('exh-null-number', exhibit_number=None)
ex('exh-sha-newline', sha256='a' * 64 + '\n', certificates=[])
ex('exh-sha-uppercase', sha256='A' * 64)
ex('exh-sha-list', sha256=['a' * 64])
ex('exh-check-missing', content_check=None)
ex('exh-check-empty-list', content_check={'intact': []})
ex('exh-check-empty-object', content_check={'intact': {}})
ex('exh-check-string-false', content_check={'intact': 'false'})
ex('exh-check-null', content_check={'intact': None})
ex('exh-check-zero', content_check={'intact': 0})
signed('exh-check-nan', None, lambda t: t.replace('"intact":true', '"intact":NaN'))
ex('exh-certs-null', certificates=None)
ex('exh-certs-object', certificates={})
ex('exh-cert-mismatch', certificates=[{'reference': None, 'certified_sha256': 'b' * 64}])
ex('exh-cert-no-hash', certificates=[{'reference': 'C-1'}])
ex('exh-id-float', evidence_id=7.0)
ex('exh-id-string', evidence_id='7')
ex('exh-id-true', evidence_id=True)
ex('exh-id-null', evidence_id=None)

# ---- custody
def cust(name, change, **kw):
    signed(name, lambda m: change(m['exhibits'][0]['custody']), **kw)
cust('cus-count-float', lambda c: c.update(event_count=2.0))
cust('cus-count-string', lambda c: c.update(event_count='2'))
cust('cus-count-missing', lambda c: c.pop('event_count') and None)
cust('cus-events-null', lambda c: c.update(events=None))
cust('cus-events-object', lambda c: c.update(events={}))
cust('cus-head-missing', lambda c: c.pop('head_hash') and None)
signed('cus-sequence-float', None, lambda t: t.replace('"sequence":1,', '"sequence":1.0,'))
signed('cus-sequence-exponent', None, lambda t: t.replace('"sequence":1,', '"sequence":1e0,'))
signed('cus-sequence-true', None, lambda t: t.replace('"sequence":1,', '"sequence":true,'))
signed('cus-sequence-string', None, lambda t: t.replace('"sequence":1,', '"sequence":"1",'))
def rehash(c, i, js_join=False, **over):
    """Recompute from entry i on, the way JavaScript's join() would: null is the empty text."""
    prev = c['events'][i - 1]['entry_hash'] if i else ''
    for k in range(i, len(c['events'])):
        e = c['events'][k]
        if k == i:
            e.update(over)
        e['previous_hash'] = prev
        text = '|'.join('' if x is None else str(x) for x in (
            7, e['sequence'], e.get('action'), e.get('actor_badge'), e.get('actor_ip'),
            e.get('detail'), e.get('timestamp'), e['previous_hash']))
        e['entry_hash'] = hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()
        prev = e['entry_hash']
    c['head_hash'] = prev
cust('cus-detail-null-rehashed', lambda c: rehash(c, 0, detail=None))
cust('cus-badge-null-rehashed', lambda c: rehash(c, 0, actor_badge=None))
cust('cus-detail-number-rehashed', lambda c: rehash(c, 0, detail=5))
cust('cus-clock-backwards', lambda c: rehash(c, 1, timestamp='2020-01-01T00:00:00+00:00'))
cust('cus-first-previous-null', lambda c: c['events'][0].update(previous_hash=None))
def drop(field):
    def change(c):
        rehash(c, 0, **{field: None}); del c['events'][0][field]
    return change
for f in ('detail', 'actor_badge', 'actor_ip', 'action', 'timestamp'):
    cust(f'cus-{f}-missing-rehashed', drop(f))
cust('cus-event-null', lambda c: c['events'].__setitem__(0, None))
cust('cus-entry-hash-newline', lambda c: c['events'][1].update(entry_hash=c['events'][1]['entry_hash'] + '\n') or c.update(head_hash=c['events'][1]['entry_hash']))
cust('cus-pipe-in-badge', lambda c: rehash(c, 0, actor_badge='a|b'))
def surrogate(c):
    rehash(c, 0, detail='\ufffd')
    c['events'][0]['detail'] = '@@LONE@@'
signed('cus-detail-lone-surrogate', lambda m: surrogate(m['exhibits'][0]['custody']),
       lambda t: t.replace('@@LONE@@', '\\ud800'))

# ---- added with the fix
add('env-newer-format', {'format': 'netforensiq.case-package/2', 'payload': 'whatever comes next'})
add('env-other-family', {'format': 'netforensiq.update/9'})
add('env-manifest-lone-surrogate', seal(json.dumps(manifest()) + ' \ud800'))
ex('exh-not-checked', content_check={'intact': None, 'computed_sha256': None,
                                     'reason': 'no decryption key is configured'})
ex('exh-failed-tag', content_check={'intact': False, 'computed_sha256': None,
                                    'reason': 'the encrypted copy failed its authentication check'})
ex('exh-old-ambiguous', content_check={'intact': False, 'computed_sha256': None})
ex('exh-mismatch', content_check={'intact': False, 'computed_sha256': 'c' * 64})
ex('exh-contradiction', content_check={'intact': True, 'computed_sha256': 'c' * 64})
ex('exh-id-too-large', evidence_id=2 ** 53)
ex('exh-size-text', file_size_bytes='12')
signed('man-deep', lambda m: m.update(note=json.loads('[' * 70 + ']' * 70)))
signed('man-proto-key', None, lambda t: t.replace('{"case"', '{"__proto__":{"exhibits":[]},"case"', 1))
