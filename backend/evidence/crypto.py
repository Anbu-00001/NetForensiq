# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Encryption of the evidence store at rest.

The thing this must not break
-----------------------------
A Section 63 certificate asserts the SHA-256 of the capture as seized. That
digest is of the *plaintext*, and it has to stay true after this file exists.
So the sealed copy is encrypted, and everything that reads it — verification,
analysis, export — decrypts first and hashes what it gets. The number on the
certificate never becomes a digest of ciphertext, because a digest nobody
outside this system can reproduce is not evidence of anything.

Construction
------------
AES-256-GCM in 1 MiB chunks, each chunk with its own nonce and authentication
tag. Chunked rather than whole-file for a boring reason: a 500 MB capture
encrypted in one AESGCM call is a 500 MB bytes object in memory, and the
upload path already accepts files that size.

  header:  MAGIC (8 bytes) || nonce prefix (8 random bytes)
  chunk i: AES-256-GCM(nonce = prefix || counter, aad = MAGIC || counter)

The final chunk's counter carries a high bit that no other chunk carries. That
is what makes truncation detectable: lopping bytes off the end of the file
leaves a plaintext whose last chunk is not marked final, and decryption fails
rather than silently returning a shorter capture.

What this is and is not
-----------------------
It protects the evidence store against someone who obtains the disk or a
backup of it. It does not protect against someone who has the running system
and the key, and it is not a substitute for full-disk encryption on the
workstation — LUKS covers the database, the logs and the temporary files this
module writes while decrypting, none of which are in scope here.

If no key is configured the store is written in the clear and the system says
so, on the status page and in this module's `describe()`. Claiming encryption
that is not switched on would be worse than not having it.

Losing the key destroys the evidence. There is no recovery path and there is
not supposed to be one; that is what makes the encryption meaningful. Whoever
deploys this has to escrow the key somewhere other than the machine it
protects.

A lost key is not an altered exhibit
------------------------------------
Until 23 Nov 2026 a missing key file was quietly replaced by a new key on the
next intake, and every older exhibit then failed its authentication tag under
the new key and was marked TAMPERED for good, a false and permanent statement in
a hashed custody log (field audit, F-02). Now:

* no key is generated while anything is sealed under one (`EvidenceKeyLost`);
  restoring the key is the fix, and `manage.py replace_lost_key evidence
  --old-key-is-lost` is the deliberate way to start a new one;
* each exhibit records the identifier of the key it was sealed under
  (`key_id`, a hash of the key, not the key), and an exhibit sealed under a
  different key than the one configured is reported as not checked
  (`EvidenceKeyMismatch`), never as altered.
"""

import base64
import hashlib
import os
import shutil
import struct
import tempfile
from contextlib import contextmanager
from pathlib import Path

from django.conf import settings

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import scratch

MAGIC = b'NFENCv1\x00'
KEY_BYTES = 32              # AES-256
NONCE_PREFIX_BYTES = 8
COUNTER_BYTES = 4
CHUNK_BYTES = 1024 * 1024
TAG_BYTES = 16
FINAL_FLAG = 0x80000000

ALGORITHM = 'AES-256-GCM (chunked, 1 MiB)'

KEY_ID_CONTEXT = b'netforensiq.evidence-key-id/1\n'
KEY_ID_HEX = 16
# Stamped by `replace_lost_key` on exhibits that were sealed before this change
# and carry no identifier: they were not sealed under the new key, because it
# did not exist yet, so they must never be judged by it.
EARLIER_KEY = 'earlier-key'


class EvidenceDecryptionError(Exception):
    """Raised when a sealed artefact will not decrypt or fails its tag check."""


class EvidenceKeyMissing(EvidenceDecryptionError):
    """
    The artefact is encrypted and no key is configured. This says nothing
    about the artefact, so verification reports it as not checked rather than
    as altered.
    """


class EvidenceKeyMismatch(EvidenceKeyMissing):
    """
    The artefact was sealed under a different key from the one configured.
    That too says nothing about the artefact: its key is elsewhere.
    """


class EvidenceKeyLost(EvidenceKeyMissing):
    """
    No key is configured, yet artefacts are sealed under one. A new key would
    make every one of them fail under it, so none is generated.
    """


def key_id(key):
    """A short public identifier of a key: a hash of it, never the key itself."""
    return hashlib.sha256(KEY_ID_CONTEXT + key).hexdigest()[:KEY_ID_HEX]


def sealed_under_a_key():
    """How many artefacts (exhibits and filed reports) are stored encrypted."""
    # Imported here: this module is imported by the models' module.
    from capture.models import ThirdPartyReport
    from evidence.models import EvidenceRecord
    return (EvidenceRecord.objects.filter(encrypted_at_rest=True).count()
            + ThirdPartyReport.objects.filter(encrypted_at_rest=True).count())


def _nonce(prefix, counter, final):
    return prefix + struct.pack('>I', counter | (FINAL_FLAG if final else 0))


def _aad(counter, final):
    return MAGIC + struct.pack('>I', counter | (FINAL_FLAG if final else 0))


# ── key handling ───────────────────────────────────────────────────────────

def _key_file():
    return Path(getattr(settings, 'EVIDENCE_KEY_FILE',
                        Path(settings.BASE_DIR) / '.evidence.key'))


def encryption_enabled():
    return str(getattr(settings, 'EVIDENCE_ENCRYPTION', 'on')).lower() != 'off'


def load_key(create=False, replace_lost=False):
    """
    The store key, or None when there is none.

    Order: an explicit setting (so a deployment can hold the key in a secrets
    manager and never write it to disk), then the key file. `create=True` asks
    for a key to seal with and will generate the key file, which happens on
    first ingest rather than at import time — a key generated by merely
    importing a module is a key that gets generated by running the test suite.

    EVIDENCE_ENCRYPTION=off governs sealing only: `create=True` then returns
    None, while `create=False` still returns a key that exists. Until 29 Dec
    2026 "off" hid the key from readers too, and exhibits already encrypted
    could not be checked although their key was there.

    It is generated only while nothing is sealed under a key; otherwise this
    raises EvidenceKeyLost. `replace_lost=True` overrides that, and only
    `manage.py replace_lost_key` passes it.
    """
    if create and not encryption_enabled():
        return None

    configured = getattr(settings, 'EVIDENCE_ENCRYPTION_KEY', '') or os.getenv(
        'EVIDENCE_ENCRYPTION_KEY', '')
    if configured:
        key = base64.b64decode(configured)
        if len(key) != KEY_BYTES:
            raise ValueError(
                f'EVIDENCE_ENCRYPTION_KEY must decode to {KEY_BYTES} bytes, '
                f'got {len(key)}.'
            )
        return key

    path = _key_file()
    if path.exists():
        key = base64.b64decode(path.read_text().strip())
        if len(key) != KEY_BYTES:
            raise ValueError(f'{path} does not contain a {KEY_BYTES}-byte key.')
        return key

    if not create:
        return None

    if not replace_lost:
        sealed = sealed_under_a_key()
        if sealed:
            raise EvidenceKeyLost(
                f'{sealed} artefact(s) are sealed under an encryption key, but no key '
                f'is configured (EVIDENCE_ENCRYPTION_KEY is unset and {path} does not '
                f'exist). A new key was not generated: every one of them would then '
                f'fail to decrypt. Restore the key. Only if it is truly lost, run '
                f'"manage.py replace_lost_key evidence --old-key-is-lost".'
            )

    key = AESGCM.generate_key(bit_length=256)
    if not write_key_file(path, base64.b64encode(key).decode()):
        # Two processes sealing for the first time at once: the other won.
        return load_key(create=False)
    return key


def write_key_file(path, text):
    """
    Create a key file whole, or return False if one is already there.

    Written under a temporary name and linked into place, so no reader ever
    sees an empty or half-written key. Mode 0600 from the moment it exists, not
    chmod'ed afterwards: that window is the whole vulnerability.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(prefix='.key-', dir=path.parent)
    try:
        with os.fdopen(handle, 'w') as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(temp_name, path)
        except FileExistsError:
            return False
        except OSError:
            # A file system without hard links: create the name exclusively.
            try:
                direct = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                return False
            with os.fdopen(direct, 'w') as fh:
                fh.write(text)
    finally:
        os.unlink(temp_name)
    return True


def describe():
    """
    The state of at-rest encryption, for the status page and the report.

    Never raises: a status endpoint that 500s because it could not read a key
    file tells the operator nothing about the thing they asked about.
    """
    if not encryption_enabled():
        return {
            'enabled': False,
            'algorithm': None,
            'reason': 'Disabled by configuration (EVIDENCE_ENCRYPTION=off).',
            'key_source': None,
        }
    try:
        key = load_key(create=False)
    except (ValueError, OSError) as exc:
        return {
            'enabled': False, 'algorithm': None,
            'reason': f'A key is configured but could not be read: {exc}',
            'key_source': None,
        }

    if key is None:
        try:
            sealed = sealed_under_a_key()
        except Exception:  # noqa: BLE001 — a status page must not 500
            sealed = 0
        if sealed:
            return {
                'enabled': False,
                'algorithm': None,
                'reason': (
                    f'{sealed} artefact(s) are encrypted, but their key is not '
                    f'configured: they cannot be read or checked, and intake is '
                    f'refused until the key is restored.'
                ),
                'key_source': None,
                'key_missing': True,
            }
        return {
            'enabled': False,
            'algorithm': None,
            'reason': (
                'No key has been generated yet. The evidence store is written '
                'in the clear; the control in force is whatever full-disk '
                'encryption the workstation provides.'
            ),
            'key_source': None,
        }

    source = ('setting or environment'
              if (getattr(settings, 'EVIDENCE_ENCRYPTION_KEY', '')
                  or os.getenv('EVIDENCE_ENCRYPTION_KEY'))
              else str(_key_file()))
    return {
        'enabled': True,
        'algorithm': ALGORITHM,
        'reason': 'Sealed artefacts are encrypted before they touch the disk.',
        'key_source': source,
        'key_id': key_id(key),
    }


# ── file operations ────────────────────────────────────────────────────────

def is_encrypted(path):
    """True when the file carries our header. Cheap enough to call per read."""
    try:
        with open(path, 'rb') as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def encrypt_file(source, destination, key):
    """Write an encrypted copy of `source` to `destination`."""
    aes = AESGCM(key)
    prefix = os.urandom(NONCE_PREFIX_BYTES)

    with open(source, 'rb') as plain, open(destination, 'wb') as out:
        out.write(MAGIC)
        out.write(prefix)
        counter = 0
        chunk = plain.read(CHUNK_BYTES)
        while True:
            nxt = plain.read(CHUNK_BYTES)
            final = not nxt
            out.write(aes.encrypt(_nonce(prefix, counter, final), chunk,
                                  _aad(counter, final)))
            if final:
                break
            chunk, counter = nxt, counter + 1
    return destination


def flush_folder(folder):
    """Make a new or renamed file's name survive a power cut, not only its bytes."""
    descriptor = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def encrypt_in_place(path, key):
    """
    Replace `path` with its encrypted form.

    The ciphertext is written to a new, uniquely named file in the same folder,
    flushed to disk and swapped in, so a failure part-way leaves the original.
    The name used to be `<path>.enc`, opened for overwriting, which destroyed
    an exhibit that happened to be stored under that name (audit of 28 Dec
    2026, bug 56).
    """
    path = Path(path)
    handle, temp_name = tempfile.mkstemp(prefix='.sealing-', dir=path.parent)
    os.close(handle)
    try:
        encrypt_file(path, temp_name, key)
        with open(temp_name, 'rb+') as fh:
            os.fsync(fh.fileno())
        shutil.copystat(path, temp_name)
        os.replace(temp_name, path)
        flush_folder(path.parent)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise


def decrypt_file(source, destination, key):
    """
    Write the plaintext of `source` to `destination`.

    Raises EvidenceDecryptionError on a wrong key, a corrupted chunk or a
    truncated file. It does not fall back to treating the bytes as plaintext:
    an artefact that will not decrypt is an incident, not a formatting quirk.
    """
    aes = AESGCM(key)
    encrypted = CHUNK_BYTES + TAG_BYTES

    with open(source, 'rb') as sealed, open(destination, 'wb') as out:
        if sealed.read(len(MAGIC)) != MAGIC:
            raise EvidenceDecryptionError(f'{source} is not an encrypted artefact.')
        prefix = sealed.read(NONCE_PREFIX_BYTES)
        if len(prefix) != NONCE_PREFIX_BYTES:
            raise EvidenceDecryptionError(f'{source} has a truncated header.')

        counter = 0
        block = sealed.read(encrypted)
        while block:
            nxt = sealed.read(encrypted)
            final = not nxt
            try:
                out.write(aes.decrypt(_nonce(prefix, counter, final), block,
                                      _aad(counter, final)))
            except InvalidTag as exc:
                raise EvidenceDecryptionError(
                    f'{source}: chunk {counter} failed its authentication tag. '
                    f'The key is wrong, or the file has been altered or truncated.'
                ) from exc
            if final:
                break
            block, counter = nxt, counter + 1
    return destination


def opens_with(path, key):
    """
    True when the first chunk of `path` authenticates under `key`.

    Reads at most one chunk. Used to record which key existing artefacts were
    sealed under; a tag that passes under a wrong key is a 2^-128 event.
    """
    aes = AESGCM(key)
    with open(path, 'rb') as sealed:
        if sealed.read(len(MAGIC)) != MAGIC:
            return False
        prefix = sealed.read(NONCE_PREFIX_BYTES)
        block = sealed.read(CHUNK_BYTES + TAG_BYTES)
        final = not sealed.read(1)
    if len(prefix) != NONCE_PREFIX_BYTES or not block:
        return False
    try:
        aes.decrypt(_nonce(prefix, 0, final), block, _aad(0, final))
    except InvalidTag:
        return False
    return True


@contextmanager
def readable(path):
    """
    Yield a path whose bytes are the capture as seized.

    Plaintext artefacts are handed back untouched — no copy, no temp file — so
    a store that was never encrypted costs nothing to read. Encrypted ones are
    decrypted into a 0600 temporary file that is removed on the way out,
    including when the caller raises.

    The temporary file is the weak point and it is worth naming: while an
    exhibit is being analysed its plaintext exists on disk. That is the reason
    the module docstring insists on full-disk encryption underneath this.
    """
    path = Path(path)
    if not is_encrypted(path):
        yield path
        return

    key = load_key(create=False)
    if key is None:
        raise EvidenceKeyMissing(
            f'{path} is encrypted but no key is configured. Set '
            f'EVIDENCE_ENCRYPTION_KEY or restore {_key_file()}.'
        )

    temp_name = scratch.new_file(path.suffix)
    try:
        decrypt_file(path, temp_name, key)
        yield Path(temp_name)
    finally:
        scratch.discard(temp_name)
