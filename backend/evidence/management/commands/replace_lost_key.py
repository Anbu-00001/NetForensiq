# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Start a new key when the old one is lost, as a deliberate and recorded act.

Neither key is generated automatically once something depends on it (field
audit, F-02): a lost evidence key used to be replaced on the next upload, after
which every older exhibit read TAMPERED, and a lost signing key was replaced on
the next export with nothing to say so. Restoring the key is always the better
remedy. This is for when it cannot be restored.

    python manage.py replace_lost_key evidence --old-key-is-lost
    python manage.py replace_lost_key signing --old-key-is-lost
"""

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from evidence import crypto, signing
from evidence.models import CustodyEvent, EvidenceRecord
from evidence.service import record_custody


class Command(BaseCommand):
    help = 'Generate a new evidence or signing key after the old one is lost.'

    def add_arguments(self, parser):
        parser.add_argument('kind', choices=['evidence', 'signing'])
        parser.add_argument(
            '--old-key-is-lost', action='store_true',
            help='Required. Say that the old key cannot be restored from any copy.')

    def handle(self, *args, **opts):
        if not opts['old_key_is_lost']:
            raise CommandError(
                'Restore the old key if any copy of it exists. If none does, run this '
                'again with --old-key-is-lost.')
        if opts['kind'] == 'evidence':
            self._evidence()
        else:
            self._signing()

    def _evidence(self):
        if not crypto.encryption_enabled():
            raise CommandError('Encryption is switched off (EVIDENCE_ENCRYPTION=off).')
        if crypto.load_key(create=False) is not None:
            raise CommandError('An evidence key is configured; there is nothing to replace.')

        with transaction.atomic():
            sealed = list(EvidenceRecord.objects.filter(encrypted_at_rest=True))
            # Exhibits sealed before key identifiers were recorded carry none.
            # They were not sealed under the key about to exist, so they are
            # marked as sealed under an earlier one; judged by the new key they
            # would fail their tags and read as altered.
            EvidenceRecord.objects.filter(encrypted_at_rest=True, encryption_key_id='') \
                .update(encryption_key_id=crypto.EARLIER_KEY)
            key = crypto.load_key(create=True, replace_lost=True)
            new_id = crypto.key_id(key)
            for record in sealed:
                record_custody(
                    record, CustodyEvent.Action.KEY_REPLACED,
                    detail=(f'The store key was reported lost and a new key {new_id} '
                            f'was generated. This exhibit is sealed under an earlier '
                            f'key and cannot be decrypted or checked here until that '
                            f'key is restored. Its recorded hashes are unchanged.'),
                )

        self.stdout.write(self.style.WARNING(
            f'New evidence key {new_id} written to {crypto._key_file()}. Escrow it now.\n'
            f'{len(sealed)} exhibit(s) sealed under the lost key will read "not checked" '
            f'until it is restored; each custody log records this replacement.'))

    def _signing(self):
        if signing.load_private_key(create=False) is not None:
            raise CommandError('A signing key is configured; there is nothing to replace.')
        earlier = signing.earlier_signer()
        key = signing.load_private_key(create=True, replace_lost=True)
        fingerprint = signing.fingerprint(signing.public_key_bytes(key))
        self.stdout.write(self.style.WARNING(
            f'New signing key written to {signing._key_file()}.\n'
            f'Fingerprint: {signing.display_fingerprint(fingerprint)}\n'
            + (f'Packages exported before were signed by {earlier}; they still verify '
               f'under that key. Give every recipient the new fingerprint, by a route '
               f'other than a package.' if earlier else '')))
