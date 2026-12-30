# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""Encrypt sealed artefacts that were taken into custody before encryption was on."""

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from evidence import crypto
from evidence.models import CustodyEvent, EvidenceRecord
from evidence.service import record_custody


class Command(BaseCommand):
    help = 'Encrypt any evidence still stored in the clear, in place.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--dry-run', action='store_true',
            help='List what would be encrypted and change nothing.',
        )

    def handle(self, *args, **opts):
        state = crypto.describe()
        if not state['enabled'] and not opts['dry_run']:
            # Generating a key as a side effect of a maintenance command is how
            # a key ends up somewhere nobody wrote down.
            try:
                key = crypto.load_key(create=True)
            except crypto.EvidenceKeyLost as exc:
                raise CommandError(str(exc)) from None
            if key is None:
                self.stderr.write(self.style.ERROR(
                    'Encryption is switched off (EVIDENCE_ENCRYPTION=off). '
                    'Nothing to do.'
                ))
                return
            self.stdout.write(self.style.WARNING(
                f'Generated a new key at {crypto._key_file()}. Escrow it now — '
                f'without it every exhibit below becomes unreadable.'
            ))

        if not opts['dry_run']:
            self._finish_interrupted()

        pending = [r for r in EvidenceRecord.objects.all()
                   if not crypto.is_encrypted(r.stored_path)]
        if not pending:
            self.stdout.write(self.style.SUCCESS(
                'Every artefact in the store is already encrypted.'))
            return

        self.stdout.write(f'{len(pending)} artefact(s) stored in the clear.')
        if opts['dry_run']:
            for record in pending:
                self.stdout.write(f'  would encrypt {record.exhibit_number}')
            return

        key = crypto.load_key(create=True)
        done = skipped = 0
        for record in pending:
            # Verify before encrypting. Encrypting an artefact that already
            # fails its hash would preserve the corruption and make it harder
            # to look at, which is the opposite of the point.
            ok, computed = record.verify()
            if ok is None:
                self.stderr.write(self.style.ERROR(
                    f'  SKIPPED {record.exhibit_number}: the stored copy could not '
                    f'be read, so it was not checked and is not encrypted.'
                ))
                skipped += 1
                continue
            if not ok:
                self.stderr.write(self.style.ERROR(
                    f'  SKIPPED {record.exhibit_number}: integrity check failed '
                    f'(computed {computed}). Encrypting a suspect artefact '
                    f'would preserve the problem and hide it.'
                ))
                skipped += 1
                continue

            crypto.encrypt_in_place(record.stored_path, key)
            self._record(record, key, 'Store encrypted')
            self.stdout.write(self.style.SUCCESS(f'  encrypted {record.exhibit_number}'))
            done += 1

        self.stdout.write(self.style.SUCCESS(f'\n{done} encrypted, {skipped} skipped.'))

    @staticmethod
    def _record(record, key, what):
        """The row and its custody entry, together or not at all."""
        with transaction.atomic():
            record.encrypted_at_rest = True
            record.encryption_algorithm = crypto.ALGORITHM
            record.encryption_key_id = crypto.key_id(key)
            record.save(update_fields=['encrypted_at_rest', 'encryption_algorithm',
                                       'encryption_key_id'])
            record_custody(
                record, CustodyEvent.Action.ENCRYPTED,
                detail=(f'{what} with {crypto.ALGORITHM}. The recorded '
                        f'SHA-256 is unchanged: it describes the capture as '
                        f'seized, not the file on disk.'),
            )

    def _finish_interrupted(self):
        """
        Complete the record of exhibits whose file was encrypted by a run that
        stopped before it could say so. The file is replaced first and the row
        saved second, so that is the state an interruption leaves (audit, bug 5).
        """
        key = crypto.load_key(create=False)
        if key is None:
            return
        for record in EvidenceRecord.objects.filter(encrypted_at_rest=False):
            if not crypto.is_encrypted(record.stored_path):
                continue
            ok, _ = record.verify()
            if ok:
                self._record(record, key, 'Store encrypted by an earlier run that was '
                                          'interrupted; found encrypted')
                self.stdout.write(self.style.SUCCESS(
                    f'  completed the record of {record.exhibit_number}'))
            else:
                self.stderr.write(self.style.ERROR(
                    f'  {record.exhibit_number} is encrypted on disk but its record does '
                    f'not say so, and it could not be confirmed: '
                    f'{record.unchecked_reason or "integrity check failed"}.'))
