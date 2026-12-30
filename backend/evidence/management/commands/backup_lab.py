# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""Copy the database, the evidence store, the updates and the keys. See evidence/backup.py."""

from django.core.management.base import BaseCommand, CommandError

from accounts.models import AuditLog
from evidence import backup


class Command(BaseCommand):
    help = 'Write a checked backup of this installation into a new directory.'

    def add_arguments(self, parser):
        parser.add_argument('directory', help='A new or empty directory for the backup.')
        keys = parser.add_mutually_exclusive_group(required=True)
        keys.add_argument('--keys-to', metavar='DIR',
                          help='Copy the keys here, apart from the backup: another disk, a safe.')
        keys.add_argument('--without-keys', action='store_true',
                          help='The keys are already kept elsewhere. The backup is unreadable '
                               'without them.')

    def handle(self, *args, **opts):
        try:
            manifest, digest = backup.backup(opts['directory'], keys_to=opts['keys_to'])
            backup.check(opts['directory'])
        except (backup.BackupError, OSError) as exc:
            raise CommandError(str(exc)) from None
        AuditLog.objects.create(
            action=AuditLog.Action.EXPORT_EVIDENCE,
            detail=f'Backup of {len(manifest["exhibits"])} exhibits written by backup_lab '
                   f'(manifest SHA-256 {digest})')

        self.stdout.write(f'{len(manifest["exhibits"])} exhibits and {len(manifest["files"])} files '
                          f'copied to {opts["directory"]} and read back.')
        self.stdout.write(f'SHA-256 of the manifest, to note down apart from it: {digest}')
        for kind in manifest['keys_copied']:
            self.stdout.write(f'The {kind} key is in {opts["keys_to"]}. Keep it away from the backup.')
        for kind in manifest['keys_elsewhere']:
            self.stdout.write(self.style.WARNING(
                f'The {kind} key {manifest["keys"][kind][:16]} was NOT copied. The backup needs it.'))
        if manifest['exhibits_without_a_file']:
            self.stdout.write(self.style.ERROR(
                'These exhibits have no file in the store, here or in the backup: '
                + ', '.join(manifest['exhibits_without_a_file'])))
        if manifest['documents_changed']:
            self.stdout.write(self.style.ERROR(
                'These documents differ from the hash recorded for them. If somebody was signing '
                'certificates just now, make the backup again: '
                + ', '.join(manifest['documents_changed'])))
