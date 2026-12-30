# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""Put a backup into an empty installation and check all of it. See evidence/backup.py."""

from django.core.management.base import BaseCommand, CommandError

from accounts.models import AuditLog
from evidence import backup


class Command(BaseCommand):
    help = 'Restore a backup made by backup_lab into an empty installation.'
    # The database may not exist yet.
    requires_migrations_checks = False

    def add_arguments(self, parser):
        parser.add_argument('directory')
        parser.add_argument('--keys-from', metavar='DIR', help='Where --keys-to put the keys.')
        parser.add_argument('--check-only', action='store_true',
                            help='Read the whole backup against its manifest and change nothing.')

    def handle(self, *args, **opts):
        try:
            if opts['check_only']:
                manifest = backup.check(opts['directory'])
                self.stdout.write(f'The backup of {manifest["made_at"]} is whole: '
                                  f'{len(manifest["exhibits"])} exhibits, {len(manifest["files"])} files.')
                return
            result = backup.restore(opts['directory'], keys_from=opts['keys_from'])
        except (backup.BackupError, OSError) as exc:
            raise CommandError(str(exc)) from None
        AuditLog.objects.create(
            action=AuditLog.Action.VERIFY_EVIDENCE,
            detail=f'Restored from a backup by restore_lab: {result["exhibits"]} exhibits, '
                   f'{len(result["problems"])} problems')
        if result['problems']:
            raise CommandError('Restored, but not everything checks:\n  '
                               + '\n  '.join(result['problems']))
        self.stdout.write(self.style.SUCCESS(
            f'Restored. {result["exhibits"]} exhibits match their sealed hashes and their custody '
            f'logs are intact.'))
