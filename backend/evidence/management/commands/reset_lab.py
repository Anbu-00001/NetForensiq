# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""Empty this installation, given a backup that holds all of it. See evidence/backup.py."""

from django.core.management.base import BaseCommand, CommandError

from evidence import backup


class Command(BaseCommand):
    help = 'Delete every case, exhibit, custody log and account, after checking a backup of them.'

    def add_arguments(self, parser):
        parser.add_argument('--backup', required=True, metavar='DIR',
                            help='A backup made by backup_lab that holds every exhibit as it is now.')
        parser.add_argument('--yes-delete-everything', action='store_true', help='Required.')

    def handle(self, *args, **opts):
        if not opts['yes_delete_everything']:
            raise CommandError('This deletes every case, exhibit, custody log and account here. '
                               'Stop the application, then add --yes-delete-everything.')
        try:
            count = backup.reset(opts['backup'])
        except (backup.BackupError, OSError) as exc:
            raise CommandError(str(exc)) from None
        self.stdout.write(self.style.WARNING(
            f'Emptied. {count} exhibits are in {opts["backup"]}. The keys were left in place.'))
