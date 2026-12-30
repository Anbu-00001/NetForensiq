# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
from django.apps import AppConfig
from django.db.models.signals import post_migrate, pre_migrate


class EvidenceConfig(AppConfig):
    name = 'evidence'

    def ready(self):
        from . import log_guard
        pre_migrate.connect(log_guard.before_migrate, sender=self)
        post_migrate.connect(log_guard.after_migrate, sender=self)
