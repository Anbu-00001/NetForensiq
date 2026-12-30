# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""How the application is started, asked whether it runs, and served."""
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest import mock

from django.db import DatabaseError
from django.test import SimpleTestCase, TestCase, override_settings

REPO = Path(__file__).resolve().parents[2]


def _read(name):
    return (REPO / name).read_text(encoding='utf-8')


class HealthCheckTests(TestCase):
    def test_it_answers_whatever_the_host_and_https_settings_say(self):
        with override_settings(SECURE_SSL_REDIRECT=True, ALLOWED_HOSTS=['lab.example']):
            answer = self.client.get('/api/health/', HTTP_HOST='127.0.0.1:8000')
            self.assertEqual(answer.status_code, 200)
            self.assertEqual(answer.json(), {'status': 'ok'})
            # An ordinary page is still refused or redirected.
            self.assertNotEqual(
                self.client.get('/api/engine/', HTTP_HOST='127.0.0.1:8000').status_code, 200)

    def test_it_fails_when_the_database_does_not_answer(self):
        with mock.patch('netforensiq_backend.health.connection') as connection:
            connection.cursor.side_effect = DatabaseError('gone')
            self.assertEqual(self.client.get('/api/health/').status_code, 503)

    def test_every_container_check_uses_it(self):
        for name in ('Dockerfile', 'docker-compose.airgap.yml'):
            self.assertIn('/api/health/', _read(name), name)
            self.assertNotIn('8000/api/engine/', _read(name), name)


class ServerCommandTests(SimpleTestCase):
    def test_every_way_of_starting_it_uses_threads(self):
        for name in ('Dockerfile', 'docker-compose.yml', 'docker-compose.airgap.yml'):
            words = re.sub(r'[",\\\s]+', ' ', _read(name))
            self.assertIn('--worker-class gthread --threads 8', words, name)

    def test_the_compose_file_names_the_image_it_builds(self):
        self.assertRegex(_read('docker-compose.yml'), r'image: \$\{NF_IMAGE:-netforensiq:latest\}')


class PlaceholderSecretTests(SimpleTestCase):
    def _start(self, secret):
        return subprocess.run(
            [sys.executable, '-c', 'import django; django.setup()'], cwd=REPO / 'backend',
            env={**os.environ, 'SECRET_KEY': secret,
                 'DJANGO_SETTINGS_MODULE': 'netforensiq_backend.settings'},
            capture_output=True, text=True, timeout=60)

    def test_the_key_printed_in_old_documentation_is_refused(self):
        done = self._start('change-me-before-real-use')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('openssl rand', done.stderr)

    def test_a_key_of_ones_own_is_accepted(self):
        self.assertEqual(self._start('k' * 60).returncode, 0)

    def test_no_document_prints_a_key_to_copy(self):
        for name in ('README.md', 'RUN_OFFLINE.md', 'docker-compose.yml', 'backend/.env.example'):
            for value in re.findall(r'SECRET_KEY=[\'"]?([\w-]+)', _read(name)):
                self.fail(f'{name} gives the SECRET_KEY {value!r}')
