# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
The answer to "is this running?", for the container's health check.

It is a middleware and stands first, before the redirect to HTTPS and the check
of the Host header. The check calls 127.0.0.1 over plain HTTP from inside the
container. It used to call an ordinary page, so with HTTPS_ONLY=true or with
ALLOWED_HOSTS naming only the lab's host the application was reported broken,
and in the air-gapped setup the relay in front of it would never have started
(audit of 28 Dec 2026, bug 48).

It says one word and asks the database one question. Nothing about the
installation is in the answer, so leaving it open gives nothing away.
"""

from django.db import DatabaseError, connection
from django.http import JsonResponse

PATH = '/api/health/'


class HealthCheckMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path != PATH:
            return self.get_response(request)
        try:
            with connection.cursor() as cursor:
                cursor.execute('SELECT 1')
                cursor.fetchone()
        except DatabaseError:
            return JsonResponse({'status': 'database unavailable'}, status=503)
        finally:
            connection.close_if_unusable_or_obsolete()
        response = JsonResponse({'status': 'ok'})
        response.headers['Cache-Control'] = 'no-store'
        return response
