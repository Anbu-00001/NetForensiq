# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Which exhibits, and what hangs off them, an account may see.

CASE_ACCESS=open (the default) is how the application has always worked: every
approved account reads every case. That suits one team on one workstation.

CASE_ACCESS=assigned is for an installation several teams share. An account then
sees a case it is assigned to, investigates or registered, and everything filed
under it; and what it took in, examined, certified or started itself, which is
the only thing that covers an exhibit not yet under a case. Administrators see
everything.

What stays visible to everybody in either mode: that a sealed exhibit number is
taken (numbers are unique), the public check of a printed certificate, how full
and how encrypted the store is, and whether this machine is capturing now.

Every list and every lookup in the API goes through the functions below. A view
that reads a table directly is a hole; tests_access.py walks the endpoints.
"""

from django.conf import settings
from django.db.models import Q

OPEN, ASSIGNED = 'open', 'assigned'


def sees_everything(user):
    if settings.CASE_ACCESS != ASSIGNED:
        return True
    return bool(user and user.is_authenticated and (
        user.is_superuser or user.role == user.Role.ADMIN))


def _their_cases(user):
    from .models import Case
    return Case.objects.filter(
        Q(investigating_officer=user) | Q(created_by=user)
        | Q(pk__in=user.case_assignments.values('case_id'))).values('pk')


def _exhibit(user, prefix=''):
    """The condition on an exhibit reached through `prefix`, e.g. 'evidence__'."""
    return (Q(**{f'{prefix}case__in': _their_cases(user)})
            | Q(**{f'{prefix}collected_by': user}))


def cases(user, queryset):
    return queryset if sees_everything(user) else queryset.filter(pk__in=_their_cases(user))


def exhibits(user, queryset):
    return queryset if sees_everything(user) else queryset.filter(_exhibit(user))


def certificates(user, queryset):
    if sees_everything(user):
        return queryset
    return queryset.filter(_exhibit(user, 'evidence__') | Q(part_a_user=user) | Q(part_b_user=user))


def sessions(user, queryset):
    if sees_everything(user):
        return queryset
    return queryset.filter(_exhibit(user, 'evidence__') | Q(started_by=user))


def of_session(user, queryset):
    """Rows that belong to a capture: flows, DNS records, findings."""
    if sees_everything(user):
        return queryset
    from capture.models import CaptureSession
    seen = sessions(user, CaptureSession.objects.order_by()).values('pk')
    return queryset.filter(session__in=seen)


def examinations(user, queryset):
    if sees_everything(user):
        return queryset
    return queryset.filter(_exhibit(user, 'evidence__') | Q(examined_by=user))


def reports(user, queryset):
    if sees_everything(user):
        return queryset
    return queryset.filter(_exhibit(user, 'evidence__') | Q(imported_by=user))


ELSEWHERE = 'an exhibit outside your cases'


def same_file(user, numbers):
    """
    Exhibit numbers under which a file is also sealed, as this account may know
    them. That there is another is said either way: it is a question a court asks.
    """
    from .models import EvidenceRecord
    numbers = list(numbers)
    if sees_everything(user) or not numbers:
        return numbers
    known = set(exhibits(user, EvidenceRecord.objects.filter(exhibit_number__in=numbers))
                .values_list('exhibit_number', flat=True))
    shown = [n for n in numbers if n in known]
    return shown + ([ELSEWHERE] if len(shown) < len(numbers) else [])
