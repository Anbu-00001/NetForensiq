# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Match what a package names against what the network evidence recorded.

This is the part a standalone scanner cannot do. A host written into the app's
code is a capability; the same host resolved or contacted in a sealed capture is
an event, with a time and an exhibit number.

Only the hosts the report attributes to the app itself are used (see
apk_engine/endpoints.py). SDK traffic — analytics, crash reporting, ad networks —
is left out: that a capture contains a DNS lookup for an analytics domain proves
nothing about this sample, and matching it would bury the one lookup that does.

Threat-feed matches are shown as corroboration and do not change the evidence
tier. A feed can list shared infrastructure, and how often a legitimate app's
hosts appear in the imported feeds has not been measured.
"""

from django.db.models import Q

from apk_engine.endpoints import hosts_for_correlation
from evidence import access


def _seen(user, rows):
    """Only captures this account may see, when an account is given."""
    return rows if user is None else access.of_session(user, rows)


def without_other_cases(correlation, user):
    """
    A stored correlation as `user` may read it. It was made with the rights of
    whoever examined the sample, and names captures by session.
    """
    if not correlation or access.sees_everything(user):
        return correlation
    from .models import CaptureSession
    ids = {m.get('session_id') for m in correlation.get('matches', [])} - {None}
    seen = set(access.sessions(user, CaptureSession.objects.filter(pk__in=ids))
               .values_list('pk', flat=True))
    return dict(correlation, matches=[m for m in correlation.get('matches', [])
                                      if m.get('session_id') in seen or not m.get('session_id')])


def correlate_with_captures(report, limit=60, user=None):
    from .models import DNSRecord, Flow, IOCIndicator

    hosts, ips = hosts_for_correlation(report.get('endpoints') or {})
    urls = sorted({example for item in (report.get('endpoints') or {}).get('app', [])
                   for example in item.get('examples', []) if '://' in example})
    matches = []

    if hosts:
        rows = (_seen(user, DNSRecord.objects).filter(query_name__in=hosts[:400])
                .select_related('session', 'session__evidence')[:limit])
        for row in rows:
            session = row.session
            matches.append({
                'kind': 'dns', 'indicator': row.query_name,
                'detail': f'Resolved by {row.src_ip}',
                'session_id': session.id if session else None,
                'session_name': session.name if session else '',
                'exhibit': session.evidence.exhibit_number if session and session.evidence else '',
                'at': row.timestamp.isoformat() if row.timestamp else '',
            })

    if ips:
        rows = (_seen(user, Flow.objects).filter(Q(dst_ip__in=ips[:400]) | Q(src_ip__in=ips[:400]))
                .select_related('session', 'session__evidence')[:limit])
        for row in rows:
            session = row.session
            # Stored in sorted order, so the address can be on either side. Who
            # contacted whom comes from the flow's endpoints.
            client, client_port, server, port = row.endpoints()
            if server in ips:
                indicator, detail = server, f'Contacted by {client} on port {port}'
            else:
                indicator, detail = client, f'Connected to {server} on port {port}'
            matches.append({
                'kind': 'flow', 'indicator': indicator,
                'detail': detail,
                'session_id': session.id if session else None,
                'session_name': session.name if session else '',
                'exhibit': session.evidence.exhibit_number if session and session.evidence else '',
                'at': row.first_seen.isoformat() if row.first_seen else '',
            })

    feed_matches = []
    values = hosts + ips + urls
    if values:
        rows = (IOCIndicator.objects.filter(
                    value__in=[v.lower() for v in values[:800]], feed__retired_at__isnull=True)
                .select_related('feed')[:limit])
        for row in rows:
            feed = row.feed
            feed_matches.append({
                'kind': 'feed', 'indicator': row.value,
                'detail': (f'Listed by {feed.name}, retrieved {feed.retrieved_on}'
                           if feed else 'Listed by an imported feed'),
                'source_line': row.source_line[:300],
            })

    return {
        'matches': matches[:limit],
        'feed_matches': feed_matches[:limit],
        'checked_hosts': len(hosts), 'checked_ips': len(ips), 'checked_urls': len(urls),
        'tier_effect': 'none — corroboration only',
    }
