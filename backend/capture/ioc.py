# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Threat-intelligence feeds: importing them, and matching a capture against them.

The whole module is built around one uncomfortable fact: **a blocklist match is
somebody else's opinion, dated.** Everything below exists to make sure that
opinion arrives in an officer's hands with the things needed to weigh it.

What a match is worth
---------------------
An IP blocklist says an address was doing something bad *at some point*.
Addresses are reassigned constantly — a cloud instance's address may belong to
four different customers in a year — so a list downloaded long after a capture
can name an address that had nothing to do with the traffic recorded. The gap
between when the traffic happened and when the list was compiled is therefore
not a detail; it is the main thing determining whether the match means
anything. `_staleness` computes it and every finding states it.

For the same reason a feed match is capped at HIGH and never CRITICAL. Our own
rules cite a measured value against a published threshold; this cites a third
party. Letting borrowed evidence outrank measured evidence would be the wrong
way round.

What is not supported, and why
------------------------------
abuse.ch's SSL blocklist publishes **JA3** MD5s. This tool computes **JA4**.
They are different constructions over different inputs and neither can be
derived from the other, so a JA3 indicator could be imported and would then sit
in the database forever without ever matching a flow — a feed reporting a
healthy entry count and silently contributing nothing. The format is left out
rather than shipped as decoration.

Never fetched
-------------
Nothing here opens a socket. Feeds are downloaded on some other machine,
carried to the workstation, and imported from a file whose SHA-256 is recorded
alongside the officer's statement of where and when they got it. See the
docstring on `IOCFeed` for why an evidence machine must not be making its own
outbound connections.
"""

import csv
import hashlib
import io
import ipaddress
import re
from datetime import datetime, timezone as dt_timezone
from urllib.parse import urlparse

from django.db import transaction
from django.utils import timezone

from .models import IOCFeed, IOCIndicator

# abuse.ch files open with a comment block; several carry the generation time
# in it, e.g. "# Last updated: 2026-08-19 06:52:03 UTC".
_GENERATED = re.compile(
    r'#\s*(?:last\s+updated|generated)\s*:?\s*'
    r'(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})',
    re.IGNORECASE,
)

# A domain, loosely. Deliberately permissive — the feed decides what is in it;
# this only rejects things that plainly are not names, so a parsing slip cannot
# quietly load blank or partial values.
_DOMAIN = re.compile(r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$')


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _published_from(text):
    """The feed's own generation time, or None. Never the import time."""
    match = _GENERATED.search(text)
    if not match:
        return None
    stamp = match.group(1).replace('T', ' ')
    try:
        return datetime.strptime(stamp, '%Y-%m-%d %H:%M:%S').replace(
            tzinfo=dt_timezone.utc)
    except ValueError:
        return None


def canonical_address(value):
    """
    An address in the one form it is compared in, or ''.

    IPv6 has many spellings of one address (RFC 5952), and a feed writing
    `2001:0DB8:0:0:0:0:0:1` never matched a capture that shows `2001:db8::1`.
    Accepts a port and the brackets an IPv6 address needs with one.
    """
    text = (value or '').strip().strip('"').lower()
    bracketed = re.match(r'^\[([^\]]+)\](?::\d+)?$', text)
    if bracketed:
        text = bracketed.group(1)
    elif re.match(r'^[\d.]+:\d+$', text):
        text = text.rsplit(':', 1)[0]
    try:
        parsed = ipaddress.ip_address(text.split('%', 1)[0])
    except ValueError:
        return ''
    mapped = getattr(parsed, 'ipv4_mapped', None)
    return str(mapped or parsed)


def canonical_name(value):
    """
    A host name in the one form it is compared in, or ''.

    Takes what feeds and captures write around it: a trailing dot, a port, a
    `*.` wildcard, an ad-block rule (`||name^`).
    """
    name = (value or '').strip().strip('"').lower()
    name = re.sub(r'^\|\|', '', name)
    name = re.sub(r'\^.*$', '', name)
    name = re.sub(r':\d+$', '', name)
    name = re.sub(r'^\*\.', '', name).rstrip('.')
    return name if _DOMAIN.match(name) and not canonical_address(name) else ''


def _classify_address(value):
    address = canonical_address(value)
    if not address:
        return None
    return IOCIndicator.Kind.IPV6 if ':' in address else IOCIndicator.Kind.IPV4


# Sites where anybody can publish a file under one shared host name. A feed row
# for a single file there says nothing about the site, and listing the host made
# every visit to github.com a HIGH finding (audit of 28 Dec 2026, bug 49).
#
# [OUR HEURISTIC] A short list kept by hand, so it is incomplete: a site missing
# from it still matches on its exact name. Services that give each customer a
# name of their own (evil.github.io) are not here, because that name is specific.
SHARED_HOSTS = frozenset({
    'github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com',
    'gist.github.com', 'gist.githubusercontent.com', 'codeload.github.com',
    'gitlab.com', 'bitbucket.org', 'sourceforge.net', 'drive.google.com',
    'docs.google.com', 'drive.usercontent.google.com', 'sites.google.com',
    'storage.googleapis.com', 'firebasestorage.googleapis.com', 'dropbox.com',
    'www.dropbox.com', 'dl.dropboxusercontent.com', 'onedrive.live.com', '1drv.ms',
    'cdn.discordapp.com', 'media.discordapp.net', 'discord.com', 'telegram.org',
    't.me', 'mega.nz', 'www.mediafire.com', 'mediafire.com', 'pastebin.com',
    'paste.ee', 'transfer.sh', 'files.catbox.moe', 'archive.org', 's3.amazonaws.com', 'bit.ly', 'tinyurl.com', 'ipfs.io', 'web.archive.org',
})


def _rows(text):
    """Data rows, with comments and blanks removed but line text preserved."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        yield raw.rstrip('\n')


def _csv_fields(line):
    return next(csv.reader(io.StringIO(line)), [])


class Reading:
    """What one feed file held: its entries, its date and the lines not used."""

    def __init__(self, published):
        self.published = published
        self.found = []
        self.skipped = 0
        self.shared_hosts = 0
        self._seen = {}

    def add(self, kind, value, context='', listed_on=None, line='', from_url=False):
        if not value:
            return False
        known = self._seen.get((kind, value))
        if known is not None:
            # A name listed by itself outranks the same name taken from an address.
            known['from_url'] = known['from_url'] and from_url
            return True
        row = {
            'kind': kind, 'value': value[:512], 'context': context.strip()[:300],
            'listed_on': listed_on, 'source_line': line[:2000], 'from_url': from_url,
        }
        self._seen[(kind, value)] = row
        self.found.append(row)
        return True


# Names a hosts file maps that are not entries of a list.
_HOSTS_FILE_LOCAL = {'localhost', 'localhost.localdomain', 'broadcasthost', 'local'}


def _plain_domains(line):
    """
    The names on one line of a domain list.

    A hosts file writes `0.0.0.0 evil.example`. The first word was read as the
    domain, so every line of such a file became the one entry "0.0.0.0".
    """
    words = line.split('#', 1)[0].replace(',', ' ').split()
    if words and canonical_address(words[0]):
        words = [w for w in words[1:] if w.lower() not in _HOSTS_FILE_LOCAL]
        return [n for n in map(canonical_name, words) if n]
    name = canonical_name(words[0]) if words else ''
    return [name] if name else []


def read_feed(text, fmt):
    """
    One feed file, as a Reading.

    An indicator is a dict, not a model instance, so parsing is testable
    without a database and so a malformed file is rejected before anything is
    written.

    Rows that do not parse are **skipped, not guessed at**, and counted. A feed
    format that changed upstream should import fewer entries and be noticed,
    rather than importing garbage that later matches something.
    """
    reading = Reading(_published_from(text))
    add = reading.add
    kinds = IOCIndicator.Kind

    for line in _rows(text):
        used = False
        if fmt == IOCFeed.Format.PLAIN_IP:
            word = re.split(r'[\s,;]', line.strip(), maxsplit=1)[0]
            used = add(_classify_address(word), canonical_address(word), line=line)

        elif fmt == IOCFeed.Format.PLAIN_DOMAIN:
            for name in _plain_domains(line):
                used = add(kinds.DOMAIN, name, line=line)

        elif fmt == IOCFeed.Format.FEODO_IP:
            # first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
            fields = _csv_fields(line)
            address = canonical_address(fields[1]) if len(fields) > 1 else ''
            if address:
                context_bits = []
                if len(fields) > 5 and fields[5].strip():
                    context_bits.append(fields[5].strip())
                if fields[2:3] and fields[2].strip():
                    context_bits.append(f'port {fields[2].strip()}')
                used = add(_classify_address(address), address, ' · '.join(context_bits),
                           _date_or_none(fields[0]), line)

        elif fmt == IOCFeed.Format.URLHAUS:
            # id,dateadded,url,url_status,last_online,threat,tags,link,reporter
            fields = _csv_fields(line)
            url = fields[2].strip().lower() if len(fields) > 2 else ''
            try:
                host = (urlparse(url).hostname or '') if '://' in url else ''
            except ValueError:
                host = ''
            if host:
                threat = fields[5].strip() if len(fields) > 5 else ''
                listed = _date_or_none(fields[1])
                used = add(kinds.URL, url, threat, listed, line)
                # The host is indexed too: a capture sees a name resolved and a
                # connection made, and almost never the full path. It stands for
                # that one address, so it is marked, and a shared site is left out.
                address, name = canonical_address(host), canonical_name(host)
                if name in SHARED_HOSTS:
                    reading.shared_hosts += 1
                else:
                    add(_classify_address(address) if address else kinds.DOMAIN,
                        address or name, threat, listed, line, from_url=True)

        reading.skipped += not used
    return reading


def parse(text, fmt):
    """(indicators, published_on) for one feed file. See read_feed."""
    reading = read_feed(text, fmt)
    return reading.found, reading.published


def _date_or_none(value):
    value = (value or '').strip()
    for pattern in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d'):
        try:
            return datetime.strptime(value, pattern).replace(tzinfo=dt_timezone.utc)
        except ValueError:
            continue
    return None


def import_feed(path, *, name, fmt, retrieved_on, source='', licence='',
                notes='', imported_by=None):
    """
    Load a feed file into the database, recording what it was.

    Refuses an empty parse rather than creating a feed with no entries: a feed
    row that exists and matches nothing looks exactly like a feed that is
    working and finding nothing, and the difference matters.

    A newer version of a feed replaces the one before it: the older rows stay on
    record and stop matching. Every version ever imported used to go on
    matching, so an address the publisher had cleared was still reported as
    listed. An older version than the one in use is refused for the same reason.
    """
    with open(path, 'rb') as handle:
        data = handle.read()
    text = data.decode('utf-8', errors='replace')
    reading = read_feed(text, fmt)
    indicators, published = reading.found, reading.published

    if not indicators:
        raise ValueError(
            f'{path} parsed to zero indicators as {fmt}. Either the format is '
            f'wrong or the file changed upstream — importing it would create a '
            f'feed that silently matches nothing.'
        )

    current = IOCFeed.objects.filter(name=name, retired_at__isnull=True)
    newer = current.filter(retrieved_on__gt=retrieved_on).order_by('-retrieved_on').first()
    if newer:
        raise ValueError(
            f'A newer version of "{name}" is already in use, retrieved on '
            f'{newer.retrieved_on}. Importing the one from {retrieved_on} would bring '
            f'back entries that have since been removed. To keep both, give this one a '
            f'different name.')

    with transaction.atomic():
        current.update(retired_at=timezone.now())
        feed = _store(
            reading, name=name, source=source, fmt=fmt, path=path, data=data,
            retrieved_on=retrieved_on, published=published, licence=licence,
            notes=notes, imported_by=imported_by)
    feed.shared_hosts = reading.shared_hosts
    return feed


def _store(reading, *, name, source, fmt, path, data, retrieved_on, published,
           licence, notes, imported_by):
    indicators = reading.found
    feed = IOCFeed.objects.create(
        name=name, source=source, fmt=fmt,
        file_name=getattr(path, 'name', str(path)).split('/')[-1],
        file_sha256=digest(data), file_bytes=len(data),
        retrieved_on=retrieved_on, published_on=published,
        licence=licence, notes=notes,
        entry_count=len(indicators), rows_skipped=reading.skipped,
        url_count=sum(i['kind'] == IOCIndicator.Kind.URL for i in indicators),
        imported_by=imported_by,
    )
    IOCIndicator.objects.bulk_create(
        [IOCIndicator(feed=feed, **row) for row in indicators],
        batch_size=2000,
    )
    return feed


def _staleness(feed, captured_at):
    """
    How far the feed's knowledge sits from the traffic, in days, and which way.

    Positive means the feed is newer than the capture — the ordinary case, and
    the one where reassignment is a live concern. Negative means the feed
    predates the traffic, which is the stronger match: the address was already
    listed when the packets were sent.
    """
    if captured_at is None:
        return None
    basis = feed.published_on
    if basis is None:
        basis = datetime.combine(
            feed.retrieved_on, datetime.min.time(), tzinfo=dt_timezone.utc)
    return round((basis - captured_at).total_seconds() / 86400, 1)


def _index(kinds):
    """
    {value: [indicator, …]} for the kinds asked for, across the feeds in use.

    Values are put in the compared form here as well as at import, so feeds
    imported before that was done match like the others.
    """
    index = {}
    rows = (IOCIndicator.objects
            .filter(kind__in=kinds, feed__retired_at__isnull=True)
            .select_related('feed'))
    for row in rows:
        value = canonical_address(row.value) or canonical_name(row.value)
        if value:
            index.setdefault(value, []).append(row)
    return index


def match_session(session):
    """
    Every place a capture touches something a loaded feed names.

    Returns a list of dicts. Building Detection rows is `detection.py`'s job;
    this stays free of that so it can be tested, and reused by anything else
    that wants to know.

    The external end of a flow is the one checked. Matching an internal address
    against a blocklist would fire on the victim, which is both wrong and the
    kind of wrong that gets noticed in court.
    """
    from .detection import is_internal, session_home_networks

    if not IOCFeed.objects.filter(retired_at__isnull=True).exists():
        return []

    networks = session_home_networks(session)
    address_index = _index([IOCIndicator.Kind.IPV4, IOCIndicator.Kind.IPV6])
    name_index = _index([IOCIndicator.Kind.DOMAIN])

    hits = []

    def record(indicator, *, flow, subject, observed, where, seen_at):
        hits.append({
            'indicator': indicator,
            'feed': indicator.feed,
            'flow': flow,
            'subject_ip': subject,
            'observed': observed,
            'where': where,
            'seen_at': seen_at,
            'staleness_days': _staleness(indicator.feed, seen_at),
        })

    # `session_id` is listed although nothing here reads it.
    #
    # These are reverse-FK managers, and Django populates each returned object's
    # `.session` from the parent it was reached through. To do that it reads the
    # FK column — and a column left out of `.only()` is deferred, so reading it
    # issues a `refresh_from_db` for that one row. One query per flow and per DNS
    # record: 9,000 of them on a 150,000-packet capture, 7.06s of the 7.40s this
    # function took, for data already in hand.
    #
    # Naming the column drops that to 5 queries and 0.34s — a 20.8x speedup on
    # the same file, measured, with identical hits. The narrower `.only()` was
    # not saving anything; it was paying per row to re-fetch what the wider one
    # would have loaded once.
    flows = session.flows.all().only(
        'id', 'session_id', 'src_ip', 'dst_ip', 'initiator_ip', 'tls_sni',
        'http_host', 'first_seen',
    )

    for flow in flows:
        internal = flow.initiator_ip or flow.src_ip

        for address in {flow.src_ip, flow.dst_ip}:
            if not address or is_internal(address, networks):
                continue
            for indicator in address_index.get(canonical_address(address), []):
                record(indicator, flow=flow, subject=internal, observed=address,
                       where='conversation endpoint', seen_at=flow.first_seen)

        for name, where in ((flow.tls_sni, 'TLS server name'),
                            (flow.http_host, 'HTTP Host header')):
            if not name:
                continue
            for indicator in _names_matching(name_index, name):
                record(indicator, flow=flow, subject=internal,
                       observed=canonical_name(name) or name.lower(), where=where,
                       seen_at=flow.first_seen)

    for record_row in session.dns_records.all().only(   # session_id: see above
            'id', 'session_id', 'src_ip', 'query_name', 'timestamp'):
        for indicator in _names_matching(name_index, record_row.query_name):
            hits.append({
                'indicator': indicator,
                'feed': indicator.feed,
                'flow': None,
                'subject_ip': record_row.src_ip,
                'observed': record_row.query_name.lower().rstrip('.'),
                'where': 'DNS query',
                'seen_at': record_row.timestamp,
                'staleness_days': _staleness(indicator.feed, record_row.timestamp),
            })

    return hits


def _names_matching(index, observed):
    """
    Exact name matches only, plus the parent-domain case.

    A feed listing `evil.example` should match `c2.evil.example`, because that
    is what a listed domain means. It must not match `notevil.example`, which a
    naive substring test would — the check walks label boundaries.
    """
    name = canonical_name(observed)
    if not name:
        return []

    out = []
    labels = name.split('.')
    for cut in range(len(labels) - 1):
        candidate = '.'.join(labels[cut:])
        out.extend(row for row in index.get(candidate, [])
                   if cut == 0 or not row.from_url)
    return out
