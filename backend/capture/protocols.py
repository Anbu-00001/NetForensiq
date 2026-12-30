# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Reading what was actually said, for the protocols that said it in the clear.

Scope, stated up front
----------------------
FTP, SMTP and HTTP without TLS. That is the whole list, and the limit is not an
oversight: without the session keys, a TLS-wrapped conversation cannot be
decoded, and this module will say so rather than produce a partial guess. An
examiner who is told "encrypted, contents not recoverable" can act on that. One
who is shown an empty transcript may conclude nothing was said.

Credentials
-----------
A cleartext FTP or SMTP login puts a password on the wire, and that password is
evidence — of the offence, and often of the suspect's other accounts. It is
decoded, and it is tagged `sensitive` so that every surface downstream can
decide to mask it. It is not silently dropped: destroying evidence to protect
someone's password is not this tool's decision to make. It is also not printed
by default into a document that will be photocopied.

Everything here works on the output of capture/reassembly.py, so every caveat
that module reports — gaps, ambiguity, a capture that began mid-stream — comes
with the transcript and must be shown beside it.
"""

import re

# Cleartext control channels. These are the ports where a transcript is
# possible at all; anything else is reported as not decoded rather than
# guessed at.
CLEARTEXT_PORTS = {
    21: 'ftp',
    25: 'smtp',
    587: 'smtp',
    80: 'http',
    8080: 'http',
    8000: 'http',
}

# Ports whose traffic is TLS by definition. Named so the answer can be
# "encrypted" rather than "unrecognised" — a materially different statement.
TLS_PORTS = {443, 465, 993, 995, 990, 989, 8443}

# A transcript pane, not an archive. Bodies beyond this are described rather
# than reproduced.
MAX_BODY_PREVIEW = 4096

FTP_CREDENTIAL_COMMANDS = {'PASS'}
FTP_COMMAND = re.compile(rb'^([A-Za-z]{3,4})\s*(.*)$')
FTP_RESPONSE = re.compile(rb'^(\d{3})([ -])(.*)$')

SMTP_COMMAND = re.compile(rb'^([A-Za-z]{4})\s*(.*)$', re.I)
SMTP_CREDENTIAL_COMMANDS = {'AUTH'}

HTTP_REQUEST = re.compile(
    rb'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT) (\S+) HTTP/(\d\.\d)$')
HTTP_RESPONSE = re.compile(rb'^HTTP/(\d\.\d) (\d{3})(?: (.*))?$')


def _text(raw):
    """Bytes as text without ever raising. Undecodable bytes are marked, not dropped."""
    return raw.decode('utf-8', errors='replace')


def _numbered_lines(stream):
    """
    (packet number, line) for each CRLF-delimited line of every recovered run.

    Each run is split on its own and the results are concatenated. Lines are
    never joined *across* a gap: splicing the tail of one run onto the head of
    the next would manufacture a command that nobody sent. A fragment left at
    a run boundary simply fails to match any command pattern and is dropped,
    and the gap itself is already in the stream's caveats.

    Reading only the first run — which this did originally — silently discarded
    every command after the first missing segment.

    The packet number is that of the line's last byte: a line has been said once
    all of it has. It is what puts the two directions in order.
    """
    lines = []
    for run, (_, data) in enumerate(stream.runs):
        packets = stream.packet_of[run] if run < len(stream.packet_of) else []
        position = 0
        for line in data.split(b'\r\n'):
            last = position + max(len(line) - 1, 0)
            lines.append((packets[last] if last < len(packets) else 0, line))
            position += len(line) + 2
    return lines


def _lines(stream):
    return [line for _, line in _numbered_lines(stream)]


def protocol_for(port_a, port_b):
    """
    What was probably spoken, from the port numbers alone.

    Returns (name, decodable). Port-based identification is a guess and is
    labelled as one everywhere it surfaces — a service on a non-standard port
    is common, and so is something else entirely on port 80.
    """
    for port in (port_a, port_b):
        if port in TLS_PORTS:
            return 'tls', False
        if port in CLEARTEXT_PORTS:
            return CLEARTEXT_PORTS[port], True
    return 'unknown', False


# ── FTP ────────────────────────────────────────────────────────────────────

FTP_TRANSFERS = ('RETR', 'STOR', 'STOU', 'APPE')


def _ftp_outcomes(events):
    """
    Give each command the final reply it got, as `outcome` 'accepted', 'refused'
    or 'unanswered'.

    Replies come in the order of the commands (RFC 959 s.5.4). 1xx is "about to
    start", not a result; 2xx and 3xx accept, 4xx and 5xx refuse. A reply with no
    command waiting is the server's greeting.
    """
    waiting = []
    for event in events:
        if event['direction'] == 'client':
            event['outcome'] = 'unanswered'
            waiting.append(event)
        elif event.pop('final') and waiting and event['code'][0] != '1':
            command = waiting.pop(0)
            command['outcome'] = 'accepted' if event['code'][0] in '23' else 'refused'
            command['reply_code'] = event['code']


def decode_ftp(c2s, s2c):
    """The control channel as an ordered exchange of commands and replies."""
    numbered = []
    for packet, raw in _numbered_lines(c2s):
        match = FTP_COMMAND.match(raw.strip())
        if not match:
            continue
        verb = match.group(1).upper().decode('ascii', 'replace')
        argument = match.group(2)
        numbered.append((packet, {
            'direction': 'client',
            'command': verb,
            'argument': _text(argument),
            # PASS carries a password in the clear. Kept, flagged, and left to
            # the caller to mask.
            'sensitive': verb in FTP_CREDENTIAL_COMMANDS,
        }))
    for packet, raw in _numbered_lines(s2c):
        match = FTP_RESPONSE.match(raw.strip())
        if not match:
            continue
        numbered.append((packet, {
            'direction': 'server',
            'code': match.group(1).decode('ascii'),
            'text': _text(match.group(3)),
            'sensitive': False,
            # "230-" opens a reply of several lines; "230 " closes it.
            'final': match.group(2) == b' ',
        }))
    events = [event for _, event in sorted(numbered, key=lambda item: item[0])]
    _ftp_outcomes(events)

    # A login succeeds with 230 or 232, given to USER when no password is asked
    # for and otherwise to PASS (or ACCT), for the USER named last.
    accounts = {'accepted': [], 'refused': [], 'unanswered': []}
    files = {'accepted': [], 'refused': [], 'unanswered': []}
    user, settled = None, True
    for event in events:
        verb = event.get('command')
        if verb == 'USER':
            if not settled:
                accounts['unanswered'].append(user)
            user, settled = event['argument'], False
        if verb in ('USER', 'PASS', 'ACCT') and user is not None and not settled:
            if event.get('reply_code') in ('230', '232'):
                accounts['accepted'].append(user)
                settled = True
            elif event['outcome'] == 'refused':
                accounts['refused'].append(user)
                settled = True
        if verb in FTP_TRANSFERS:
            files[event['outcome']].append(event['argument'])
    if not settled:
        accounts['unanswered'].append(user)

    return {
        'protocol': 'ftp',
        'events': events,
        # The summary an officer reads first: who logged in, and what moved.
        # Only what the server confirmed. A refused login used to be listed as
        # an account used, and a refused download as a file transferred.
        'accounts_used': accounts['accepted'],
        'accounts_refused': accounts['refused'],
        'accounts_unconfirmed': accounts['unanswered'],
        'files_transferred': files['accepted'],
        'files_refused': files['refused'],
        'files_unconfirmed': files['unanswered'],
        'credentials_in_the_clear': any(e.get('sensitive') for e in events),
        # The data connection is a separate TCP conversation on another port.
        # Saying so prevents the reasonable but wrong conclusion that a
        # transcript showing RETR contains the file.
        'note': (
            'This is the FTP control channel. File contents travel on a '
            'separate data connection and are not part of this transcript.'
        ),
    }


# ── SMTP ───────────────────────────────────────────────────────────────────

def decode_smtp(c2s, s2c):
    """Envelope, headers, and the fact of a body — not the body itself."""
    events, senders, recipients = [], [], []
    in_data = False
    headers, body_bytes = [], 0

    for raw in _lines(c2s):
        stripped = raw.strip()
        if in_data:
            if stripped == b'.':
                in_data = False
                continue
            if headers is not None and stripped == b'':
                headers = headers or []
                # Blank line ends the header block; everything after is body.
                headers.append(None)
                continue
            if headers is not None and None not in headers:
                headers.append(_text(stripped))
            else:
                body_bytes += len(raw) + 2
            continue

        match = SMTP_COMMAND.match(stripped)
        if not match:
            continue
        verb = match.group(1).upper().decode('ascii', 'replace')
        argument = _text(match.group(2))
        if verb == 'DATA':
            in_data = True
        elif verb == 'MAIL':
            senders.append(argument)
        elif verb == 'RCPT':
            recipients.append(argument)
        events.append({
            'direction': 'client',
            'command': verb,
            'argument': argument,
            # AUTH LOGIN / AUTH PLAIN carry base64 credentials on the wire.
            'sensitive': verb in SMTP_CREDENTIAL_COMMANDS,
        })

    return {
        'protocol': 'smtp',
        'events': events,
        'senders': senders,
        'recipients': recipients,
        'headers': [h for h in (headers or []) if h],
        'body_bytes': body_bytes,
        'credentials_in_the_clear': any(e['sensitive'] for e in events),
        'note': (
            'Message bodies are counted, not reproduced. The exhibit holds '
            'them; a transcript is not the place to make a second copy.'
        ),
    }


# ── HTTP ───────────────────────────────────────────────────────────────────

HTTP_REQUEST_LINE = re.compile(
    rb'^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT) \S+ HTTP/\d\.\d\r$', re.M)
HTTP_STATUS_LINE = re.compile(rb'^HTTP/\d\.\d \d{3}(?: .*)?\r$', re.M)

# How many exchanges on one connection are shown in full. The rest are counted.
MAX_EXCHANGES = 100


def _head(raw):
    lines = raw.split(b'\r\n')
    fields = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b':')
        if sep:
            fields[_text(name).strip()] = _text(value).strip()
    return lines[0].strip(), fields


def _field(fields, wanted):
    return next((v for k, v in fields.items() if k.lower() == wanted), '')


def _chunked_end(data, position):
    """Where a chunked body ends, or the end of the data if it is not all there."""
    while True:
        line_end = data.find(b'\r\n', position)
        if line_end < 0:
            return len(data)
        try:
            size = int(data[position:line_end].split(b';')[0].strip(), 16)
        except ValueError:
            return len(data)
        if size == 0:
            trailer = data.find(b'\r\n\r\n', line_end)
            return trailer + 4 if trailer >= 0 else len(data)
        position = line_end + 2 + size + 2
        if position >= len(data):
            return len(data)


def _http_messages(stream, first_line, is_response=False, methods=()):
    """
    Every message in one direction, as (packet number, first line, fields, body).

    A connection carries many exchanges, and only the first was read until 29
    Dec 2026: a later request, password included, was left out without a word
    (audit, bug 25). Each body is stepped over by its own framing
    (RFC 9112 s.6.3), so what looks like a header inside a body is not taken
    for one. After a gap the next first line found starts again.
    """
    messages = []
    for run, (_, data) in enumerate(stream.runs):
        packets = stream.packet_of[run] if run < len(stream.packet_of) else []
        position = 0
        while True:
            found = first_line.search(data, position)
            if not found:
                break
            start = found.start()
            head_end = data.find(b'\r\n\r\n', start)
            whole = head_end >= 0
            line, fields = _head(data[start:head_end if whole else len(data)])
            body_start = head_end + 4 if whole else len(data)

            status = int(line.split()[1]) if is_response else 0
            answered = methods[len(messages)] if len(messages) < len(methods) else ''
            length = _field(fields, 'content-length')
            if is_response and (status < 200 or status in (204, 304) or answered == 'HEAD'):
                end = body_start
            elif 'chunked' in _field(fields, 'transfer-encoding').lower():
                end = _chunked_end(data, body_start)
            elif length.isdigit():
                end = min(len(data), body_start + int(length))
            else:
                # A response without a length runs until the connection closes; a
                # request without one has no body.
                end = len(data) if is_response else body_start
            if not (is_response and 100 <= status < 200 and status != 101):
                messages.append((packets[start] if start < len(packets) else 0,
                                 line, fields, data[body_start:end]))
            position = max(end, start + 1)
    return messages


def _exchange(request, response):
    """One request and its response, either of which may not have been captured."""
    _, request_line, request_headers, request_body = request or (0, b'', {}, b'')
    _, status_line, response_headers, response_body = response or (0, b'', {}, b'')

    shown = {}
    match = HTTP_REQUEST.match(request_line)
    if match:
        shown = {
            'method': match.group(1).decode(),
            'target': _text(match.group(2)),
            'version': match.group(3).decode(),
        }
    answer = {}
    match = HTTP_RESPONSE.match(status_line)
    if match:
        answer = {
            'version': match.group(1).decode(),
            'status': int(match.group(2)),
            'reason': _text(match.group(3) or b''),
        }
    return {
        'request': shown,
        'request_headers': request_headers,
        'response': answer,
        'response_headers': response_headers,
        'request_body_bytes': len(request_body),
        'response_body_bytes': len(response_body),
        'response_body_preview': _text(response_body[:MAX_BODY_PREVIEW]),
        'response_body_truncated': len(response_body) > MAX_BODY_PREVIEW,
        # Basic auth is base64, not encryption, and it is worth calling out by
        # name because it looks like ciphertext to a reader skimming headers.
        'credentials_in_the_clear': bool(_field(request_headers, 'authorization')),
    }


def _pair(requests, responses, whole):
    """
    Match responses to requests: in order when nothing is missing, as HTTP/1.1
    requires; otherwise each response goes to the last request sent before it.
    """
    if whole:
        count = max(len(requests), len(responses))
        return [(requests[i] if i < len(requests) else None,
                 responses[i] if i < len(responses) else None) for i in range(count)]
    pairs = [[request, None] for request in requests]
    orphans = []
    for response in responses:
        before = [pair for pair in pairs if pair[0][0] <= response[0]]
        if before and before[-1][1] is None:
            before[-1][1] = response
        else:
            orphans.append([None, response])
    return sorted(pairs + orphans, key=lambda pair: (pair[0] or pair[1])[0])


def decode_http(c2s, s2c):
    """
    Every exchange on the connection. The first is also given at the top level,
    where it always was.
    """
    requests = _http_messages(c2s, HTTP_REQUEST_LINE)
    methods = [line.split()[0].decode() for _, line, _, _ in requests]
    responses = _http_messages(s2c, HTTP_STATUS_LINE, is_response=True, methods=methods)
    whole = not (c2s.gaps or s2c.gaps or c2s.started_mid_stream or s2c.started_mid_stream)
    exchanges = [_exchange(*pair) for pair in _pair(requests, responses, whole)]
    first = exchanges[0] if exchanges else _exchange(None, None)
    return {
        'protocol': 'http',
        **first,
        'exchanges': exchanges[:MAX_EXCHANGES],
        'exchange_count': len(exchanges),
        'exchanges_not_shown': max(0, len(exchanges) - MAX_EXCHANGES),
        # Of any request, not only the first.
        'credentials_in_the_clear': any(e['credentials_in_the_clear'] for e in exchanges),
    }


DECODERS = {'ftp': decode_ftp, 'smtp': decode_smtp, 'http': decode_http}


def decode(c2s, s2c, src_port, dst_port):
    """
    Decode a reassembled conversation, or say why it cannot be.

    The caveats from reassembly travel with the result. A transcript that looks
    complete but was rebuilt across a gap, or from segments that contradicted
    each other, is the thing this whole module exists not to hand anybody.
    """
    name, decodable = protocol_for(src_port, dst_port)
    caveats = c2s.caveats() + s2c.caveats()

    if not decodable:
        return {
            'protocol': name,
            'decoded': False,
            'reason': (
                'Encrypted (TLS). Without the session keys the contents cannot '
                'be recovered, and no partial reconstruction is offered.'
                if name == 'tls' else
                f'No cleartext decoder for ports {src_port}/{dst_port}. '
                f'Protocol identification here is by port number, which is a '
                f'guess.'
            ),
            'caveats': caveats,
            'bytes_client_to_server': c2s.bytes_recovered,
            'bytes_server_to_client': s2c.bytes_recovered,
        }

    decoded = DECODERS[name](c2s, s2c)
    decoded.update({
        'decoded': True,
        'identified_by': 'port number',
        'caveats': caveats,
        'reconstruction_ambiguous': c2s.is_ambiguous or s2c.is_ambiguous,
        'reconstruction_complete': c2s.is_complete and s2c.is_complete,
        'bytes_client_to_server': c2s.bytes_recovered,
        'bytes_server_to_client': s2c.bytes_recovered,
    })
    return decoded
