# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Reading the records of a capture file, and knowing which ones were not read.

Until 29 Dec 2026 the records came from scapy's RawPcapReader, which stops
without a word at the end of the file, at a record cut in half, and at a damaged
length field alike. A capture with one damaged byte in packet 6 was analysed as
a six-packet capture and nothing said so (audit of 28 Dec 2026, bug 11).

This reader does the same small job and keeps account of it: where it stopped,
how many bytes were left, and which records it passed over. It never searches
ahead for something that looks like the next record; what follows a damaged
length is reported as unread, because guessing where a packet starts would put
packets in evidence that were never on the wire.

Formats: classic pcap (both byte orders, micro- and nanoseconds) and pcapng
(per-interface link type, clock resolution and clock offset), as described in
the IETF drafts draft-ietf-opsawg-pcap and draft-ietf-opsawg-pcapng. Either may
be gzip-compressed.
"""

import gzip
import os
import struct
from collections import Counter

# libpcap's MAXIMUM_SNAPLEN. A record longer than both this and the file's own
# declared limit is a damaged length, not a packet.
MAX_RECORD_BYTES = 262_144

# Times outside this range cannot be a capture time and cannot be stored.
LATEST_TIME = 253_402_300_799          # 9999-12-31T23:59:59Z

_CLASSIC = {
    b'\xd4\xc3\xb2\xa1': ('<', 1_000_000), b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
    b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000), b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000),
}
_SHB = 0x0A0D0D0A
_IDB, _PB, _SPB, _EPB = 1, 2, 3, 6


class NotACapture(ValueError):
    """The file does not begin like a pcap or pcapng file."""


def problem(code, text, count=1, level='warning'):
    """One thing that was not read. `level` is 'warning', or 'note' for the ordinary."""
    return {'code': code, 'count': count, 'text': text, 'level': level}


class CaptureFile:
    """
    Iterate over (data, time, linktype, wire_length); afterwards read `problems`.

        with CaptureFile(path) as capture:
            for data, time, linktype, wire_length in capture:
                ...
            capture.problems
    """

    def __init__(self, path):
        self.path = str(path)
        self.packets = 0            # records yielded
        self.problems = []
        self.linktype = None        # of the file, or of the first pcapng interface
        self._bad_times = 0
        self._no_time = 0
        self._no_interface = 0

        self.file = open(self.path, 'rb', buffering=1024 * 1024)
        self.size = os.path.getsize(self.path)
        if self.file.read(2) == b'\x1f\x8b':
            self.file.close()
            self.file = gzip.open(self.path, 'rb')
            self.size = None        # unknown until read; a short read tells
        self.file.seek(0)
        magic = self.file.read(4)
        if magic in _CLASSIC:
            self._records = self._classic(*_CLASSIC[magic])
        elif magic == b'\x0a\x0d\x0d\x0a':
            self.file.seek(0)
            self._records = self._pcapng()
        else:
            self.file.close()
            raise NotACapture(f'{self.path} does not begin like a packet capture.')

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        self.file.close()

    def __iter__(self):
        for data, time, linktype, wire_length in self._records:
            if time is None:
                self._no_time += 1
                continue
            if not 0 <= time <= LATEST_TIME:
                self._bad_times += 1
                continue
            self.packets += 1
            # A wire length shorter than what was captured, or absurdly long,
            # is a wrong field; what was captured is then all that is known.
            if not len(data) <= wire_length <= MAX_RECORD_BYTES:
                wire_length = len(data)
            yield data, time, linktype, wire_length
        for count, why in (
                (self._bad_times, 'a time that cannot be real'),
                (self._no_time, 'no time at all'),
                (self._no_interface, 'an interface the file does not describe')):
            if count:
                self.problems.append(problem(
                    'unusable_record', count=count,
                    text=f'{count:,} packet record{"s" if count != 1 else ""} carried '
                         f'{why} and could not be read.'))

    # ── stopping early ─────────────────────────────────────────────────────

    def _read(self, count):
        try:
            return self.file.read(count)
        except (EOFError, OSError, gzip.BadGzipFile):
            return b''              # a compressed file cut short or damaged

    def _stopped(self, start, damaged):
        """Account for everything from byte `start` on."""
        number = self.packets + 1
        if self.size is not None:
            left = f'the last {self.size - start:,} bytes'
        else:
            left = 'the rest of the file'
        if damaged:
            text = (f'The record of packet {number:,} is damaged. Reading stopped there and '
                    f'{left} were not read, so whatever they hold has not been examined.')
        else:
            text = (f'The capture file ends in the middle of packet {number:,}: {left} could '
                    f'not be read. The file was cut short when it was saved or copied, and '
                    f'any later packets are missing.')
        self.problems.append(problem('damaged' if damaged else 'cut_short', text))

    # ── classic pcap ───────────────────────────────────────────────────────

    def _classic(self, order, denominator):
        header = self._read(20)
        if len(header) < 20:
            self._stopped(0, damaged=False)
            return
        snaplen, network = struct.unpack(order + '12xII', header)
        # The upper bits carry FCS information, not the link type.
        self.linktype = linktype = network & 0xFFFF
        limit = max(snaplen, MAX_RECORD_BYTES)
        unpack = struct.Struct(order + 'IIII').unpack
        read, position = self._read, 24
        while True:
            header = read(16)
            if len(header) < 16:
                if header:
                    self._stopped(position, damaged=False)
                return
            seconds, fraction, length, wire_length = unpack(header)
            if length > limit:
                self._stopped(position, damaged=True)
                return
            data = read(length)
            if len(data) < length:
                self._stopped(position, damaged=False)
                return
            position += 16 + length
            # int / int is correctly rounded, so this is the double nearest to
            # the recorded time (see fastparse.iter_frames).
            yield data, (seconds * denominator + fraction) / denominator, linktype, wire_length

    # ── pcapng ─────────────────────────────────────────────────────────────

    def _pcapng(self):
        order, interfaces, position = '<', [], 0
        while True:
            head = self._read(8)
            if len(head) < 8:
                if head:
                    self._stopped(position, damaged=False)
                return
            if head[:4] == b'\x0a\x0d\x0d\x0a':
                # A new section: its own byte order, and interfaces from zero.
                magic = self._read(4)
                if len(magic) < 4:
                    self._stopped(position, damaged=False)
                    return
                order = {b'\x4d\x3c\x2b\x1a': '<', b'\x1a\x2b\x3c\x4d': '>'}.get(magic)
                if order is None:
                    self._stopped(position, damaged=True)
                    return
                kind, total, already = _SHB, struct.unpack(order + 'I', head[4:])[0], 4
                interfaces = []
            else:
                kind, total = struct.unpack(order + 'II', head)
                already = 0
            body_length = total - 12 - already
            if total % 4 or body_length < 0 or (
                    kind in (_EPB, _PB, _SPB) and total > 64 * MAX_RECORD_BYTES):
                self._stopped(position, damaged=True)
                return
            if self.size is not None and position + total > self.size:
                # Cut short, unless the length itself is what is wrong: a
                # packet block cannot be longer than a packet.
                self._stopped(position, damaged=total > MAX_RECORD_BYTES + 4096)
                return
            body = self._read(body_length)
            if len(body) < body_length or len(self._read(4)) < 4:
                self._stopped(position, damaged=False)
                return
            position += total

            if kind == _IDB:
                if len(body) < 8:
                    self._stopped(position - total, damaged=True)
                    return
                interfaces.append(self._interface(order, body))
                if self.linktype is None:
                    self.linktype = interfaces[0][0]
            elif kind in (_EPB, _PB):
                if len(body) < 20:
                    self._stopped(position - total, damaged=True)
                    return
                if kind == _EPB:
                    number, high, low, length, wire_length = struct.unpack(
                        order + 'IIIII', body[:20])
                else:
                    number, _drops, high, low, length, wire_length = struct.unpack(
                        order + 'HHIIII', body[:20])
                if length > len(body) - 20:
                    self._stopped(position - total, damaged=True)
                    return
                if number >= len(interfaces):
                    self._no_interface += 1
                    continue
                linktype, _snaplen, resolution, offset = interfaces[number]
                ticks = (high << 32) + low
                yield (body[20:20 + length], (ticks + offset * resolution) / resolution,
                       linktype, wire_length)
            elif kind == _SPB:
                # The simple packet block has no time field.
                if not interfaces:
                    self._no_interface += 1
                    continue
                yield b'', None, interfaces[0][0], 0

    @staticmethod
    def _interface(order, body):
        """(link type, snaplen, ticks per second, seconds to add) of an interface."""
        linktype, _reserved, snaplen = struct.unpack(order + 'HHI', body[:8])
        resolution, offset, position = 1_000_000, 0, 8
        while position + 4 <= len(body):
            code, length = struct.unpack(order + 'HH', body[position:position + 4])
            value = body[position + 4:position + 4 + length]
            position += 4 + length + (-length % 4)
            if code == 0:
                break
            if code == 9 and length == 1:        # if_tsresol
                exponent = value[0] & 0x7F
                resolution = 2 ** exponent if value[0] & 0x80 else 10 ** exponent
            elif code == 14 and length == 8:     # if_tsoffset, whole seconds
                offset = struct.unpack(order + 'q', value)[0]
        return linktype, snaplen, resolution, offset


def coverage(capture_problems, skipped, cut_to_length):
    """
    Everything about one capture that was not examined, for CaptureSession.unread.

    `skipped` counts frames no conversation could be read from, by reason (see
    fastparse.why_unread); `cut_to_length` is how many packets were recorded
    shorter than they were on the wire.
    """
    items = list(capture_problems)
    skipped = Counter(skipped)

    links = {k: n for k, n in skipped.items() if k.startswith('link type ')}
    if links:
        total = sum(links.values())
        named = ', '.join(sorted(k.removeprefix('link type ') for k in links))
        items.append(problem(
            'link_type', count=total,
            text=f'{total:,} packets use a link type this software cannot read ({named}) and '
                 f'were not examined.'))
    short = skipped.pop('header cut short', 0)
    if short:
        items.append(problem(
            'short_header', count=short,
            text=f'{short:,} packets are too short to hold the addresses and ports of a '
                 f'conversation and were not examined.'))
    if cut_to_length:
        items.append(problem(
            'snaplen', count=cut_to_length, level='note',
            text=f'{cut_to_length:,} packets were recorded only in part, because the capture '
                 f'was set to keep the first bytes of each. What was cut off is not in the '
                 f'file.'))
    other = {k: n for k, n in skipped.items() if n and k not in links}
    if other:
        total = sum(other.values())
        named = ', '.join(f'{k} {n:,}' for k, n in
                          sorted(other.items(), key=lambda i: (-i[1], i[0]))[:4])
        items.append(problem(
            'not_ip', count=total, level='note',
            text=f'{total:,} frames are not IP traffic ({named}) and are not examined.'))
    return items
