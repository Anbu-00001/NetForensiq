# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
TCP stream reassembly, and honest reporting of where it is uncertain.

The problem this has to face
----------------------------
Reassembling a TCP stream is not concatenation. Segments arrive out of order,
get retransmitted, and can overlap while carrying *different bytes* for the
same sequence range. Ptacek and Newsham showed in 1998 that operating systems
resolve those overlaps differently — some keep the first arrival, some the
last — which means the reconstructed conversation depends on an assumption
about the machine that received it.

Intrusion detection solves this by guessing: Snort's target-based reassembly is
configured with the destination OS so the sensor reassembles the way the victim
would. That is the right answer for a sensor, whose job is to predict what the
target saw.

It is the wrong answer here. A forensic examiner is not predicting; they are
testifying. So this module does not guess an OS and does not silently pick a
winner. It keeps the first arrival, states that it does, and — when a later
segment contradicts an earlier one — records the conflict and reports the
reconstruction as ambiguous. An examiner shown a conversation is shown, in the
same breath, whether anyone could have made it say something else.

What it also refuses to do
--------------------------
It never invents bytes. A gap in the capture — a segment that was never
recorded — ends the current run and starts a new one at the correct offset,
rather than being padded with zeros or closed up. A capture that missed the
middle of a file transfer must not produce a file that looks complete.

Nothing is stored
-----------------
Reconstruction reads the sealed exhibit and returns bytes to the caller. The
decoded content of a communication is not written into the analysis database:
a working table full of message bodies is a second copy of the intercepted
material, in a place with weaker handling than the exhibit it came from.
"""

from dataclasses import dataclass, field

from . import fastparse
from .capfile import CaptureFile

SEQ_SPACE = 1 << 32
SEQ_HALF = 1 << 31

# Per direction. A conversation larger than this is reported truncated rather
# than read into memory whole; the number is a working limit for a review pane,
# not a claim about what TCP can carry.
MAX_STREAM_BYTES = 32 * 1024 * 1024

POLICY = 'first-arrival'


@dataclass
class Conflict:
    """Two segments claimed the same sequence range and disagreed."""
    offset: int
    length: int
    kept_from_packet: int
    contradicted_by_packet: int

    def describe(self):
        return (
            f'{self.length} byte(s) at offset {self.offset}: packet '
            f'#{self.contradicted_by_packet} re-sent this range with different '
            f'content from packet #{self.kept_from_packet}. The first arrival '
            f'was kept; a receiving host might have kept the other.'
        )


@dataclass
class Gap:
    """A sequence range that no captured packet carried."""
    offset: int
    length: int

    def describe(self):
        return (f'{self.length} byte(s) missing at offset {self.offset} — '
                f'never captured.')


@dataclass
class Stream:
    """One direction of a conversation, plus what is wrong with it."""
    src: str = ''
    dst: str = ''
    src_port: int = 0
    dst_port: int = 0
    # Contiguous runs of recovered bytes as (offset, data). More than one run
    # means the capture has holes in it.
    runs: list = field(default_factory=list)
    # For each run, the number of the packet each byte came from. It is what
    # lets the two directions be put in the order they were said.
    packet_of: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
    retransmissions: int = 0
    started_mid_stream: bool = False
    truncated: bool = False
    bytes_recovered: int = 0

    @property
    def is_ambiguous(self):
        """
        True when the reconstruction is not the only defensible one.

        This is the field that belongs in a report. Everything else describes
        how the bytes were obtained; this says whether to rely on them.
        """
        return bool(self.conflicts)

    @property
    def is_complete(self):
        return not self.gaps and not self.started_mid_stream and not self.truncated

    def data(self):
        """The recovered bytes, runs joined. Only meaningful when complete."""
        return b''.join(run[1] for run in self.runs)

    def caveats(self):
        """Everything a reader must be told before believing the content."""
        notes = []
        if self.started_mid_stream:
            notes.append(
                'The capture began after this connection was established, so '
                'the start of the conversation is not present. Offsets are '
                'relative to the first byte captured, not to the first byte '
                'sent.'
            )
        for gap in self.gaps:
            notes.append(gap.describe())
        for conflict in self.conflicts:
            notes.append(conflict.describe())
        if self.retransmissions:
            notes.append(
                f'{self.retransmissions} retransmitted segment(s) carried '
                f'identical bytes and were discarded as duplicates.'
            )
        if self.truncated:
            notes.append(
                f'Reconstruction stopped at {MAX_STREAM_BYTES:,} bytes. The '
                f'conversation continues beyond what is shown.'
            )
        return notes


def _distance(seq, reference):
    """
    How far `seq` lies after `reference`, negative if before it.

    Signed, because sequence numbers wrap: read unsigned, a segment one packet
    early became a four-gigabyte gap (audit of 28 Dec 2026, bug 25).
    """
    return (seq - reference + SEQ_SPACE // 2) % SEQ_SPACE - SEQ_SPACE // 2


class _DirectionBuilder:
    """Accumulates one direction's segments and resolves them at the end."""

    def __init__(self):
        self.segments = []      # (relative_seq, data, packet_index)
        self.base = None
        self.saw_syn = False
        self.furthest = 0       # the largest offset so far, to unwrap against

    def note_syn(self, seq):
        # The SYN consumes one sequence number, so the first data byte is at
        # ISN + 1. Getting this wrong shifts the entire stream by one byte,
        # which is invisible in text and fatal in a binary.
        base = (seq + 1) % SEQ_SPACE
        if self.base is not None and self.segments:
            # Data arrived ahead of the SYN: move it onto the real origin.
            shift = _distance(self.base, base)
            self.segments = [(o + shift, d, i) for o, d, i in self.segments]
            self.furthest += shift
        self.base = base
        self.saw_syn = True

    def add(self, seq, data, packet_index):
        if not data:
            return
        if self.base is None:
            # No SYN seen: the capture started mid-connection. Anchor on the
            # first data byte we did see and say so, rather than pretending
            # offset 0 is the start of the conversation.
            self.base = seq
        # Measured from the furthest point reached, so a stream longer than the
        # 32-bit space keeps counting upwards.
        offset = self.furthest + _distance(seq, (self.base + self.furthest) % SEQ_SPACE)
        if self.saw_syn and offset < 0:
            # Before the first byte of the conversation: a keep-alive probe
            # re-sends the octet before the window (RFC 9293 s.3.8.4).
            data, offset = data[-offset:], 0
            if not data:
                return
        self.furthest = max(self.furthest, offset)
        self.segments.append((offset, data, packet_index))

    def build(self, stream):
        stream.started_mid_stream = not self.saw_syn and bool(self.segments)
        if not self.segments:
            return stream

        # Stable sort: equal offsets keep capture order, which is what makes
        # "first arrival" mean the first one on the wire.
        self.segments.sort(key=lambda s: s[0])
        if self.segments[0][0] < 0:
            # No SYN, and an earlier segment arrived later: count from it.
            first = self.segments[0][0]
            self.segments = [(o - first, d, i) for o, d, i in self.segments]

        # written[offset] -> (byte, packet_index), built as runs.
        recovered = bytearray()
        provenance = []          # packet index per recovered byte
        origin = None            # offset of recovered[0]
        runs = []

        for offset, data, packet_index in self.segments:
            if origin is None:
                origin = offset

            end_of_recovered = origin + len(recovered)

            if offset > end_of_recovered:
                # A hole. Close the current run and start a new one rather
                # than joining across bytes nobody captured.
                if recovered:
                    runs.append((origin, bytes(recovered)))
                    stream.packet_of.append(provenance)
                stream.gaps.append(Gap(end_of_recovered, offset - end_of_recovered))
                recovered = bytearray()
                provenance = []
                origin = offset

            overlap_start = offset
            overlap_end = min(offset + len(data), origin + len(recovered))
            if overlap_end > overlap_start:
                # This range is already recovered. Compare rather than trust.
                existing = recovered[overlap_start - origin:overlap_end - origin]
                incoming = data[:overlap_end - overlap_start]
                if existing == incoming:
                    stream.retransmissions += 1
                else:
                    # The disagreement is the finding. Report the whole
                    # overlapping range, not the individual differing bytes:
                    # an examiner needs to know which span is contested.
                    kept = provenance[overlap_start - origin]
                    stream.conflicts.append(Conflict(
                        offset=overlap_start,
                        length=overlap_end - overlap_start,
                        kept_from_packet=kept,
                        contradicted_by_packet=packet_index,
                    ))

            fresh = data[max(0, (origin + len(recovered)) - offset):]
            if fresh:
                recovered.extend(fresh)
                provenance.extend([packet_index] * len(fresh))

            if len(recovered) >= MAX_STREAM_BYTES:
                stream.truncated = True
                del recovered[MAX_STREAM_BYTES:]
                break

        if recovered:
            runs.append((origin, bytes(recovered)))
            stream.packet_of.append(provenance)

        stream.runs = runs
        stream.bytes_recovered = sum(len(run[1]) for run in runs)
        return stream


@dataclass
class Record:
    """One TCP segment, reduced to the fields reassembly needs."""
    index: int
    src: str
    src_port: int
    dst: str
    dst_port: int
    seq: int
    syn: bool
    payload: bytes


def reassemble_records(records, four_tuple):
    """
    Rebuild both directions of one TCP conversation from normalised records.

    `four_tuple` is (client_ip, client_port, server_ip, server_port) and names
    the direction treated as client-to-server. Getting that the wrong way round
    does not fail loudly — it produces a transcript in which the server appears
    to issue the commands — so callers derive it from the flow's recorded
    initiator rather than from whichever address happens to be in `src_ip`.

    Returns (client_to_server, server_to_client). Either may be empty: a
    connection that was refused carries no payload, which is a fact about the
    capture rather than a failure.
    """
    src_ip, src_port, dst_ip, dst_port = four_tuple
    forward, reverse = _DirectionBuilder(), _DirectionBuilder()

    for record in records:
        key = (record.src, record.src_port, record.dst, record.dst_port)
        if key == (src_ip, src_port, dst_ip, dst_port):
            builder = forward
        elif key == (dst_ip, dst_port, src_ip, src_port):
            builder = reverse
        else:
            continue

        # A SYN — with or without ACK — opens its own direction and consumes
        # one sequence number.
        if record.syn:
            builder.note_syn(record.seq)
        if record.payload:
            builder.add(record.seq, record.payload, record.index)

    c2s = forward.build(Stream(src=src_ip, dst=dst_ip,
                               src_port=src_port, dst_port=dst_port))
    s2c = reverse.build(Stream(src=dst_ip, dst=src_ip,
                               src_port=dst_port, dst_port=src_port))
    return c2s, s2c


def reassemble(packets, four_tuple):
    """Same, from (index, scapy packet) pairs. Used by the tests."""
    from scapy.layers.inet import TCP

    records = []
    for index, packet in packets:
        if TCP not in packet:
            continue
        ip_layer = packet.getlayer('IP') or packet.getlayer('IPv6')
        if ip_layer is None:
            continue
        tcp = packet[TCP]
        records.append(Record(
            index=index, src=ip_layer.src, src_port=tcp.sport,
            dst=ip_layer.dst, dst_port=tcp.dport, seq=tcp.seq,
            syn=bool(tcp.flags.S), payload=bytes(tcp.payload),
        ))
    return reassemble_records(records, four_tuple)


# One conversation is rebuilt by walking the exhibit, so this bounds the walk.
# A capture large enough to hit it will still have produced its flow records;
# only the transcript is affected, and the caller is told the scan stopped.
MAX_PACKETS_SCANNED = 2_000_000

TCP_SYN = 0x02


class UnsupportedCapture(Exception):
    """The capture's link layer is one this reader will not guess at."""


def _parse_tcp(raw, linktype, index):
    """
    One packet as a Record, or None if it is not TCP over IP.

    Read by `fastparse`, the reader that built the flow table, so the two cannot
    disagree about which packets belong to a conversation. This module had a
    second header parser that knew fewer link types and no IPv6 extension
    headers.

    The payload is cut to the length the IP header gives. Ethernet pads short
    frames, and padding appended to a stream looks like real data.
    """
    if not fastparse.supports(linktype):
        raise UnsupportedCapture(
            f'Link type {linktype} is not one this reader understands. The '
            f'flow records for this capture are unaffected; only transcript '
            f'reconstruction needs the link layer stripped.'
        )
    parsed = fastparse.parse(raw, linktype)
    if parsed is None or parsed[2] != 'TCP':
        return None
    src, dst, _protocol, src_port, dst_port, flags, payload, data_len, seq = parsed
    return Record(index=index, src=src, src_port=src_port, dst=dst,
                  dst_port=dst_port, seq=seq, syn=bool(flags & TCP_SYN),
                  payload=payload[:data_len])


def conversation_endpoints(flow):
    """
    (client_ip, client_port, server_ip, server_port) for a recorded flow.

    Orienting a transcript the wrong way round produces one in which the server
    issues the commands: wrong, and wrong quietly. See Flow.endpoints.
    """
    return flow.endpoints()


# Stored times are rounded to the microsecond; packet times are doubles.
CLOCK_ROUNDING = 5e-6


def reassemble_flow(pcap_path, flow):
    """
    Rebuild one recorded Flow from the exhibit it came from.

    Headers are parsed directly rather than through a full packet dissector.
    That is not premature optimisation: finding one conversation means walking
    the whole capture, and dissecting every layer of every packet to read four
    fields took forty seconds on a 28 MB exhibit — long enough that nobody
    would use the feature. Only the fields reassembly needs are read.

    Decryption is transparent; `readable` hands back a plaintext path and
    removes it afterwards.
    """
    from evidence.crypto import readable

    client_ip, client_port, server_ip, server_port = conversation_endpoints(flow)
    endpoints = {
        (client_ip, client_port, server_ip, server_port),
        (server_ip, server_port, client_ip, client_port),
    }

    # Only packets from this conversation's own time. A client may use the same
    # port again, and every packet with these four numbers used to be taken, so
    # two flows both showed the first conversation (audit, bug 25).
    begins = flow.first_seen.timestamp() - CLOCK_ROUNDING
    ends = flow.last_seen.timestamp() + CLOCK_ROUNDING

    records = []
    with readable(pcap_path) as plaintext, CaptureFile(plaintext) as capture:
        for index, (raw, time, linktype, _wire_length) in enumerate(capture, start=1):
            if index > MAX_PACKETS_SCANNED:
                break
            if not begins <= time <= ends:
                continue
            record = _parse_tcp(raw, linktype, index)
            if record is None:
                continue
            if (record.src, record.src_port,
                    record.dst, record.dst_port) in endpoints:
                records.append(record)

    return reassemble_records(
        records, (client_ip, client_port, server_ip, server_port))
