# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import threading
import time
from collections import Counter
from datetime import datetime, timezone as dt_timezone

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS
from scapy.packet import Padding

from . import fastdns, fastparse
from .features import shannon_entropy, dns_query_features, compute_flow_metrics
from .tls_fingerprint import fingerprint_payload


TCP_FLAG_MAP = {
    0x01: 'F', 0x02: 'S', 0x04: 'R',
    0x08: 'P', 0x10: 'A', 0x20: 'U',
}

WELL_KNOWN_PORTS = {
    20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET',
    25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
    143: 'IMAP', 443: 'HTTPS', 465: 'SMTPS', 587: 'SMTP',
    993: 'IMAPS', 995: 'POP3S', 3389: 'RDP', 8080: 'HTTP-ALT',
}

# Cap on per-flow entropy samples, and on bytes measured per sample.
#
# payload_entropy is therefore the mean of at most 40 samples of at most 512
# bytes each, taken in arrival order — at most 20 KB of a flow that may be
# hundreds of megabytes. That matters because the value is compared against
# exfil_entropy_high, which carries a real citation: the threshold is sourced
# and the measurement it judges is an estimate.
#
# The earlier comment here claimed the bound was "without materially changing
# the entropy estimate". Nothing established that, so it is not claimed. What
# is done instead: the policy is published through THRESHOLDS as informational,
# and every finding that rests on entropy states how many samples backed it, so
# an officer can see the estimate is an estimate.
#
# First-N rather than reservoir sampling is deliberate — a capture replayed
# twice must produce identical findings, and random sampling would not.
MAX_ENTROPY_SAMPLES = 40
ENTROPY_SAMPLE_BYTES = 512

# A 5-tuple is not a connection. Clients reuse ephemeral ports, so over a long
# capture the same tuple recurs for conversations hours apart; without a
# timeout they merge into one "flow" whose duration and intervals are
# meaningless. A real week-long server capture produced flows reporting 22,736
# seconds while carrying 148 bytes.
#
# Values are Zeek's, verified against its source rather than its docs:
# scripts/base/init-bare.zeek declares
#   const tcp_inactivity_timeout  = 5 min   (line 1791)
#   const udp_inactivity_timeout  = 1 min   (line 1797)
#   const icmp_inactivity_timeout = 1 min   (line 1803)
# Zeek also defines a timeout for unknown IP protocols; 1 min is used here for
# anything not listed, matching its UDP/ICMP choice.
IDLE_TIMEOUT_SECONDS = {'TCP': 300.0, 'UDP': 60.0, 'ICMP': 60.0}
DEFAULT_IDLE_TIMEOUT = 60.0

# How much further past its timeout a flow is kept before `drain` writes it
# out and frees the memory. See FlowAggregator.drain for what it protects
# against; `max_reordering` is the measurement that says whether it is enough.
#
# Five minutes of *capture* time, matching the longest timeout above. A packet
# arriving that far behind the newest one already read is not late delivery —
# it is two captures merged out of order, and `tests_streaming.py` fails
# loudly on such a file rather than quietly analysing it differently.
STREAM_MARGIN_SECONDS = 300.0
# The citation for these values is published once — as SRC_ZEEK_IDLE in
# detection.py, which reads IDLE_TIMEOUT_SECONDS from here and surfaces both
# through /api/detections/thresholds/. A second copy of the same source string
# lived here, referenced by nothing; two strings for one source is how they
# drift apart. It is not re-imported because detection.py imports this module.


def packet_timestamp(pkt):
    """
    The capture time recorded *in the packet*, not the time we happened to
    parse it.

    This distinction is the whole ballgame for forensics: an imported PCAP
    describes events that already happened, so every interval, duration and
    beacon period must come from pkt.time. Falling back to wall-clock is only
    correct for live capture, where the two are the same thing.

    Scapy exposes .time as EDecimal; float() keeps it JSON- and DB-friendly.
    """
    ts = getattr(pkt, 'time', None)
    if ts is None:
        return time.time()
    try:
        return float(ts)
    except (TypeError, ValueError):
        return time.time()


def flow_key(src_ip, dst_ip, src_port, dst_port, protocol):
    """
    Canonical bidirectional key: sorting the endpoints means packets in both
    directions map to the same flow, so we measure conversations rather than
    one-way streams.

    Note this says nothing about who *started* the conversation — that is
    tracked separately as the initiator, because sort order is an artefact of
    IP string comparison and carries no forensic meaning.
    """
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a <= b:
        return (a[0], a[1], b[0], b[1], protocol)
    return (b[0], b[1], a[0], a[1], protocol)



# How much of a client's opening is held while its ClientHello is incomplete.
# Our own bounds: a hello with two post-quantum key shares is under 4 KB.
HELLO_MAX_SEGMENTS = 12
HELLO_MAX_BYTES = 16 * 1024


def client_hello_stream(segments):
    """The contiguous bytes that begin with a TLS handshake record, or b''."""
    for start, first in segments.items():
        if first[:2] != b'\x16\x03':
            continue
        stream, following = first, (start + len(first)) % 2 ** 32
        while following in segments and segments[following]:
            part = segments[following]
            stream += part
            following = (following + len(part)) % 2 ** 32
        return stream
    return b''


def printable(text, limit):
    """
    Captured text as it can be stored: NUL written out as \\x00, cut to `limit`.

    PostgreSQL refuses a NUL in text, so one crafted name in one packet ended
    the import of the whole capture (audit of 28 Dec 2026, bug 12). It is
    written out rather than dropped, because a NUL in a host name is itself
    something an examiner wants to see.
    """
    return text.replace('\x00', '\\x00')[:limit]


def joined_addresses(addresses, limit):
    """As many whole addresses as fit; a cut one would be a different address."""
    text = ''
    for address in addresses:
        longer = f'{text}, {address}' if text else address
        if len(longer) > limit:
            break
        text = longer
    return text


class _NoLock:
    """A lock-shaped object that does nothing, for the single-threaded path."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FlowAggregator:
    """
    Accumulates packets into flow records in memory, then hands them to the
    persistence layer via finalize().

    Memory is bounded by the number of distinct flows, not by packet count,
    so a long capture of few conversations stays cheap. Callers ingesting
    very large PCAPs should stream packets in (see service.iter_pcap).
    """

    def __init__(self, thread_safe=False):
        # Live capture reads this aggregator from one thread while scapy's
        # sniffer writes to it from another, and iterating a dict that another
        # thread is inserting into raises RuntimeError partway through — which
        # would surface as an intermittently failing live capture rather than
        # as anything obviously threading-related.
        #
        # Off by default: reading a PCAP is single-threaded, and paying for a
        # lock on every packet of a multi-gigabyte file to protect against a
        # thread that does not exist is not free.
        self._lock = threading.Lock() if thread_safe else _NoLock()

        # Active flows, keyed by 5-tuple. A flow leaves here and joins
        # `completed` when the connection ends or goes idle, so a reused
        # ephemeral port starts a fresh record rather than extending an old one.
        self.flows = {}
        self.completed = []
        # A 5-tuple can now yield several flows, so DNS records cannot be
        # linked back by tuple. Each flow gets a unique id instead.
        self._next_uid = 0
        self.dns_records = []
        # (client_ip, transaction_id, qname) -> addresses seen in the reply
        self._dns_answers = {}
        # Flows that carried a DNS query. `drain` hands flows to the database
        # in batches, and a DNS record is linked to its flow by primary key —
        # so the caller has to remember the key of every flow a record will
        # point at. Remembering all of them would be a second table the size
        # of the first; this is the few thousand that are actually referenced.
        self.dns_flow_uids = set()
        self.total_packets = 0
        self.total_bytes = 0
        self.first_packet_time = None
        self.last_packet_time = None
        # The largest step *backwards* in capture time seen so far.
        #
        # Every timeout in this module is a statement about the gap between a
        # packet and the newest one seen, so a capture whose packets are badly
        # out of order is the one case where writing flows out early could
        # decide differently from reading the whole file first. It is measured
        # rather than assumed: `drain` keeps flows for STREAM_MARGIN_SECONDS
        # past their timeout, and the equivalence test checks this figure
        # against that margin instead of trusting that captures are ordered.
        self.max_reordering = 0.0
        # Frames that carry no conversation, by reason, and packets recorded
        # shorter than they were on the wire. See capfile.coverage.
        self.skipped = Counter()
        self.cut_to_length = 0

    # ── ingestion ────────────────────────────────────────────────────────

    def process(self, pkt):
        """
        Ingest one dissected scapy packet.

        This is the live-capture path: scapy's sniffer hands over packets it
        has already built, so there is nothing to be saved by parsing them
        again. Reading a PCAP goes through `process_frame` instead.
        """
        with self._lock:
            self._process(pkt)

    def process_frame(self, data, timestamp, linktype=fastparse.DLT_ETHERNET,
                      wire_length=None):
        """
        Ingest one captured frame straight from its bytes.

        The PCAP import path. `fastparse` reads the handful of header fields
        the flow model is defined over without constructing a scapy object,
        which is where nearly all of the import time used to go — see the
        module docstring in `fastparse.py` for the measurements.

        Frames it cannot read are skipped, exactly as the scapy path skips a
        packet with no IP layer, and counted in `skipped` by reason. Callers
        that need the general dissector for an unusual link type check
        `fastparse.supports` first and fall back.

        `wire_length` is the packet's length on the network. A capture set to
        keep only the first bytes of each packet records less, and volumes
        measured from the recorded bytes understated such a capture many times
        over (field audit, F-18).
        """
        parsed = fastparse.parse(data, linktype)
        if parsed is None:
            self.skipped[fastparse.why_unread(data, linktype)] += 1
            return
        if wire_length is None:
            wire_length = len(data)
        elif wire_length > len(data):
            self.cut_to_length += 1

        (src_ip, dst_ip, protocol, sport, dport, raw_flags, payload, data_len,
         seq) = parsed

        if protocol == 'TCP':
            flags = self._decode_tcp_flags(raw_flags)
        else:
            flags = ''
            if protocol == 'ICMP':
                # `fastparse` hands over the whole ICMP message because where
                # its header ends is a question about the message type, and
                # for error messages about the packet quoted inside it. Scapy
                # answers that; the cost is confined to ICMP, which is a
                # fraction of a percent of a capture.
                payload = self._icmp_payload(payload)

        with self._lock:
            self._ingest(src_ip, dst_ip, protocol, sport, dport, flags,
                         payload, wire_length, timestamp, None, data_len, seq)

    def _process(self, pkt):
        # Each `X in pkt` / `pkt[X]` pair walks the layer chain, and this
        # method used to do six such walks per packet (IP, IPv6, TCP, UDP,
        # ICMP, DNS) plus more inside the helpers. getlayer() returns the layer
        # or None in one traversal, so every lookup below happens exactly once
        # and the resolved layer is passed down rather than re-fetched.
        ip_layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip_layer is None:
            self.skipped[self._name_of(pkt)] += 1
            return

        protocol, sport, dport, flags, transport = self._classify(pkt)
        payload = self._payload_of(transport)
        # The dissector splits trailing link-layer padding off at the IP
        # length field and keeps it in the chain as a Padding layer; data is
        # what is left. Same number fastparse reads from the header.
        padding = pkt.getlayer(Padding)
        data_len = len(payload) - (len(padding) if padding is not None else 0)
        self._ingest(
            ip_layer.src, ip_layer.dst, protocol, sport, dport, flags,
            payload, max(len(pkt), getattr(pkt, 'wirelen', None) or 0),
            packet_timestamp(pkt), pkt, max(0, data_len),
            int(transport.seq) if protocol == 'TCP' else 0,
        )

    @staticmethod
    def _name_of(pkt):
        """What a packet without an IP layer is, for the count of those."""
        kind = getattr(pkt, 'type', None)
        if isinstance(kind, int):
            return fastparse.ethertype_name(kind)
        return pkt.name if isinstance(getattr(pkt, 'name', None), str) else 'unidentified'

    def _ingest(self, src_ip, dst_ip, protocol, sport, dport, flags, payload,
                pkt_len, now, scapy_pkt, data_len=None, seq=0):
        """
        Fold one packet into the flow table.

        Everything above this point differs between the two entry paths — one
        has a dissected object, the other has bytes. Everything from here down
        is the analysis, and it is deliberately shared: two copies of the flow
        model would be two things to keep in step, and the moment they drifted
        the same capture would yield different findings depending on how it
        arrived. `tests_fastparse.py` holds both paths to the same output.
        """

        self.total_packets += 1
        self.total_bytes += pkt_len

        if self.first_packet_time is None or now < self.first_packet_time:
            self.first_packet_time = now
        if self.last_packet_time is None:
            self.last_packet_time = now
        elif now > self.last_packet_time:
            self.last_packet_time = now
        else:
            # This packet is older than one already read. See `max_reordering`.
            self.max_reordering = max(self.max_reordering, self.last_packet_time - now)

        key = flow_key(src_ip, dst_ip, sport, dport, protocol)

        is_syn = (protocol == 'TCP' and 'S' in flags and 'A' not in flags)

        f = self.flows.get(key)
        if f is not None and self._starts_new_flow(f, protocol, now, is_syn, seq, src_ip, sport):
            self.completed.append(f)
            del self.flows[key]
            f = None

        if f is None:
            f = self._new_flow(key, protocol, src_ip, sport, now)
            self.flows[key] = f

        # Establish direction. A TCP SYN without ACK is definitive proof of
        # who opened the conversation, and overrides the first-seen guess —
        # captures frequently start mid-stream.
        if is_syn:
            f['initiator_ip'] = src_ip
            f['initiator_port'] = sport
            f['initiator_confirmed'] = True
            f['syn_seq'] = seq

        f['last_seen'] = max(f['last_seen'], now)
        f['first_seen'] = min(f['first_seen'], now)
        f['dst_ports'].add(dport)

        outbound = (src_ip == f['initiator_ip'] and sport == f['initiator_port'])
        if outbound:
            if 'A' in flags and 'R' not in flags:
                f['initiator_acked'] = True
            f['packets_sent'] += 1
            f['bytes_sent'] += pkt_len
            # Callback periodicity is a property of the *outbound* leg only.
            # Mixing in server replies alternates a ~0.2s response gap with
            # the real ~30s period and hides the beacon entirely.
            #
            # And of outbound *messages*, not outbound segments. A TCP
            # keep-alive "either contains no data or consists of one octet"
            # (RFC 1122 s.4.2.3.6), and a client that is only receiving sends
            # nothing but bare ACKs. Both are the transport talking to itself,
            # on the transport's schedule: Chromium probes idle sockets every
            # 45s (kTCPKeepAliveSeconds) to hold NAT state open. Counted as
            # sends, an idle browser tab is a perfect beacon — which is what
            # C2_BEACON_KEEPALIVE reported on 9 of 16 ordinary captures,
            # clustered at ~10s and ~45s on ports 80 and 443 (research/158).
            # A remote-access trojan's heartbeat is an application message and
            # carries data, so it is still counted.
            if data_len is None:
                data_len = len(payload) if payload else 0
            if protocol != 'TCP' or data_len > 1:
                f['timestamps_out'].append(now)
        else:
            f['packets_received'] += 1
            f['bytes_received'] += pkt_len

        f['timestamps'].append(now)

        if flags:
            f['tcp_flags'].update(flags)

        if not f['app_protocol']:
            # A guess from the port number, not a dissection. Recorded as such:
            # the dashboard's protocol ranking would otherwise report "SSH"
            # about anything on 22, which is exactly what a tunnel hiding on a
            # permitted port relies on. Overwritten below by a real
            # observation — an HTTP Host header, a TLS ClientHello, a DNS
            # message — whenever one is available.
            guessed = WELL_KNOWN_PORTS.get(dport) or WELL_KNOWN_PORTS.get(sport) or ''
            if guessed:
                f['app_protocol'] = guessed
                f['app_protocol_source'] = 'port'

        if payload and len(f['entropy_samples']) < MAX_ENTROPY_SAMPLES:
            f['entropy_samples'].append(
                shannon_entropy(payload[:ENTROPY_SAMPLE_BYTES])
            )

        # `DNS in pkt` walks the layer chain on every packet. DNS rides port
        # 53, and a tunnel must use 53 too — that is the whole point of the
        # technique, it is the port allowed out. Gating on the port first
        # skips the traversal for the overwhelming majority of packets.
        if 53 in (sport, dport):
            dns = self._dns_layer(scapy_pkt, protocol, payload)
            if dns is not None:
                self._process_dns(dns, f, src_ip, dst_ip, now)

        if protocol == 'TCP' and payload:
            # Trimmed to the IP length: Ethernet pads short frames, and padding
            # in the middle of a reassembled handshake would corrupt it.
            self._process_app_layer(
                payload if data_len is None else payload[:data_len], f, dport, seq)

    def _classify(self, pkt):
        """
        Return (protocol, sport, dport, tcp_flags, transport_layer).

        The transport layer is returned so callers can read its payload
        without walking the chain again.
        """
        tcp = pkt.getlayer(TCP)
        if tcp is not None:
            return 'TCP', tcp.sport, tcp.dport, self._decode_tcp_flags(tcp.flags), tcp
        udp = pkt.getlayer(UDP)
        if udp is not None:
            return 'UDP', udp.sport, udp.dport, '', udp
        icmp = pkt.getlayer(ICMP)
        if icmp is not None:
            # ICMP has no ports. Following the Cisco NetFlow convention, the
            # type and code are packed into the destination port field as
            # type*256 + code, so the message kind survives flow aggregation.
            # Without it every ICMP flow looks alike, and the tunnel rule
            # cannot tell an echo request carrying data from a destination-
            # unreachable error — which quotes the original packet headers and
            # is therefore also large.
            return 'ICMP', 0, (int(icmp.type) * 256) + int(icmp.code), '', icmp
        return 'OTHER', 0, 0, '', None

    def _starts_new_flow(self, f, protocol, now, is_syn, seq=0, src_ip='', sport=0):
        """
        Whether this packet begins a new conversation on an existing 5-tuple.

        Two independent signals:

        * **A fresh SYN.** A TCP SYN without ACK on a tuple that already
          carries traffic is a new connection by definition — the client
          reused the ephemeral port. This is exact, not heuristic. The same
          SYN sent again is not one: a retransmission repeats the sequence
          number (RFC 9293 s.3.8.1), and counting each as a connection turned
          the operating system's retry timer into a beacon (audit of 28 Dec
          2026, bug 26).
        * **Idle gap.** For everything else (UDP, ICMP, captures that begin
          mid-stream and never show a SYN), a silence longer than the
          protocol's inactivity timeout ends the flow, as Zeek does.

        Only forward gaps count: packets can arrive slightly out of order and
        a negative gap must never split a flow.
        """
        if is_syn and (f['packets_sent'] + f['packets_received']) > 0:
            # Once the opener has acknowledged anything, the handshake is over and
            # another SYN can only be a new connection.
            repeated = (f['syn_seq'] == seq and not f['initiator_acked']
                        and f['initiator_ip'] == src_ip
                        and f['initiator_port'] == sport)
            if not repeated:
                return True

        timeout = IDLE_TIMEOUT_SECONDS.get(protocol, DEFAULT_IDLE_TIMEOUT)
        return (now - f['last_seen']) > timeout

    def _new_flow(self, key, protocol, src_ip, sport, now):
        self._next_uid += 1
        return {
            '_uid': self._next_uid,
            'src_ip': key[0], 'src_port': key[1],
            'dst_ip': key[2], 'dst_port': key[3],
            'protocol': protocol,
            # Provisional: the first packet we saw. Upgraded on a TCP SYN.
            'initiator_ip': src_ip,
            'initiator_port': sport,
            'initiator_confirmed': False,
            'packets_sent': 0, 'packets_received': 0,
            'bytes_sent': 0, 'bytes_received': 0,
            'first_seen': now, 'last_seen': now,
            'timestamps': [],
            'timestamps_out': [],
            'entropy_samples': [],
            'tcp_flags': set(),
            # The sequence number of the SYN that opened it, None until one is seen.
            'syn_seq': None,
            # Whether the opener ever sent an ACK, which is what completes a
            # handshake; the server's RST/ACK to a refused probe does not.
            'initiator_acked': False,
            # The client's first segments, until its ClientHello is complete.
            'hello_segments': None,
            'dst_ports': set(),
            'dns_query_count': 0,
            'longest_dns_label': 0,
            'max_dns_entropy': 0.0,
            'app_protocol': '',
            'app_protocol_source': '',
            'http_host': '',
            'tls_sni': '',
            'ja4_fingerprint': '',
            'ja4_raw': '',
        }

    def _icmp_payload(self, message):
        """
        The payload of an ICMP message: the bytes that were on the wire.

        This used to be `bytes(ICMP(message).payload)`. That cost 11.9s per
        60,000 messages, and — found while replacing it — did not return bytes
        from the capture at all. scapy re-serialises whatever it dissected the
        quoted packet into, so an ICMP error quoting a CLDAP or SNMP datagram
        came back with its ASN.1 re-encoded at a different length. Which
        messages that happened to depended on which scapy layers were imported:
        0 divergent with only `scapy.layers.inet` loaded, 94 of 13,511 once
        `capture.service` pulled in `scapy.all`.

        `payload_entropy` is derived from this, and the ICMP tunnelling rule
        reads that, so the old behaviour made a finding depend on the import
        graph. See `tests_equivalence.IcmpCorpusTests` and
        research/153_PCAP_ENGINE_PERFORMANCE.md; the change moved 450 of 94,811
        stored entropy values on that capture and no findings at all.
        """
        return fastparse.icmp_payload(message)

    def _payload_of(self, transport):
        if transport is None:
            return b''
        try:
            return bytes(transport.payload)
        except Exception:
            return b''

    def _decode_tcp_flags(self, flag_value):
        return ''.join(
            char for bit, char in TCP_FLAG_MAP.items() if int(flag_value) & bit
        )

    def _dns_layer(self, scapy_pkt, protocol, payload):
        """
        The DNS message for a packet already known to be on port 53.

        Two sources, one result — a `fastdns.DnsMessage` either way, so the
        flow model has a single reading to maintain rather than one per ingest
        path. The live path has a packet scapy already dissected and converts
        it; the import path reads the bytes directly, which is 55–96x faster
        than building a scapy `DNS` per message and was the largest single cost
        in the import (see `fastdns`).

        Returning None is not an error: traffic on 53 that is not a DNS
        message — a tunnel carrying something else, or a capture truncated
        before the header — simply has no message to record.
        """
        if scapy_pkt is not None:
            return fastdns.from_scapy(scapy_pkt.getlayer(DNS))

        if not payload:
            return None
        try:
            return fastdns.parse(payload, over_tcp=(protocol == 'TCP'))
        except Exception:
            return None

    def _process_dns(self, dns, f, src_ip, dst_ip, now):
        # Callers gate on port 53, which is necessary but not sufficient:
        # traffic on 53 that was not dissected as DNS (truncated, or something
        # else entirely on that port) yields no usable question section.
        if dns is None:
            return

        if dns.qr == 1:
            self._record_dns_answers(dns, dst_ip)
            return

        qname = dns.qname
        feats = dns_query_features(qname)
        f['dns_query_count'] += 1
        f['longest_dns_label'] = max(f['longest_dns_label'], feats['subdomain_length'])
        f['max_dns_entropy'] = max(f['max_dns_entropy'], feats['query_entropy'])
        f['app_protocol'] = 'DNS'
        f['app_protocol_source'] = 'observed'

        qtype = dns.qtype

        self.dns_flow_uids.add(f['_uid'])
        self.dns_records.append({
            '_answer_key': (src_ip, int(dns.id), qname.rstrip('.').lower()),
            'src_ip': src_ip,
            'query_name': printable(qname.rstrip('.'), 512),
            'query_type': printable(qtype, 12),
            'subdomain_length': feats['subdomain_length'],
            'label_count': feats['label_count'],
            'query_entropy': feats['query_entropy'],
            'timestamp': datetime.fromtimestamp(now, tz=dt_timezone.utc),
            'flow_uid': f['_uid'],
        })

    def _record_dns_answers(self, dns, client_ip):
        """
        Remember the addresses a response carried, keyed to its query.

        `response_ip` was a column on the model, exposed on the API, that
        nothing ever wrote — a field promising data it never delivered. It
        matters for forensics: a tunnelling domain that resolves to the same
        host as the C2 channel ties two findings to one operator, and an
        analyst cannot make that link from query names alone.

        Correlation uses the transaction ID together with the client address
        and the queried name, which is the association the protocol itself
        provides. Matching on name alone would merge unrelated lookups of the
        same host made minutes apart.
        """
        qname = dns.qname.rstrip('.').lower()
        key = (client_ip, int(dns.id), qname)
        addresses = self._dns_answers.setdefault(key, [])

        # `answers` already holds only the A and AAAA addresses: CNAME/NS and
        # friends carry names, which belong to a different question than
        # "where did this go", and the filtering happens once in `fastdns`
        # rather than at each reader.
        for text in dns.answers:
            if text not in addresses:
                addresses.append(text)

    def _process_app_layer(self, payload, f, dport, seq=0):
        # HTTP Host header
        if dport in (80, 8080) and not f['http_host']:
            try:
                text = payload[:400].decode('utf-8', errors='ignore')
                for line in text.split('\r\n'):
                    if line.lower().startswith('host:'):
                        f['http_host'] = printable(line.split(':', 1)[1].strip(), 255)
                        f['app_protocol'] = 'HTTP'
                        f['app_protocol_source'] = 'observed'
                        break
            except Exception:
                pass

        # TLS ClientHello — the destination domain and the client's JA4
        # fingerprint, both readable although the session is encrypted. This
        # is the "encrypted traffic analysis without decryption" capability.
        #
        # Gated on 443 for cost, not correctness: parsing every TCP payload in
        # a multi-gigabyte capture to look for a handshake is not affordable,
        # and TLS on a non-standard port is what rule_unknown_long_channel is
        # for. A capture where that matters can be re-run with the port list
        # widened; pretending otherwise would be the wrong trade to hide.
        elif dport == 443 and not f['ja4_fingerprint']:
            ja4, ja4_raw, sni = self._client_hello(payload, f, seq)
            if ja4:
                f['ja4_fingerprint'] = ja4
                f['ja4_raw'] = ja4_raw
                f['app_protocol'] = 'TLS'
                f['app_protocol_source'] = 'observed'
            if sni and not f['tls_sni']:
                f['tls_sni'] = printable(sni, 255)
                f['app_protocol'] = 'TLS'
                f['app_protocol_source'] = 'observed'

    @staticmethod
    def _client_hello(payload, f, seq):
        """
        (ja4, ja4_raw, server name) once the client's ClientHello is complete.

        A hello with a post-quantum key share does not fit one packet, and until
        29 Dec 2026 such a connection had no server name and no fingerprint
        (audit, bug 30). The client's first segments are held, bounded by
        HELLO_MAX_SEGMENTS and HELLO_MAX_BYTES, and joined by sequence number,
        so segments that arrive out of order still make one hello.
        """
        found = fingerprint_payload(payload)
        held = f['hello_segments']
        if found[0] or held is False:           # False: held enough, not a hello
            f['hello_segments'] = False
            return found
        if held is None:
            held = f['hello_segments'] = {}
        held.setdefault(seq, payload)
        found = fingerprint_payload(client_hello_stream(held))
        if found[0] or (len(held) >= HELLO_MAX_SEGMENTS
                        or sum(map(len, held.values())) >= HELLO_MAX_BYTES):
            f['hello_segments'] = False
        return found

    # ── output ───────────────────────────────────────────────────────────

    def finalize(self):
        """
        Convert in-memory state into database-ready dicts.

        Read-only with respect to the aggregator, which is what lets live
        capture call it repeatedly on a session that is still growing.

        `drain` is the destructive counterpart, for the import path. The two
        are not meant to be mixed on one aggregator: drained flows are gone
        from memory, so a finalize() afterwards describes only what is left.
        """
        with self._lock:
            return self._finalize()

    def drain(self, force=False):
        """
        Flow records that can no longer change, **removed** from memory.

        Why a capture is written out in pieces
        --------------------------------------
        Holding every flow until the last packet is read means holding the
        whole capture: a 209 MB file of scan traffic produced 940,733 flows,
        about 5.4 GB, and the import died. Nothing here is buffered for its
        own sake — it is buffered because a flow that is still open might
        still change. Once it cannot, there is no reason to keep it.

        What "can no longer change" means
        ---------------------------------
        Two groups:

        * flows already retired onto `completed` — a new SYN or an idle gap
          ended them, they have left `self.flows`, and a later packet on the
          same 5-tuple starts a fresh record whatever happens here;
        * flows whose last packet is further behind the newest packet in the
          capture than their inactivity timeout plus STREAM_MARGIN_SECONDS.

        The margin is what makes the second group safe. `_starts_new_flow`
        attaches a packet to an existing flow only if it arrives within the
        timeout of that flow's last packet, so a flow dropped under this rule
        could only be wrongly dropped by a packet arriving more than
        STREAM_MARGIN_SECONDS behind the newest one already read. That is a
        measurable property of a capture, not an assumption: `max_reordering`
        records the largest such step, and the equivalence test asserts it.

        Expiring idle state to bound memory is what flow tools do — it is the
        purpose Zeek gives its inactivity timers, whose values this module
        already uses (see IDLE_TIMEOUT_SECONDS).

        `force=True` takes everything, for the end of the file.
        """
        with self._lock:
            return self._drain(force)

    def _drain(self, force):
        ready = self.completed
        self.completed = []

        if force:
            ready.extend(self.flows.values())
            self.flows = {}
        elif self.last_packet_time is not None:
            watermark = self.last_packet_time
            expired = [
                key for key, f in self.flows.items()
                if (watermark - f['last_seen']) >
                (IDLE_TIMEOUT_SECONDS.get(f['protocol'], DEFAULT_IDLE_TIMEOUT)
                 + STREAM_MARGIN_SECONDS)
            ]
            for key in expired:
                ready.append(self.flows.pop(key))

        return [self._flow_record(f) for f in ready]

    def _finalize(self):
        # Flows retired mid-capture plus those still open at the end.
        results = [self._flow_record(f)
                   for f in [*self.completed, *self.flows.values()]]
        return results, self.dns_output()

    def changes(self, seen):
        """
        What is new or different since the caller last asked, for a live watch.

        `seen` is the caller's own dictionary. It maps the uid of every flow that
        is still open to its packet count at the last call, and it is updated
        here. Flows that have ended are returned one last time and then released,
        so a watch that runs for days holds its open conversations and not every
        conversation it ever saw.

        Returns (flow records, uids that have ended, DNS records). A DNS record
        is returned when it is new and again when its reply arrives, with `index`
        naming it. `finalize` converted everything on every call, and its DNS
        output attached replies once only, so a reply that came in the window
        after its query was lost.
        """
        with self._lock:
            changed, ended = [], []
            for flow in self.completed:
                changed.append(self._flow_record(flow))
                ended.append(flow['_uid'])
                seen.pop(flow['_uid'], None)
            self.completed = []
            for flow in self.flows.values():
                count = flow['packets_sent'] + flow['packets_received']
                if seen.get(flow['_uid']) != count:
                    seen[flow['_uid']] = count
                    changed.append(self._flow_record(flow))

            names = []
            for index, record in enumerate(self.dns_records):
                addresses = joined_addresses(
                    self._dns_answers.get(record.get('_answer_key'), []), 255)
                if record.get('_reported') != addresses:
                    record['_reported'] = addresses
                    names.append({
                        **{k: v for k, v in record.items() if not k.startswith('_')},
                        'response_ip': addresses, 'index': index,
                    })
            return changed, ended, names

    def _flow_record(self, f):
        metrics = compute_flow_metrics(f)
        return {
            'src_ip': f['src_ip'],
            'dst_ip': f['dst_ip'],
            'src_port': f['src_port'],
            'dst_port': f['dst_port'],
            'protocol': f['protocol'],
            'initiator_ip': f['initiator_ip'],
            'initiator_port': f['initiator_port'],
            'initiator_confirmed': f['initiator_confirmed'],
            'packets_sent': f['packets_sent'],
            'packets_received': f['packets_received'],
            'bytes_sent': f['bytes_sent'],
            'bytes_received': f['bytes_received'],
            'first_seen': datetime.fromtimestamp(f['first_seen'], tz=dt_timezone.utc),
            'last_seen': datetime.fromtimestamp(f['last_seen'], tz=dt_timezone.utc),
            'unique_dst_ports': len(f['dst_ports']),
            'tcp_flags_seen': ''.join(sorted(f['tcp_flags'])),
            'initiator_acked': (f['initiator_acked'] if f['protocol'] == 'TCP' else None),
            'app_protocol': f['app_protocol'],
            'app_protocol_source': f['app_protocol_source'],
            'dns_query_count': f['dns_query_count'],
            'longest_dns_label': f['longest_dns_label'],
            'max_dns_entropy': round(f['max_dns_entropy'], 4),
            'http_host': f['http_host'],
            'tls_sni': f['tls_sni'],
            'ja4_fingerprint': f['ja4_fingerprint'],
            'ja4_raw': f['ja4_raw'],
            '_uid': f['_uid'],
            '_timestamps': f['timestamps'],
            **metrics,
        }

    def dns_output(self):
        """
        The DNS records, each carrying the addresses its reply returned.

        Called once, at the end. A reply is only seen after the record for its
        query already exists, so the association cannot be made during the
        stream — which is also why DNS records are not written out with the
        flows they belong to, but held and written last.
        """
        for record in self.dns_records:
            if '_answer_key' in record:
                addresses = self._dns_answers.get(record.pop('_answer_key'), [])
                record['response_ip'] = joined_addresses(addresses, 255)
        return self.dns_records
