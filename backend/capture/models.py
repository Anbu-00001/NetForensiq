# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
from django.core.serializers.json import DjangoJSONEncoder
from django.db import models
from django.conf import settings


class CaptureSession(models.Model):
    """One capture run — either live sniffing or an imported PCAP file."""

    class Source(models.TextChoices):
        LIVE = 'live', 'Live Interface'
        PCAP = 'pcap', 'Imported PCAP'

    class State(models.TextChoices):
        RUNNING = 'running', 'Running'
        STOPPED = 'stopped', 'Stopped'
        COMPLETED = 'completed', 'Completed'
        FAILED = 'failed', 'Failed'

    class Stage(models.TextChoices):
        """Which part of an import is running now. See the progress fields."""

        READING = 'reading', 'Reading packets'
        ANALYSING = 'analysing', 'Running detection rules'
        DONE = 'done', 'Finished'

    name = models.CharField(max_length=150)
    source_type = models.CharField(max_length=10, choices=Source.choices)
    interface = models.CharField(max_length=200, blank=True)
    # As long as EvidenceRecord.stored_path, which is what goes in it.
    pcap_filename = models.CharField(max_length=500, blank=True)
    bpf_filter = models.CharField(max_length=255, blank=True)

    # The address space being monitored in THIS capture, in the sense Snort
    # and Suricata use $HOME_NET. Comma-separated CIDRs; blank means fall back
    # to the deployment-wide default in settings.
    #
    # It belongs on the capture and not in settings because the answer is a
    # property of the traffic, not of the install: an office capture is
    # RFC 1918 and a capture of a public-facing server is not. With one global
    # value, loading the second case silently inverts every egress rule
    # applied to the first.
    home_net = models.CharField(max_length=400, blank=True)

    # The sealed exhibit this analysis was run against.
    #
    # Without it, a finding could only be tied back to evidence by matching
    # filenames — which is not a relationship, it is a coincidence that usually
    # holds. The project's whole claim is that an assertion about a network
    # traces to a hashed artefact in custody; that trace has to be a foreign
    # key.
    #
    # PROTECT, not CASCADE: deleting an exhibit must not silently take the
    # analysis of it with it. String reference because evidence links back to
    # capture in the other direction.
    evidence = models.ForeignKey(
        'evidence.EvidenceRecord', null=True, blank=True,
        on_delete=models.PROTECT, related_name='sessions',
    )

    state = models.CharField(max_length=12, choices=State.choices, default=State.RUNNING)

    # When we processed the capture. For an imported PCAP this is the import
    # time and says nothing about when the traffic occurred.
    started_at = models.DateTimeField(auto_now_add=True)
    ended_at = models.DateTimeField(null=True, blank=True)

    # When the traffic actually happened, taken from the packets themselves.
    # Keeping these separate from started_at/ended_at is what lets an analyst
    # testify about the events rather than about our processing run.
    capture_start = models.DateTimeField(null=True, blank=True)
    capture_end = models.DateTimeField(null=True, blank=True)

    packet_count = models.BigIntegerField(default=0)
    byte_count = models.BigIntegerField(default=0)
    flow_count = models.IntegerField(default=0)

    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='capture_sessions',
    )
    error_message = models.TextField(blank=True)

    # What of the file was not read: a list of {'code', 'count', 'text'}, empty
    # when everything was. Null for captures imported before 29 Dec 2026, which
    # is a different answer from "nothing was missed". See capture/outcome.py.
    unread = models.JSONField(null=True, blank=True, default=None)

    # How far an import has got, written by the process doing the work.
    #
    # An import used to happen inside the HTTP request that uploaded the file,
    # so the only progress report was the browser still spinning. On a real
    # 46 MB capture that was 102 seconds of nothing, and at the hackathon it
    # was a page that "kept loading and never finished" with no way to tell a
    # working import from a dead one (research/155 s.4.2).
    #
    # These fields are that missing report. They describe the *processing* run
    # and carry no forensic weight: nothing here is evidence about the
    # traffic, so an import interrupted halfway leaves stale numbers that the
    # API marks as stale rather than trusting.
    progress_stage = models.CharField(max_length=12, blank=True)
    progress_packets = models.BigIntegerField(default=0)
    progress_flows = models.IntegerField(default=0)
    # An estimate. See service._Progress._read_estimate for how it is derived
    # and why it can lag the true position.
    progress_bytes_read = models.BigIntegerField(default=0)
    progress_total_bytes = models.BigIntegerField(default=0)
    # The heartbeat. A running session whose last report is older than
    # STALE_AFTER_SECONDS is one whose worker is gone — killed, crashed, or
    # restarted under it — and the API says so instead of reporting an import
    # that will never finish as still in progress.
    progress_updated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-started_at']

    def __str__(self):
        return f"{self.name} [{self.source_type}] {self.packet_count} pkts"


class Flow(models.Model):
    """
    An aggregated bidirectional conversation between two endpoints.
    This is the unit the ML model scores in Phase 3.
    """

    session = models.ForeignKey(
        CaptureSession, on_delete=models.CASCADE, related_name='flows',
    )

    # 5-tuple identity. src/dst here are the canonical (sorted) endpoints and
    # carry no directional meaning — use initiator_ip for that.
    src_ip = models.GenericIPAddressField()
    dst_ip = models.GenericIPAddressField()
    src_port = models.IntegerField(default=0)
    dst_port = models.IntegerField(default=0)
    protocol = models.CharField(max_length=12)

    # Who opened the conversation. Confirmed by a TCP SYN where available,
    # otherwise inferred from the first packet observed. Everything
    # directional (bytes_sent, bytes_ratio) is measured relative to this.
    initiator_ip = models.GenericIPAddressField(null=True, blank=True)
    initiator_port = models.IntegerField(default=0)
    initiator_confirmed = models.BooleanField(default=False)

    # Volume features
    packets_sent = models.IntegerField(default=0)
    packets_received = models.IntegerField(default=0)
    bytes_sent = models.BigIntegerField(default=0)
    bytes_received = models.BigIntegerField(default=0)

    # Timing features, derived from packet timestamps
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    duration_seconds = models.FloatField(default=0.0)

    # Inter-packet gap statistics — the basis of beaconing detection.
    interval_count = models.IntegerField(default=0)
    interval_mean = models.FloatField(default=0.0)
    interval_median = models.FloatField(default=0.0)
    interval_stddev = models.FloatField(default=0.0)
    interval_mad = models.FloatField(default=0.0)
    interval_dispersion = models.FloatField(default=0.0)

    # Behavioural features
    avg_packet_size = models.FloatField(default=0.0)
    packets_per_second = models.FloatField(default=0.0)
    bytes_ratio = models.FloatField(default=0.0)      # sent / (sent+received)
    unique_dst_ports = models.IntegerField(default=1)
    payload_entropy = models.FloatField(default=0.0)
    # Number of samples behind payload_entropy — see MAX_ENTROPY_SAMPLES.
    entropy_sample_count = models.IntegerField(default=0)
    # Both directions merged. Whether a handshake completed cannot be read off
    # it, because a refusal carries an ACK too; initiator_acked says that.
    tcp_flags_seen = models.CharField(max_length=40, blank=True)
    # Whether the opener sent an ACK of its own. Null for flows that are not
    # TCP and for captures imported before 29 Dec 2026.
    initiator_acked = models.BooleanField(null=True, blank=True)

    # Application-layer metadata
    app_protocol = models.CharField(max_length=20, blank=True)
    # Whether app_protocol was read off the wire or guessed from the port.
    # "SSH because the port was 22" and "TLS because we parsed a ClientHello"
    # are different claims, and only one of them survives a tunnel hiding on
    # a permitted port.
    app_protocol_source = models.CharField(
        max_length=10, blank=True,
        choices=[('observed', 'Observed in the payload'),
                 ('port', 'Inferred from the port number')],
    )
    dns_query_count = models.IntegerField(default=0)
    longest_dns_label = models.IntegerField(default=0)
    max_dns_entropy = models.FloatField(default=0.0)
    http_host = models.CharField(max_length=255, blank=True)
    tls_sni = models.CharField(max_length=255, blank=True)
    # JA4, not JA3. Salesforce retired JA3 and its own README points at
    # FoxIO's successor; since Chrome 110 randomised ClientHello extension
    # order in 2023, a real browser produces a different JA3 every connection,
    # so the hash stops identifying anything. JA4 sorts the lists before
    # hashing, which is exactly what survives that. See capture/tls_fingerprint.py.
    #
    # ja4_raw keeps the sorted cipher and extension lists in the clear: an
    # analyst asked in court why two flows share a fingerprint can point at
    # the values, not at twelve hex characters.
    ja4_fingerprint = models.CharField(max_length=64, blank=True, db_index=True)
    ja4_raw = models.TextField(blank=True)

    # Populated by the detection engine (capture/detection.py).
    # risk_score is the 0-100 rollup of matched rules.
    #
    # There was an `anomaly_score` here too, documented as "the separate
    # unsupervised score". No unsupervised model exists in this codebase, so
    # the column was always null and the API published a field that would
    # never carry a value. It is gone rather than filled with something
    # invented; if a model is ever trained, the field comes back with it.
    is_analyzed = models.BooleanField(default=False)
    risk_score = models.IntegerField(null=True, blank=True)

    class Meta:
        ordering = ['-last_seen']
        indexes = [
            models.Index(fields=['src_ip']),
            models.Index(fields=['dst_ip']),
            models.Index(fields=['session', 'last_seen']),
            models.Index(fields=['risk_score']),
        ]

    def endpoints(self):
        """
        (client_ip, client_port, server_ip, server_port): who opened it, to whom.

        src and dst are only the sorted endpoints. Reading dst as "the server"
        named the wrong end and the wrong port whenever the server's address
        sorts first as text, which for a client in 192.168.x.x is about half of
        all public addresses (audit of 28 Dec 2026, bug 13). Everything that
        needs a direction asks here.

        The opener is known from its SYN, or else assumed to be whoever sent the
        first packet captured; `initiator_confirmed` says which.
        """
        if (self.initiator_ip
                and (self.initiator_ip, self.initiator_port) == (self.dst_ip, self.dst_port)):
            return self.dst_ip, self.dst_port, self.src_ip, self.src_port
        return self.src_ip, self.src_port, self.dst_ip, self.dst_port

    @property
    def client_ip(self):
        return self.endpoints()[0]

    @property
    def server_ip(self):
        return self.endpoints()[2]

    @property
    def service_port(self):
        """
        The port that was contacted. For ICMP, type*256 + code of the first
        message, which the aggregator keeps in the port of whoever received it.
        """
        return self.endpoints()[3]

    def __str__(self):
        client, client_port, server, server_port = self.endpoints()
        return f"{client}:{client_port} → {server}:{server_port} [{self.protocol}]"


class DNSRecord(models.Model):
    """DNS queries — the primary signal for tunneling detection."""

    session = models.ForeignKey(
        CaptureSession, on_delete=models.CASCADE, related_name='dns_records',
    )
    flow = models.ForeignKey(
        Flow, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='dns_records',
    )

    src_ip = models.GenericIPAddressField()
    query_name = models.CharField(max_length=512)
    query_type = models.CharField(max_length=12, blank=True)
    # Addresses the reply carried, comma-separated. A/AAAA only: CNAME and
    # NS records answer a different question than 'where did this resolve'.
    response_ip = models.CharField(max_length=255, blank=True)

    subdomain_length = models.IntegerField(default=0)
    label_count = models.IntegerField(default=0)
    query_entropy = models.FloatField(default=0.0)

    timestamp = models.DateTimeField()

    class Meta:
        ordering = ['-timestamp']
        indexes = [models.Index(fields=['session', 'timestamp'])]

    def __str__(self):
        return f"{self.src_ip} → {self.query_name}"


class DetectionQuerySet(models.QuerySet):
    def standing(self):
        """
        Findings that an officer has not dismissed.

        One rule everywhere (audit of 28 Dec 2026, bug 52): whatever describes a
        machine or a capture, or leaves the building, counts these. A dismissed
        finding stays in the database, on the findings page and in its own list
        at the end of the report, with who dismissed it and why.
        """
        return self.exclude(triage_status=Detection.Triage.DISMISSED)


class Detection(models.Model):
    """
    A single finding against a flow or host, produced by a named rule.

    Each row carries the rule that fired, the observed values that triggered
    it, and the threshold it was compared against. An investigator asked
    "why is this flagged?" in court can read the answer off the record
    instead of appealing to a model's judgement — which is the reason
    detection is rules-first here.
    """

    objects = DetectionQuerySet.as_manager()

    class Severity(models.TextChoices):
        LOW = 'low', 'Low'
        MEDIUM = 'medium', 'Medium'
        HIGH = 'high', 'High'
        CRITICAL = 'critical', 'Critical'


    class Method(models.TextChoices):
        RULE = 'rule', 'Deterministic rule'
        MODEL = 'model', 'Unsupervised model'

    session = models.ForeignKey(
        CaptureSession, on_delete=models.CASCADE, related_name='detections',
    )
    flow = models.ForeignKey(
        Flow, null=True, blank=True,
        on_delete=models.CASCADE, related_name='detections',
    )

    rule_id = models.CharField(max_length=64)
    title = models.CharField(max_length=200)
    category = models.CharField(max_length=40)
    severity = models.CharField(max_length=10, choices=Severity.choices)
    method = models.CharField(max_length=10, choices=Method.choices, default=Method.RULE)

    # 0.0-1.0. For rules this reflects how far past the threshold the
    # observation sits, not a probability of maliciousness.
    confidence = models.FloatField(default=0.0)

    # Plain-language explanation shown to the investigator and printed into
    # the evidence report.
    rationale = models.TextField()

    # The numbers behind the finding: {"observed": ..., "threshold": ...,
    # "source": "<citation for the threshold>"}.
    evidence = models.JSONField(default=dict, blank=True)

    subject_ip = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    # ── Analyst review (human-in-the-loop) ──
    # Nothing here is auto-actioned. A detection is a prompt for a human to
    # look, and the machine's opinion is never the final word on the record —
    # which is both good SOC practice and the only defensible posture when the
    # output may end up in a chargesheet.
    class Triage(models.TextChoices):
        NEW = 'new', 'Awaiting review'
        CONFIRMED = 'confirmed', 'Confirmed by analyst'
        DISMISSED = 'dismissed', 'Dismissed — false positive'
        ESCALATED = 'escalated', 'Escalated'

    severity_rank = models.PositiveSmallIntegerField(
        default=0, db_index=True,
        help_text='Numeric rank of severity, so ordering is by urgency rather '
                  'than by the alphabet.',
    )

    triage_status = models.CharField(
        max_length=12, choices=Triage.choices, default=Triage.NEW, db_index=True,
    )
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='reviewed_detections',
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_note = models.TextField(blank=True)

    class Meta:
        # Ordering by the severity CharField sorts alphabetically, and
        # descending that gives medium > low > high > critical — the Findings
        # list would put medium- and low-severity rows *above* critical ones
        # under severity-coloured chips implying rank. severity_rank is the
        # explicit ordering key; see severity_rank_for().
        # `-id` makes it total: without it, rows that tie could appear on two
        # pages of a list or on none (audit of 28 Dec 2026, bug 62).
        ordering = ['-severity_rank', '-confidence', '-id']

        # These were written inside save() rather than here, so none of them
        # existed. Every one backs a query the API actually issues: the
        # dashboard's severity breakdown, the per-rule counts, and the search
        # by subject address.
        indexes = [
            models.Index(fields=['session', 'severity']),
            models.Index(fields=['rule_id']),
            models.Index(fields=['subject_ip']),
        ]

    @staticmethod
    def severity_rank_for(severity):
        """
        The 0-100 weight for a severity, from the published thresholds.

        The table used to be duplicated here as bare literals while
        detection.py derived its copy from THRESHOLDS and called itself the
        "single source of truth". Both were live on different write paths —
        bulk_create through detection.py, individual saves through here — and
        they agreed only by coincidence. Retuning a published threshold would
        have left the two disagreeing with no test to notice.

        Imported inside the call because detection.py imports this module.
        """
        from .detection import SEVERITY_WEIGHT

        return SEVERITY_WEIGHT.get(severity, 0)

    def save(self, *args, **kwargs):
        # Denormalised so the database can order on it; bulk_create bypasses
        # save(), so analyse_session sets it explicitly too.
        self.severity_rank = self.severity_rank_for(self.severity)
        super().save(*args, **kwargs)

    def __str__(self):
        return f"[{self.severity}] {self.rule_id} · {self.subject_ip or '-'}"

class IOCFeed(models.Model):
    """
    A threat-intelligence feed, as imported from a file.

    Why a file and never a fetch
    ---------------------------
    The obvious design is for the analysis node to download the feed. It is
    also wrong twice over. The examination workstation is air-gapped, so it
    cannot; and if it could, it should not — an evidence machine that opens
    outbound connections while a capture is loaded has just introduced traffic
    of its own into an environment whose whole purpose is establishing what
    traffic existed. The feed is downloaded elsewhere, carried in, and imported
    with its provenance recorded.

    What provenance means here
    --------------------------
    A blocklist match is an assertion by a third party, and its worth depends
    entirely on facts about the file: which list, obtained from where, when,
    and hashing to what. `retrieved_on` is **stated by the importing officer**
    rather than inferred from a file timestamp, because a copied file's mtime
    says when it was copied.

    The reason this matters is staleness. Addresses are reassigned. A blocklist
    downloaded a year after a capture may name an address that belonged to
    somebody else entirely at the time the packets were recorded, and a finding
    that does not disclose the gap between the two dates is an accusation with
    a hole in it. `capture/ioc.py` computes and reports that gap on every
    match.
    """

    class Format(models.TextChoices):
        FEODO_IP = 'feodo_ip', 'abuse.ch Feodo Tracker — IP blocklist CSV'
        URLHAUS = 'urlhaus', 'abuse.ch URLhaus — URL CSV'
        PLAIN_IP = 'plain_ip', 'Plain list — one address per line'
        PLAIN_DOMAIN = 'plain_domain', 'Plain list — one domain per line'

    name = models.CharField(max_length=160)
    # Where the officer says it came from. Recorded verbatim; never fetched.
    source = models.CharField(max_length=500, blank=True)
    fmt = models.CharField(max_length=20, choices=Format.choices)

    file_name = models.CharField(max_length=255, blank=True)
    file_sha256 = models.CharField(max_length=64)
    file_bytes = models.BigIntegerField(default=0)

    # Stated at import, not read off the filesystem.
    retrieved_on = models.DateField()
    # Some feeds carry their own generation timestamp in a header comment. Null
    # when the file does not say, rather than filled in with the import date.
    published_on = models.DateTimeField(null=True, blank=True)

    licence = models.CharField(max_length=200, blank=True)
    notes = models.TextField(blank=True)

    entry_count = models.IntegerField(default=0)
    # Lines that hold data and could not be read as an entry, so that a feed
    # whose format changed upstream is noticed.
    rows_skipped = models.IntegerField(default=0)
    # Entries that are a full web address. A capture seldom shows one, so these
    # are compared with what an app package contains and not with traffic.
    url_count = models.IntegerField(default=0)
    # Set when a newer version of the same feed is imported. What a publisher
    # has taken off its list must stop producing findings; what was found while
    # it was listed keeps its own copy of the line.
    retired_at = models.DateTimeField(null=True, blank=True)
    imported_at = models.DateTimeField(auto_now_add=True)
    imported_by = models.ForeignKey(
        'accounts.User', null=True, blank=True,
        on_delete=models.SET_NULL, related_name='ioc_feeds',
    )

    class Meta:
        ordering = ['-retrieved_on', '-imported_at']

    def __str__(self):
        return f'{self.name} ({self.retrieved_on})'


class IOCIndicator(models.Model):
    """
    One entry from a feed.

    `source_line` keeps the row exactly as the file had it. A finding quotes it
    rather than paraphrasing, so an officer asked "where does this claim come
    from" can answer with the line and the file's digest instead of with the
    name of a website.
    """

    class Kind(models.TextChoices):
        IPV4 = 'ipv4', 'IPv4 address'
        IPV6 = 'ipv6', 'IPv6 address'
        DOMAIN = 'domain', 'Domain name'
        URL = 'url', 'URL'

        # There is deliberately no JA3 kind. abuse.ch's SSL blocklist publishes
        # JA3 MD5s; this tool computes JA4, and the two are different
        # constructions over different inputs — a JA3 hash cannot be compared
        # against a JA4 string, and no arrangement of them makes it possible.
        # Importing JA3 indicators would produce a feed that loads cleanly,
        # reports a healthy entry count and can never match anything, which is
        # worse than not supporting the format at all.

    feed = models.ForeignKey(
        IOCFeed, on_delete=models.CASCADE, related_name='indicators',
    )
    kind = models.CharField(max_length=10, choices=Kind.choices)
    value = models.CharField(max_length=512)
    # Whatever the feed said about it — malware family, port, confidence.
    context = models.CharField(max_length=300, blank=True)
    # The date the feed itself attributes to the entry, where it carries one.
    listed_on = models.DateTimeField(null=True, blank=True)
    # The host of a listed web address. The publisher listed one address on it,
    # not the site, so this matches that exact name and nothing under it.
    from_url = models.BooleanField(default=False)
    source_line = models.TextField(blank=True)

    class Meta:
        unique_together = [('feed', 'kind', 'value')]
        indexes = [
            models.Index(fields=['kind', 'value']),
        ]

    def __str__(self):
        return f'{self.kind}:{self.value}'


class LiveMonitorState(models.Model):
    """
    What the live monitor is doing, held where every worker can see it.

    Why this is a table and not a module variable
    ============================================
    It was a module variable, and that worked perfectly in development and not
    at all in the container. The application runs under gunicorn with three
    workers: `start` spawned its capture thread inside one process, and the
    next `status` request was balanced onto a different one, which had never
    heard of it. The monitor ran, found traffic and raised alerts, while the
    dashboard reported that nothing had ever been started — the exact failure
    the panel exists to prevent, reproduced by the panel itself.

    Shared state between processes has to live somewhere both can reach, and
    the database is already there. One row, `pk=1`, rewritten at the end of
    each window.

    How stopping crosses the process boundary
    =========================================
    The same way, in reverse. `stop()` sets `stop_requested` on the row; the
    capture thread — wherever it is running — reads that field between windows
    and finishes cleanly. No signals, no shared memory, no message broker to
    install on a machine with no network.

    How a dead worker is told from a quiet one
    =========================================
    `last_heartbeat_at` is written every window. A row that says `running` with
    a heartbeat older than a few windows means the process holding the thread
    died — a restart, an OOM kill — and `is_stale` says so instead of leaving
    a permanently "running" monitor that is watching nothing. A capture that
    stopped without saying so is the failure mode this whole panel is built
    around, and it must not be the panel's own failure mode.
    """

    # How many windows may pass with no heartbeat before the row is not to be
    # believed. Three rather than one: a busy window on a large session can
    # overrun, and calling that dead would cry wolf.
    STALE_AFTER_WINDOWS = 3

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)

    running = models.BooleanField(default=False)
    stop_requested = models.BooleanField(default=False)

    # As long as the same fields on CaptureSession.
    interface = models.CharField(max_length=200, blank=True)
    window_seconds = models.PositiveIntegerField(default=30)
    home_net = models.CharField(max_length=400, blank=True)
    bpf_filter = models.CharField(max_length=255, blank=True)

    session = models.ForeignKey(
        CaptureSession, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='+',
    )
    started_by = models.ForeignKey(
        'accounts.User', null=True, blank=True,
        on_delete=models.SET_NULL, related_name='+',
    )
    started_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    last_window_at = models.DateTimeField(null=True, blank=True)
    last_heartbeat_at = models.DateTimeField(null=True, blank=True)

    error = models.TextField(blank=True)

    windows = models.PositiveIntegerField(default=0)
    packets = models.BigIntegerField(default=0)
    flows = models.PositiveIntegerField(default=0)
    findings_total = models.PositiveIntegerField(default=0)
    findings_new_total = models.PositiveIntegerField(default=0)
    alerts_attempted = models.PositiveIntegerField(default=0)
    alerts_delivered = models.PositiveIntegerField(default=0)

    # Bounded lists, so one long-running monitor cannot grow the row without
    # limit. The window history is what the activity strip draws.
    recent = models.JSONField(default=list, blank=True)
    newest_findings = models.JSONField(default=list, blank=True)
    deliveries = models.JSONField(default=list, blank=True)

    class Meta:
        verbose_name = 'live monitor state'
        verbose_name_plural = 'live monitor state'

    @classmethod
    def load(cls):
        """The single row, created on first use."""
        state, _ = cls.objects.get_or_create(pk=1)
        return state

    @property
    def is_stale(self):
        """
        Claims to be running, but nothing has checked in for too long.

        This is how the process that held the capture thread dying is told from
        a network with nothing on it.
        """
        if not self.running:
            return False
        if self.last_heartbeat_at is None:
            return False
        from django.utils import timezone as _tz
        silence = (_tz.now() - self.last_heartbeat_at).total_seconds()
        return silence > self.window_seconds * self.STALE_AFTER_WINDOWS

    def __str__(self):
        return f"monitor on {self.interface or '-'} ({'running' if self.running else 'idle'})"


class UpdateBundle(models.Model):
    """
    A signed update bundle that has been applied to this installation.

    The record is the audit trail for how new indicator feeds and engine
    reference data arrived: who published it (by key, not by the name the bundle
    claims), which sequence number, what it contained, who applied it and when.

    The uniqueness of (publisher_fingerprint, sequence) is what stops a bundle
    being applied twice and an older one being applied after a newer one — the
    rollback attack — and it is enforced by the database, so two operators racing
    cannot both succeed.
    """

    publisher_fingerprint = models.CharField(max_length=64, db_index=True)
    # What the bundle *says* its publisher is called. Display only: trust is by
    # key, and a bundle can claim any name it likes.
    publisher_name = models.CharField(max_length=200, blank=True)
    sequence = models.PositiveBigIntegerField()
    bundle_sha256 = models.CharField(max_length=64)
    created = models.DateTimeField()
    expires = models.DateTimeField()
    applied_at = models.DateTimeField(auto_now_add=True)
    applied_by = models.CharField(max_length=150, blank=True)
    # What the bundle carried, as {type, name, sha256, size} — enough to see what
    # changed without keeping the payloads a second time.
    contents = models.JSONField(default=list)
    # True when the operator applied it after its expiry date, knowingly.
    applied_after_expiry = models.BooleanField(default=False)

    class Meta:
        ordering = ['-applied_at']
        constraints = [
            models.UniqueConstraint(fields=['publisher_fingerprint', 'sequence'],
                                    name='one_application_per_sequence'),
        ]

    def __str__(self):
        return f'update #{self.sequence} from {self.publisher_fingerprint[:16]}'


class ApkExamination(models.Model):
    """
    What the APK engine concluded about a sample, recorded when it concluded it.

    The result used to exist only in the HTTP response and as one line of the audit
    log. A tier that nobody can look up later cannot be compared with anything,
    cannot be shown beside a second opinion, and cannot be checked against what the
    engine would say now. This keeps the conclusion and, since 29 Dec 2026, the whole
    report with the exhibit it belongs to, and the identity of the exact bytes examined.

    `analysed_sha256` is the hash of the package the engine actually read. When a
    sample arrives inside a ZIP the exhibit's own hash is the ZIP's, and every other
    tool that examines the package reports the *inner* file's hash; this is the
    column that lets the two be matched.
    """

    evidence = models.ForeignKey(
        'evidence.EvidenceRecord', on_delete=models.CASCADE, related_name='apk_examinations',
    )
    analysed_sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    package = models.CharField(max_length=255, blank=True)
    tier = models.PositiveSmallIntegerField()
    tier_label = models.CharField(max_length=80)
    # Which behaviours and integrity indicators set the tier — ids, not prose.
    basis_ids = models.JSONField(default=list)
    engine_version = models.CharField(max_length=20, blank=True)
    # The baseline table in force. A tier means something only relative to it
    # (research/163), so it is recorded with the verdict.
    baselines_sha256 = models.CharField(max_length=64, blank=True)
    examined_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='apk_examinations',
    )
    examined_at = models.DateTimeField(auto_now_add=True)
    # What the examiner's screen showed. Without it the behaviours, their call
    # paths and the addresses were gone as soon as the page was closed, and an
    # investigator, who may read the result but not submit a sample, never saw
    # them (audit of 28 Dec 2026, bug 64). Null for examinations before that.
    report = models.JSONField(null=True, blank=True, encoder=DjangoJSONEncoder)

    class Meta:
        ordering = ['-examined_at']

    def __str__(self):
        return f'{self.evidence_id}: tier {self.tier} ({self.package or "unparsed"})'


class ThirdPartyReport(models.Model):
    """
    Another tool's report about a sample, filed beside it as a second opinion.

    It is **derived analysis, not evidence**, and is kept apart from the exhibit for
    the reason the platform keeps its own findings apart: opinion computed from the
    evidence is not the evidence. The report's bytes are kept (encrypted at rest when
    the store is) so what was filed can be re-read and re-hashed, and the facts
    that matter are extracted into `summary` so that nothing has to parse a 150 KB
    document to show them.

    `subject_sha256` is what the *report* says it describes. The link to an exhibit
    exists only when that hash matches a sealed one; this system does not take the
    importer's word that two different hashes are the same sample.
    """

    class Tool(models.TextChoices):
        MOBSF = 'mobsf', 'MobSF'

    tool = models.CharField(max_length=20, choices=Tool.choices)
    tool_version = models.CharField(max_length=40, blank=True)
    subject_sha256 = models.CharField(max_length=64, db_index=True)
    report_sha256 = models.CharField(max_length=64, db_index=True)
    report_bytes = models.BigIntegerField()
    stored_path = models.CharField(max_length=500)
    encrypted_at_rest = models.BooleanField(default=False)
    summary = models.JSONField(default=dict)

    evidence = models.ForeignKey(
        'evidence.EvidenceRecord', null=True, blank=True, on_delete=models.SET_NULL,
        related_name='third_party_reports',
    )
    imported_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='third_party_reports',
    )
    imported_at = models.DateTimeField(auto_now_add=True)
    note = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ['-imported_at']
        constraints = [
            # The same report is not filed twice against the same exhibit; filing
            # it twice would make one opinion look like two.
            models.UniqueConstraint(fields=['report_sha256', 'evidence'],
                                    name='one_filing_per_report_and_exhibit'),
        ]

    def __str__(self):
        return f'{self.tool} {self.tool_version} on {self.subject_sha256[:12]}'

