# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Keep the packets of a live capture, and seal them when it ends.

Only uploaded and imported files used to become exhibits. `capture_phone` said
in its help that it sealed what it captured, asked for the case and the origin,
and sealed nothing (audit of 28 Dec 2026, bug 20): the findings were left
without the traffic they were about.

The packets are written to a private temporary file as they arrive and handed to
`evidence.service.ingest_evidence` at the end, which hashes and seals them like
any other exhibit. Between those two moments the file is not in evidence. The
exhibit's notes say when the capture ran and on which interface, so the gap
between the last packet and the sealing can be read from the record.

If sealing fails, the file is kept and the error names it. It may be the only
copy of traffic that will not come again.
"""

import os
import shutil
import tempfile

from django.utils import timezone

# A capture that is being recorded ends when its file reaches this size, so that
# the exhibit and the analysis cover the same packets. 2 GB by default.
MAX_BYTES = int(os.environ.get('LIVE_RECORDING_MAX_MB', '2048')) * 1024 * 1024


class SealingFailed(RuntimeError):
    """The packets were captured and could not be taken into evidence."""


class Recorder:
    def __init__(self):
        self.directory = tempfile.mkdtemp(prefix='netforensiq-live-')
        self.path = os.path.join(self.directory, 'live-capture.pcap')
        self.started = timezone.now()
        self.packets = self.bytes = 0
        self._writer = None

    @property
    def full(self):
        return self.bytes >= MAX_BYTES

    def wrap(self, process):
        """The callback for the sniffer: write the packet, then hand it on."""
        def receive(packet):
            # The file keeps microseconds. Rounding first makes the analysis and
            # the exhibit agree on every time to the last digit.
            packet.time = round(float(packet.time), 6)
            if not self.full:
                self._write(packet)
                process(packet)
        return receive

    def _write(self, packet):
        if self._writer is None:
            from scapy.utils import PcapWriter
            self._writer = PcapWriter(self.path, sync=False)
        self._writer.write(packet)
        self.packets += 1
        self.bytes += len(packet) + 16

    def seal(self, session, *, user, bpf_filter='', **declared):
        """Take the file into evidence and tie it to the session."""
        from evidence.service import ingest_evidence, record_analysis

        if self._writer is None:
            shutil.rmtree(self.directory, ignore_errors=True)
            return None
        self._writer.close()
        ended = timezone.now()
        notes = [
            f'Captured live on {session.interface} from {self.started:%Y-%m-%d %H:%M:%S} '
            f'to {ended:%Y-%m-%d %H:%M:%S} UTC: {self.packets} packets.',
            f'Capture filter: {bpf_filter}.' if bpf_filter else 'No capture filter.',
        ]
        if self.full:
            notes.append(f'The capture ended because the file reached '
                         f'{MAX_BYTES // (1024 * 1024)} MB.')
        given = (declared.pop('acquisition_notes', '') or '').strip()
        if given:
            notes.append(given)
        try:
            record = ingest_evidence(self.path, collected_by=user,
                                     acquisition_notes=' '.join(notes), **declared)
        except Exception as exc:
            message = (f'The captured packets could not be sealed: {exc} They are kept, '
                       f'unsealed, in {self.path}. Move them somewhere safe and import them.')
            session.error_message = ' '.join(filter(None, [session.error_message, message]))
            session.state = session.State.FAILED
            session.ended_at = ended
            session.save(update_fields=['error_message', 'state', 'ended_at'])
            raise SealingFailed(message) from exc
        session.evidence = record
        session.pcap_filename = str(record.stored_path)
        session.save(update_fields=['evidence', 'pcap_filename'])
        # The rules ran while it was being recorded, before there was an exhibit.
        # After a failure there is no complete analysis to enter.
        if session.state != session.State.FAILED:
            record_analysis(session, actor=user)
        shutil.rmtree(self.directory, ignore_errors=True)
        return record
