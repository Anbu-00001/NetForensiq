# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Import a capture file through the browser.

Why this exists
---------------
Until now the only way to get a capture into the system was
`manage.py import_pcap` at a terminal. That is fine for the person who built
it and wrong for the person meant to use it: an investigating officer handed a
USB stick by a complainant should not need a shell prompt, and asking them to
type a path is how the wrong file gets sealed.

What it does NOT relax
----------------------
Everything the command line enforces, this enforces. The file is copied into
the evidence store and hashed before anything reads it, custody is attributed
to the signed-in officer, and provenance must be declared rather than assumed.
An upload is a slower, more careful path than a download — it takes custody of
something — so it is deliberately not a drag-and-drop that succeeds silently.
"""

import os

from rest_framework import status
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from accounts.models import AuditLog
from accounts.permissions import IsInvestigatorOrReadOnly
from accounts.utils import get_client_ip, log_action
from evidence import access, scratch
from netforensiq_backend.request_data import text

from . import importer, intake
from .detection import validate_home_net
from .service import NAME_LENGTH, create_import_session

# libpcap and pcapng file signatures.
#
# Checked rather than trusting the extension, because the extension is the one
# part of an uploaded file entirely under the sender's control. This is a
# sanity check on the format, not a security boundary: it stops an officer
# sealing a Word document they believed was a capture, and it stops the parser
# being handed something it will only fail on much later.
#
#   d4 c3 b2 a1  classic libpcap, little-endian    (tcpdump)
#   a1 b2 c3 d4  classic libpcap, big-endian
#   4d 3c b2 a1  libpcap with nanosecond timestamps, little-endian
#   a1 b2 3c 4d  libpcap with nanosecond timestamps, big-endian
#   0a 0d 0d 0a  pcapng Section Header Block        (Wireshark default)
PCAP_MAGIC = (
    b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
    b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d',
    b'\x0a\x0d\x0d\x0a',
)

# A capture larger than this is a job for the command line, where nothing times
# out and the officer can watch it. The figure is our own: it is roughly ten
# times the largest reference capture the project analyses, and comfortably
# above what a phone or a home router produces in a session.
MAX_UPLOAD_BYTES = 512 * 1024 * 1024

# Read in chunks rather than into memory: a 512 MB capture read whole would
# consume that much RAM on a workstation that may not have it to spare.
CHUNK_BYTES = 1024 * 1024


class CaptureUploadView(APIView):
    """
    POST a capture file. It is sealed, then analysed.

    Multipart fields:
        file           the .pcap or .pcapng                          (required)
        provenance     seized | produced | reference | synthetic     (required)
        case_reference, fir_number, police_station, seized_from      (optional)
        exhibit_number, name, home_net                               (optional)
        scene_digest   a hash of the file noted when it was seized    (optional)
    """

    permission_classes = [IsInvestigatorOrReadOnly]
    parser_classes = [MultiPartParser, FormParser]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'upload'

    def post(self, request):
        upload = request.FILES.get('file')
        if not upload:
            return self._refuse('No file was supplied.')

        if upload.size > MAX_UPLOAD_BYTES:
            return self._refuse(
                f'That capture is {upload.size / 1e6:.0f} MB. The browser path '
                f'accepts up to {MAX_UPLOAD_BYTES / 1e6:.0f} MB — import a '
                f'larger file with "manage.py import_pcap", which has no limit.'
            )

        if upload.size == 0:
            return self._refuse('That file is empty.')

        # Everything typed is checked before anything is sealed. A value refused
        # afterwards would leave an exhibit behind a page that says it failed.
        provenance = intake.provenance(request.data, 'capture')
        declared = intake.declared(request.data)
        name = text(request.data, 'name', limit=NAME_LENGTH)
        try:
            home_net = validate_home_net(text(request.data, 'home_net', limit=400))
        except ValueError as exc:
            return self._refuse(str(exc))

        head = upload.read(4)
        upload.seek(0)
        if head not in PCAP_MAGIC:
            return self._refuse(
                'That does not look like a packet capture. The file must be '
                '.pcap or .pcapng — check that it was exported from Wireshark, '
                'tcpdump or a capture appliance rather than converted.'
            )

        # Written to a temporary file rather than kept in memory, because
        # ingest_evidence hashes and copies from a path, and because the sealed
        # copy must be made from bytes that are already at rest.
        tmp_dir = scratch.new_folder('upload')
        # A name of our own: the officer's can be longer than a file system allows.
        tmp_path = os.path.join(tmp_dir, 'upload.pcap')
        try:
            with open(tmp_path, 'wb') as handle:
                for chunk in upload.chunks(CHUNK_BYTES):
                    handle.write(chunk)

            return self._ingest(request, tmp_path, upload.name, provenance,
                                declared, name, home_net)
        finally:
            # The temporary copy is removed whatever happened. The evidence
            # store holds the copy that matters; leaving a second one in /tmp
            # is an unsealed duplicate of an exhibit.
            scratch.discard(tmp_dir)

    def _ingest(self, request, tmp_path, original_name, provenance, declared, name,
                home_net):
        """
        Seal the file, then hand the reading of it to a separate process.

        The request ends here — at the point custody is established, which is
        the part that has to happen while the officer is watching. Reading
        the capture took 102 seconds on a 46 MB file and exhausted the worker
        on a 209 MB one (research/155), and an officer holding a browser open
        for that is an officer whose upload fails if anything at all closes
        the connection. `capture.importer` explains the split.
        """
        from evidence.service import ingest_evidence

        # Two steps, each committed by itself. They used to share one
        # transaction: if the second failed, the exhibit's row was undone and its
        # file stayed in the store, belonging to nothing.
        try:
            record = ingest_evidence(
                tmp_path,
                original_filename=original_name,
                collected_by=request.user,
                provenance=provenance,
                actor_ip=get_client_ip(request),
                **declared,
            )
        except ValueError as exc:
            return self._refuse(str(exc))
        except Exception as exc:
            # Sealing failed — a full disk, an unreadable evidence store. The
            # capture has not been read at all at this point, so this can
            # never be a complaint about the file's contents.
            return self._refuse(
                f'The file was accepted but could not be taken into evidence: {exc}.',
                status.HTTP_422_UNPROCESSABLE_ENTITY,
            )

        try:
            # The session names the sealed copy, never the upload: it is the
            # artefact the recorded hash describes and the one a court is shown.
            session = create_import_session(
                record.stored_path, name=name or None, home_net=home_net,
                user=request.user, evidence=record,
            )
        except Exception as exc:
            return self._refuse(
                f'The file is sealed as exhibit {record.exhibit_number}, but its '
                f'analysis could not be started: {exc}. Do not upload it again; '
                f'import the exhibit from the command line.',
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                exhibit_number=record.exhibit_number,
            )

        # Never inside a transaction: the child is a different connection, and a
        # session row that has not been committed does not exist to it.
        try:
            importer.start(session)
        except OSError as exc:
            importer.abandon_stale(session)
            return self._refuse(
                f'The capture is sealed as exhibit {record.exhibit_number}, but the '
                f'import process could not be started ({exc}). Import it from the '
                f'command line with "manage.py run_import --session {session.id}".',
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                exhibit_number=record.exhibit_number, session_id=session.id,
            )
        except Exception:
            # Only where the import runs inside this request (importer.start):
            # the session records what went wrong, and the page shows it.
            session.refresh_from_db()

        log_action(
            request, AuditLog.Action.VIEW_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=(
                f'Uploaded {original_name} → exhibit {record.exhibit_number}, '
                f'session #{session.id} ({provenance})'
            ),
        )

        return Response({
            'session_id': session.id,
            'session_name': session.name,
            'exhibit_number': record.exhibit_number,
            'sha256': record.sha256_hash,
            'md5': record.md5_hash,
            'provenance': record.provenance,
            'provenance_label': record.get_provenance_display(),
            'is_demonstration_only': record.is_demonstration_only,
            'custody_events': record.custody_events.count(),
            'same_file_as': access.same_file(request.user, intake.sealed_twice(record)),
            'scene_digest_matched': bool(record.scene_digest),
            # The analysis has not run yet. Counts arrive from the progress
            # endpoint; they are deliberately absent here rather than zero,
            # because a zero would read as "this capture contained nothing".
            'state': session.state,
            'progress_url': f'/api/sessions/{session.id}/progress/',
        }, status=status.HTTP_202_ACCEPTED)

    @staticmethod
    def _refuse(detail, code=status.HTTP_400_BAD_REQUEST, **sealed):
        """`sealed` names the exhibit when the file did get into evidence."""
        return Response({'detail': detail, **sealed}, status=code)
