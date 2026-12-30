# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
import base64
import hashlib
from pathlib import Path

from django.conf import settings
from django.db.models import Exists, OuterRef, ProtectedError
from django.http import FileResponse, HttpResponse
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView
from rest_framework.serializers import (
    BooleanField, CharField, IntegerField, ModelSerializer, SerializerMethodField,
)

from accounts.models import AuditLog, User
from accounts.permissions import IsAdministrator, IsInvestigatorOrReadOnly, MayBeExaminer
from accounts.utils import get_client_ip, log_action
from netforensiq_backend.listing import SearchableList
from netforensiq_backend.request_data import body, choice, identifier, text

from . import access, case_package, signing
from .certificate_pdf import render_certificate_pdf
from .custody_register import build_register
from .models import (
    Case, CaseAssignment, CustodianRelationship, CustodyEvent, EvidenceRecord,
    Section63Certificate,
)
from .service import (
    clock_notes,
    IntegrityRefused, integrity_detail, issue_certificate, link_evidence_to_case,
    is_examiner_for, record_custody, record_receipt,
    record_transfer, sign_part_b, unlink_evidence_from_case, verify_custody_chain,
)



def _seal_word(ok):
    """One word for a three-valued seal check, for logs and custody text."""
    return {True: 'intact', False: 'FAILED', None: 'NOT CHECKED'}[ok]


def _audit_refusal(request, record, exc):
    """Audit a certificate refused by its integrity check, as the Verify button would."""
    if isinstance(exc, IntegrityRefused):
        log_action(
            request, AuditLog.Action.VERIFY_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=(f'Verified {record.exhibit_number}: {_seal_word(exc.outcome)}; '
                    'the certificate was refused'),
        )


class CustodyEventSerializer(ModelSerializer):
    actor_username = CharField(source='actor.username', read_only=True, default=None)

    class Meta:
        model = CustodyEvent
        fields = [
            'id', 'sequence', 'action', 'actor', 'actor_username', 'actor_badge',
            'actor_ip', 'detail', 'timestamp', 'previous_hash', 'entry_hash',
        ]


class EvidenceRecordSerializer(ModelSerializer):
    # Where the bytes came from, in words. Exposed because a register that
    # cannot tell generated traffic from a seized capture is worse than no
    # register: both rows look identical and only one of them is evidence.
    provenance_label = CharField(source='get_provenance_display', read_only=True)
    is_demonstration_only = BooleanField(read_only=True)
    case_number = CharField(source='case.case_number', read_only=True, default='')
    # Exhibit numbers under which these same bytes were also sealed.
    same_file_as = SerializerMethodField()

    class Meta:
        model = EvidenceRecord
        fields = [
            'id', 'exhibit_number', 'original_filename', 'file_size_bytes',
            'sha256_hash', 'md5_hash', 'hash_algorithm_declared', 'status',
            'last_verified_at', 'acquisition_timestamp', 'device_type',
            'device_make_model', 'device_serial', 'device_identifier',
            'custodian_relationship', 'case_reference', 'fir_number',
            'police_station', 'seized_from',
            'acquisition_notes', 'collected_by', 'created_at',
            'provenance', 'provenance_label', 'provenance_detail',
            'is_demonstration_only',
            'case', 'case_number', 'encrypted_at_rest', 'encryption_algorithm',
            'scene_digest', 'same_file_as',
        ]

    def get_same_file_as(self, record):
        if not getattr(record, 'has_copy', True):
            return []
        numbers = (EvidenceRecord.objects.filter(sha256_hash=record.sha256_hash)
                   .exclude(pk=record.pk).order_by('created_at')
                   .values_list('exhibit_number', flat=True))
        request = self.context.get('request')
        return access.same_file(request.user, numbers) if request else list(numbers)


class Section63CertificateSerializer(ModelSerializer):
    is_complete = BooleanField(read_only=True)
    exhibit_number = CharField(source='evidence.exhibit_number', read_only=True)
    # Whether the account asking may sign Part B, by the rule sign_part_b applies.
    # The page used to work it out from the role and got it wrong for an officer
    # who is the expert on one case only.
    may_countersign = SerializerMethodField()

    def get_may_countersign(self, certificate):
        user = getattr(self.context.get('request'), 'user', None)
        return bool(
            user and not certificate.part_b_signed_at
            and certificate.part_a_user_id != user.pk
            and is_examiner_for(user, certificate.evidence))

    class Meta:
        model = Section63Certificate
        # Everything but the server's filesystem path to the PDF, which no
        # client needs (blind audit, 31 Oct 2026, L4); the pdf action serves it.
        exclude = ['pdf_path']


class CaseAssignmentSerializer(ModelSerializer):
    officer_name = CharField(source='officer.get_full_name', read_only=True)
    officer_username = CharField(source='officer.username', read_only=True)
    officer_badge = CharField(source='officer.badge_id', read_only=True, default='')
    role_display = CharField(source='get_role_display', read_only=True)

    class Meta:
        model = CaseAssignment
        fields = [
            'id', 'officer', 'officer_name', 'officer_username', 'officer_badge',
            'role', 'role_display', 'assigned_at',
        ]
        read_only_fields = ['assigned_at']


class CaseSerializer(ModelSerializer):
    status_display = CharField(source='get_status_display', read_only=True)
    reference_line = CharField(read_only=True)
    assignments = CaseAssignmentSerializer(many=True, read_only=True)
    exhibit_count = IntegerField(source='exhibits.count', read_only=True)
    io_name = CharField(source='investigating_officer.get_full_name',
                        read_only=True, default='')
    # The whole point of the model: whether the separation s.63(4) requires is
    # actually available on this case, answered from the record.
    has_independent_expert = SerializerMethodField()

    class Meta:
        model = Case
        fields = [
            'id', 'case_number', 'title', 'fir_number', 'police_station',
            'district', 'offence_sections', 'status', 'status_display',
            'opened_on', 'summary', 'investigating_officer', 'io_name',
            'reference_line', 'assignments', 'exhibit_count',
            'has_independent_expert', 'created_at', 'updated_at',
        ]
        read_only_fields = ['created_at', 'updated_at']

    def get_has_independent_expert(self, case):
        """
        True when someone other than the investigating officer is on the case
        as an examiner.

        BSA 2023 s.63(4) wants Part A and Part B signed by two different
        people. Answering this before a certificate is drafted is cheaper than
        discovering it at signing, which is where it was discovered before.
        """
        experts = [a.officer_id for a in case.assignments.all()
                   if a.role == CaseAssignment.Role.EXPERT]
        return any(officer_id != case.investigating_officer_id
                   for officer_id in experts)


def _signed_package_response(request, records, case=None):
    """
    Record the export in each exhibit's custody log, then build and return the
    signed package.

    Order matters. The export is recorded first so that it is *in* the package:
    a package whose own export is missing from its log would describe a handover
    that, according to its own record, had not happened. The cost is that a
    failed build still leaves the custody entry — and that is the right way
    round: an export that was attempted is a movement worth recording.
    """
    try:
        key = signing.load_private_key(create=True)
    except signing.SigningKeyError as exc:
        return Response({'detail': f'The signing key is unusable: {exc}'},
                        status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    fingerprint = signing.fingerprint(signing.public_key_bytes(key))

    for record in records:
        record_custody(
            record, CustodyEvent.Action.EXPORTED, actor=request.user,
            detail=f'{signing.EXPORT_DETAIL_PREFIX}{fingerprint[:16]})',
            actor_ip=get_client_ip(request),
        )

    text, summary = case_package.build_case_package(records, case=case, private_key=key)
    numbers = ', '.join(summary['exhibits'])
    unchecked = summary['content_not_checked']
    content = ('intact' if summary['all_content_intact']
               else f'NOT INTACT for {", ".join(summary["content_failed"])}'
               if summary['content_failed'] else f'not checked for {", ".join(unchecked)}')
    log_action(
        request, AuditLog.Action.EXPORT_EVIDENCE, user=request.user,
        username_attempted=request.user.username,
        detail=f'Exported signed case package for {numbers} (content {content})',
    )

    name = (case.case_number if case else records[0].exhibit_number)
    safe = ''.join(c if c.isalnum() or c in '-._' else '_' for c in name)
    response = HttpResponse(text, content_type='application/json; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="{safe}.nfcase.json"'
    response['X-NetForensiq-Key-Fingerprint'] = fingerprint
    return response


def _certificate_fields(data, names):
    """The named certificate fields from a request, each within its column."""
    return {name: text(data, name, limit=Section63Certificate._meta.get_field(name).max_length)
            for name in names}


class CaseViewSet(SearchableList, viewsets.ModelViewSet):
    """
    Investigations.

    Read is open to any signed-in officer; creating and editing needs
    investigator rights, which is what IsInvestigatorOrReadOnly enforces. A
    read-only records viewer can therefore look up a case and see which
    exhibits belong to it, and can change nothing about it.
    """

    permission_classes = [IsInvestigatorOrReadOnly]
    serializer_class = CaseSerializer
    queryset = Case.objects.prefetch_related('assignments__officer', 'exhibits')
    search_in = ('case_number', 'title', 'fir_number', 'police_station')

    def get_queryset(self):
        return access.cases(self.request.user, super().get_queryset())

    def perform_create(self, serializer):
        case = serializer.save(created_by=self.request.user)
        log_action(
            self.request, AuditLog.Action.CHANGE_CASE, user=self.request.user,
            username_attempted=self.request.user.username,
            detail=f'Created case {case.case_number} ({case.title})',
        )

    def perform_update(self, serializer):
        """
        Editing a case changes what its register and letters print, so what it
        said before is kept in the audit log.
        """
        case = serializer.instance
        before = {name: getattr(case, name) for name in serializer.validated_data}
        serializer.save()
        changes = '; '.join(
            f'{name}: {before[name]!s} -> {getattr(case, name)!s}'
            for name in before if before[name] != getattr(case, name))
        if changes:
            log_action(self.request, AuditLog.Action.CHANGE_CASE, user=self.request.user,
                       username_attempted=self.request.user.username,
                       detail=f'Changed case {case.case_number}. {changes}')

    @action(detail=True, methods=['post'])
    def assign(self, request, pk=None):
        """Put an officer on this case in a stated capacity."""
        case = self.get_object()
        data = body(request)
        officer_id = identifier(data, 'officer')
        username = text(data, 'username', limit=150)
        role = text(data, 'role')
        if not (officer_id or username) or role not in CaseAssignment.Role.values:
            return Response(
                {'detail': 'officer (or username) and a valid role are required.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        officer = (User.objects.filter(pk=officer_id) if officer_id
                   else User.objects.filter(username=username)).first()
        if officer is None or not officer.is_approved:
            return Response({'detail': 'No such officer with an approved account.'},
                            status=status.HTTP_404_NOT_FOUND)
        # The capacity that lets somebody sign Part B is not one investigators
        # hand to each other: that would undo the separation the role makes.
        if role == CaseAssignment.Role.EXPERT and not (
                IsAdministrator().has_permission(request, self)
                or officer.role == User.Role.EXPERT):
            return Response(
                {'detail': f'{officer.username} does not hold FSL / Examiner clearance. '
                           'Only an administrator can put another officer on a case as its '
                           'expert.'},
                status=status.HTTP_403_FORBIDDEN)
        officer_id = officer.pk
        assignment, created = CaseAssignment.objects.update_or_create(
            case=case, officer=officer,
            defaults={'role': role, 'assigned_by': request.user},
        )
        log_action(
            request, AuditLog.Action.CHANGE_CASE, user=request.user,
            username_attempted=request.user.username,
            detail=(f'{"Assigned" if created else "Changed"} officer '
                    f'{officer_id} as {role} on case {case.case_number}'),
        )
        return Response(CaseAssignmentSerializer(assignment).data,
                        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)

    @action(detail=True, methods=['post'])
    def unassign(self, request, pk=None):
        """Take an officer off this case."""
        case = self.get_object()
        assignment = case.assignments.select_related('officer').filter(
            pk=identifier(body(request), 'assignment', required=True)).first()
        if assignment is None:
            return Response({'detail': 'That officer is not on this case.'},
                            status=status.HTTP_404_NOT_FOUND)
        line = f'{assignment.officer.username} ({assignment.role})'
        assignment.delete()
        log_action(
            request, AuditLog.Action.CHANGE_CASE, user=request.user,
            username_attempted=request.user.username,
            detail=f'Took {line} off case {case.case_number}',
        )
        return Response(status=status.HTTP_204_NO_CONTENT)

    @action(detail=True, methods=['post'])
    def package(self, request, pk=None):
        """A signed package over every exhibit on this case. See case_package.py."""
        case = self.get_object()
        records = list(case.exhibits.order_by('created_at'))
        if not records:
            return Response({'detail': 'This case has no exhibits to export.'},
                            status=status.HTTP_409_CONFLICT)
        return _signed_package_response(request, records, case=case)

    @action(detail=True, methods=['post'], url_path='link-exhibit')
    def link_exhibit(self, request, pk=None):
        """Attach a sealed exhibit to this case, recording it in the chain."""
        case = self.get_object()
        try:
            record = access.exhibits(request.user, EvidenceRecord.objects).get(
                pk=identifier(body(request), 'evidence', required=True))
        except EvidenceRecord.DoesNotExist:
            return Response({'detail': 'No such exhibit.'},
                            status=status.HTTP_404_NOT_FOUND)
        try:
            link_evidence_to_case(
                record, case, actor=request.user, actor_ip=get_client_ip(request),
            )
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response(EvidenceRecordSerializer(record, context={'request': request}).data)


    @action(detail=True, methods=['post'], url_path='unlink-exhibit')
    def unlink_exhibit(self, request, pk=None):
        """Take an exhibit off this case. A reason is required and is recorded."""
        case = self.get_object()
        data = body(request)
        record = case.exhibits.filter(
            pk=identifier(data, 'evidence', required=True)).first()
        if record is None:
            return Response({'detail': 'That exhibit is not on this case.'},
                            status=status.HTTP_404_NOT_FOUND)
        try:
            unlink_evidence_from_case(
                record, reason=text(data, 'reason', limit=500), actor=request.user,
                actor_ip=get_client_ip(request))
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response(EvidenceRecordSerializer(record, context={'request': request}).data)

    def destroy(self, request, *args, **kwargs):
        """Refused while anything is filed under the case; recorded otherwise."""
        case = self.get_object()
        line = f'{case.case_number} ({case.title})'
        try:
            case.delete()
        except ProtectedError:
            return Response(
                {'detail': f'Case {case.case_number} has exhibits filed under it and cannot '
                           f'be deleted. Take them off the case first.'},
                status=status.HTTP_409_CONFLICT)
        log_action(request, AuditLog.Action.CHANGE_CASE, user=request.user,
                   username_attempted=request.user.username, detail=f'Deleted case {line}')
        return Response(status=status.HTTP_204_NO_CONTENT)


class EvidenceViewSet(SearchableList, viewsets.ReadOnlyModelViewSet):
    """The register. `?search=` looks in what is written on it; `?case=` narrows to one case."""

    permission_classes = [IsInvestigatorOrReadOnly]
    queryset = EvidenceRecord.objects.all()
    serializer_class = EvidenceRecordSerializer
    search_in = ('exhibit_number', 'original_filename', 'case_reference', 'fir_number',
                 'case__case_number', 'police_station', 'seized_from', 'sha256_hash')

    def get_queryset(self):
        queryset = (EvidenceRecord.objects.select_related('case').order_by('-created_at', '-id')
                    .annotate(has_copy=Exists(
                        EvidenceRecord.objects.filter(sha256_hash=OuterRef('sha256_hash'))
                        .exclude(pk=OuterRef('pk')))))
        queryset = access.exhibits(self.request.user, queryset)
        case = identifier(self.request.query_params, 'case')
        return queryset.filter(case_id=case) if case else queryset

    @action(detail=False, methods=['get'], url_path='signing-key')
    def signing_key(self, request):
        """
        The key that signs case packages: its fingerprint and public half.

        This is what an officer reads out, or prints, so that a recipient can
        check a package's signer against something that did not travel with the
        package. Reading it creates nothing: before the first export there is no
        key, and saying so is more honest than minting one to have an answer.
        """
        try:
            key = signing.load_private_key(create=False)
        except signing.SigningKeyError as exc:
            return Response({'configured': False, 'problem': str(exc)})
        if key is None:
            return Response({
                'configured': False,
                'detail': 'No signing key yet. One is generated on the first export.',
            })
        public = signing.public_key_bytes(key)
        digest = signing.fingerprint(public)
        from django.conf import settings as dj_settings
        return Response({
            'configured': True,
            'algorithm': 'ed25519',
            'fingerprint': digest,
            'fingerprint_display': signing.display_fingerprint(digest),
            'public_key': base64.b64encode(public).decode(),
            'source': 'environment' if getattr(dj_settings, 'PACKAGE_SIGNING_KEY', '') else 'file',
        })

    @action(detail=True, methods=['post'])
    def package(self, request, pk=None):
        """
        One file a recipient can verify without this software or a network:
        the exhibit's identity and hashes, its whole custody log, its
        certificates, signed with this installation's key. See case_package.py
        for what checking it proves and what it cannot.

        A POST, not a GET: it appends an `exported` entry to the custody log.
        """
        record = self.get_object()
        return _signed_package_response(request, [record], case=record.case)

    @action(detail=True, methods=['post'])
    def transfer(self, request, pk=None):
        """Record that this exhibit was handed to someone: to, reason, reference."""
        record = self.get_object()
        data = body(request)
        try:
            event = record_transfer(
                record, to=text(data, 'to', limit=300), reason=text(data, 'reason', limit=500),
                reference=text(data, 'reference', limit=200),
                actor=request.user, actor_ip=get_client_ip(request))
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response(CustodyEventSerializer(event).data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=['post'])
    def receipt(self, request, pk=None):
        """Tie this exhibit to the log it had elsewhere, from the sender's signed package."""
        record = self.get_object()
        upload = request.FILES.get('package')
        if upload is None or upload.size > 20 * 1024 * 1024:
            return Response({'detail': 'Send the sender\'s signed package as `package` '
                                       '(20 MB at most).'},
                            status=status.HTTP_400_BAD_REQUEST)
        try:
            event = record_receipt(record, upload.read().decode('utf-8'),
                                   actor=request.user, actor_ip=get_client_ip(request))
        except UnicodeDecodeError:
            return Response({'detail': 'That is not a signed package.'},
                            status=status.HTTP_400_BAD_REQUEST)
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        return Response(CustodyEventSerializer(event).data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=['get'])
    def custody(self, request, pk=None):
        """
        The full chain of custody, with an integrity verdict over it.

        Opening an exhibit's custody log is itself recorded. "Who has looked at
        this exhibit, and when" is a question defence counsel asks, and a
        system that cannot answer it is asking to be taken at its word.
        """
        record = self.get_object()
        ok, problems = verify_custody_chain(record)
        log_action(
            request, AuditLog.Action.VIEW_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=(
                f'Opened custody chain for {record.exhibit_number} '
                f'({record.custody_events.count()} entries, '
                f'{"intact" if ok else "BROKEN"})'
            ),
        )
        return Response({
            'chain_intact': ok,
            'problems': problems,
            'clock_notes': clock_notes(record),
            'events': CustodyEventSerializer(
                record.custody_events.order_by('sequence'), many=True,
            ).data,
        })

    @action(detail=False, methods=['get'])
    def posture(self, request):
        """
        The state of the evidence holding, for the operator strip.

        One call, because these facts are read together or not at all, and a
        request per row is a chance per row for a partial answer.

        Every field here is measured, not configured. The clock is read from
        the system; the seal is re-derived; the encryption count walks the store
        rather than trusting a flag on a row; the disk figure comes from the
        filesystem. An operator strip that reported a setting instead of a
        state would be exactly the wrong thing to put in an officer's eyeline
        all day.

        What each block is for, and the statute behind it where there is one,
        is documented in `evidence/posture.py`; the research that selected
        them is `research/140_SIDEBAR_FEATURE_RESEARCH.md`.
        """
        from . import posture as operator_posture, timesource
        from .crypto import describe as describe_encryption, is_encrypted

        user = request.user
        records = list(access.exhibits(user, EvidenceRecord.objects.select_related('case'))
                       .order_by('-id'))
        latest = records[0] if records else None

        clock = timesource.describe()
        clock['summary'] = timesource.summary_line(clock)

        encryption = describe_encryption()
        encrypted_on_disk = sum(1 for r in records if is_encrypted(r.stored_path))

        exhibit = None
        if latest is not None:
            ok, _, checked_at, _ = latest.recent_verification(
                settings.SEAL_CHECK_REUSE_SECONDS)
            case = latest.case
            exhibit = {
                'exhibit_number': latest.exhibit_number,
                'status': latest.status,
                'status_label': latest.get_status_display(),
                # True, False, or None when the stored copy could not be read.
                'seal_intact': ok,
                'seal_checked_at': checked_at,
                'provenance': latest.provenance,
                'provenance_label': latest.get_provenance_display(),
                'is_demonstration_only': latest.is_demonstration_only,
                'custody_entries': latest.custody_events.count(),
                'case_number': case.case_number if case else '',
                'fir_number': (case.fir_number if case else '') or latest.fir_number,
                'police_station': ((case.police_station if case else '')
                                   or latest.police_station),
                # What the exhibit was sealed bearing, when no Case record
                # exists. Printed so the strip is never blank where a real
                # deployment would show an FIR.
                'reference_on_exhibit': latest.case_reference,
            }

        return Response({
            'clock': clock,
            'encryption': {
                **encryption,
                'exhibits_encrypted': encrypted_on_disk,
                'exhibits_total': len(records),
            },
            'exhibits': {
                'total': len(records),
                'sealed': sum(1 for r in records
                              if r.status == EvidenceRecord.Status.SEALED),
                'tampered': sum(1 for r in records
                                if r.status == EvidenceRecord.Status.TAMPERED),
            },
            'latest_exhibit': exhibit,

            # The obligations and the silent-failure states. Each is assembled
            # in evidence/posture.py, where the reason it earns permanent
            # screen space is written down next to it.
            'triage': operator_posture.triage_backlog(user),
            'certificates': operator_posture.certificate_state(user),
            'docket': operator_posture.case_docket(request.user),
            'store': operator_posture.store_headroom(),
            'capture': operator_posture.capture_heartbeat(user),
            'custody': operator_posture.custody_reconciliation(user),
            'feeds': operator_posture.intel_feeds(),
        })

    @action(detail=False, methods=['get'], url_path='store-status')
    def store_status(self, request):
        """
        Whether the evidence store is encrypted at rest, and by what.

        Authenticated rather than public: whether a store is encrypted is
        exactly what someone deciding whether to steal the disk would like to
        know. Officers who hold evidence need the answer; the internet does
        not.

        This reports the configuration, and separately how many exhibits are
        actually ciphertext on disk. Those two disagree whenever encryption was
        switched on after evidence had already been taken into custody, and the
        gap is the thing worth seeing — 'encryption: on' beside forty exhibits
        in the clear is the failure this endpoint exists to make visible.
        """
        from .crypto import describe, is_encrypted

        records = list(EvidenceRecord.objects.all())
        on_disk = sum(1 for r in records if is_encrypted(r.stored_path))
        state = describe()
        return Response({
            **state,
            'exhibits_total': len(records),
            'exhibits_encrypted': on_disk,
            'exhibits_in_the_clear': len(records) - on_disk,
            'remedy': (
                None if on_disk == len(records)
                else 'Run: manage.py encrypt_evidence_store'
            ),
        })

    @action(detail=True, methods=['get'], url_path='custody-register')
    def custody_register(self, request, pk=None):
        """
        The custody log as the register a charge sheet has to carry.

        Same rows as /custody/, different audience. That endpoint answers the
        interface; this one produces the document required by BNSS 2023
        s.193(3)(i) — "the sequence of custody in case of electronic device" —
        in the register form directed in Kattavellai @ Devakar v. State of
        Tamil Nadu, 2025 INSC 845.
        """
        record = self.get_object()
        register = build_register(record)
        log_action(
            request, AuditLog.Action.VIEW_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=(f'Produced s.193(3)(i) custody register for '
                    f'{record.exhibit_number} '
                    f'({len(register["entries"])} movements)'),
        )
        return Response(register)

    @action(detail=True, methods=['post'])
    def verify(self, request, pk=None):
        """
        Re-hash the sealed artefact and compare against the recorded digest.

        Recorded as a custody event either way — a failed verification is
        exactly the thing that must not be quietly discarded.
        """
        record = self.get_object()
        ok, computed = record.verify()

        record_custody(
            record, CustodyEvent.Action.VERIFIED, actor=request.user,
            detail=integrity_detail(record, ok, computed),
            actor_ip=get_client_ip(request),
        )
        log_action(
            request, AuditLog.Action.VERIFY_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=f'Verified {record.exhibit_number}: {_seal_word(ok)}',
        )
        return Response({
            'exhibit_number': record.exhibit_number,
            'verified': ok,
            'expected_sha256': record.sha256_hash,
            'computed_sha256': computed,
            'status': record.status,
            'unchecked_reason': record.unchecked_reason if ok is None else '',
            'last_verified_at': record.last_verified_at,
        })

    @action(detail=True, methods=['get'])
    def fsl_forwarding(self, request, pk=None):
        """
        The forwarding letter and memo of evidence for sending this exhibit to
        an FSL.

        Generated from the record rather than retyped from it. Every fact on
        the letter — the FIR, the seal, the hash, the custody count — was
        entered once, at seizure, and re-keying it into a letter produces
        exactly one kind of error: a transposed hash, silently.

        Query parameters: `examinations` (comma-separated keys), `sections`,
        `addressed_to`, `remarks`.
        """
        from .fsl_forwarding import render_forwarding_letter

        record = self.get_object()
        requested = [
            part.strip() for part in
            (request.query_params.get('examinations') or '').split(',')
            if part.strip()
        ]

        path = render_forwarding_letter(
            record,
            requested=requested,
            officer=request.user,
            addressed_to=request.query_params.get('addressed_to', ''),
            sections=request.query_params.get('sections', ''),
            remarks=request.query_params.get('remarks', ''),
        )

        # As for a certificate download: a read-only account's request goes in
        # the audit log and does not lengthen the exhibit's custody log.
        if getattr(request.user, 'role', None) != User.Role.VIEWER:
            record_custody(
                record, CustodyEvent.Action.EXPORTED, actor=request.user,
                detail='FSL forwarding letter generated',
                actor_ip=get_client_ip(request),
            )
        log_action(
            request, AuditLog.Action.EXPORT_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=f'Generated FSL forwarding letter for {record.exhibit_number}',
        )

        return FileResponse(
            open(path, 'rb'), content_type='application/pdf', as_attachment=True,
            filename=f'fsl-forwarding-{record.exhibit_number}.pdf',
        )

    @action(detail=True, methods=['post'])
    def certificate(self, request, pk=None):
        """Issue a BSA s.63 certificate over this exhibit."""
        record = self.get_object()
        fields = _certificate_fields(body(request), (
            'part_a_name', 'part_a_designation', 'part_a_organisation', 'part_a_address',
            'part_b_name', 'part_b_designation', 'part_b_organisation',
            'part_b_qualification', 'findings_summary'))
        fields['part_a_relationship'] = choice(
            body(request), 'part_a_relationship', CustodianRelationship.values)
        try:
            certificate = issue_certificate(
                record,
                session=None,
                part_a_user=request.user,
                **fields,
                actor_ip=get_client_ip(request),
            )
        except ValueError as exc:
            _audit_refusal(request, record, exc)
            return Response({'detail': str(exc)}, status=status.HTTP_409_CONFLICT)

        log_action(
            request, AuditLog.Action.ISSUE_CERTIFICATE, user=request.user,
            username_attempted=request.user.username,
            detail=f'Issued certificate {certificate.reference} for {record.exhibit_number}',
        )
        return Response(
            Section63CertificateSerializer(certificate, context={'request': request}).data,
            status=status.HTTP_201_CREATED,
        )


class CertificateViewSet(SearchableList, viewsets.ReadOnlyModelViewSet):
    """
    `?evidence=3,7` gives the certificates of those exhibits. The register asks
    for the ones it is showing: from the newest fifty alone, an older exhibit
    looked as if it had none (bug 32).
    """

    search_in = ('reference', 'evidence__exhibit_number', 'part_a_name', 'part_b_name')

    def get_queryset(self):
        queryset = access.certificates(
            self.request.user, super().get_queryset()).order_by('-generated_at', '-id')
        wanted = text(self.request.query_params, 'evidence', limit=5000)
        if not wanted:
            return queryset
        ids = [identifier({'evidence': part}, 'evidence') for part in wanted.split(',')]
        return queryset.filter(evidence_id__in=[pk for pk in ids if pk])

    permission_classes = [IsInvestigatorOrReadOnly]
    queryset = Section63Certificate.objects.select_related('evidence')
    serializer_class = Section63CertificateSerializer

    @action(detail=True, methods=['post'],
            permission_classes=[MayBeExaminer])
    def sign(self, request, pk=None):
        """
        Countersign Part B as the expert.

        Separate from issue because s.63(4) contemplates two different people:
        the person in charge of the device, and an expert. Collapsing them into
        one call would let a single account produce a complete certificate,
        which is precisely the thing the two-part form exists to prevent.

        Gated on `MayBeExaminer` rather than the viewset's default so an
        investigator is refused at the door with a sentence explaining why,
        instead of reaching the service layer and being refused there. The
        service check stays regardless — it is the one that runs for the CLI
        and for anything else that calls `sign_part_b` directly, and a rule
        enforced only at the HTTP edge is a rule with a way around it.
        """
        certificate = self.get_object()
        fields = _certificate_fields(body(request), (
            'part_b_name', 'part_b_designation', 'part_b_organisation',
            'part_b_qualification'))
        try:
            certificate = sign_part_b(
                certificate,
                user=request.user,
                **{name.removeprefix('part_b_'): value for name, value in fields.items()},
                actor_ip=get_client_ip(request),
            )
        except ValueError as exc:
            _audit_refusal(request, certificate.evidence, exc)
            return Response({'detail': str(exc)}, status=status.HTTP_409_CONFLICT)

        log_action(
            request, AuditLog.Action.SIGN_CERTIFICATE, user=request.user,
            username_attempted=request.user.username,
            detail=f'Signed Part B of {certificate.reference}',
        )
        return Response(Section63CertificateSerializer(certificate, context={'request': request}).data)

    @action(detail=True, methods=['get'])
    def pdf(self, request, pk=None):
        """
        Download the certificate document as it was issued.

        It used to be re-rendered on every request so that its custody annexure
        showed the chain as it stood at download. That made every copy differ:
        the copy a court received could never match the hash in a case package
        exported later (blind audit, 31 Oct 2026). The document is now rendered
        when the certificate changes state, its SHA-256 recorded, and these
        bytes served. The chain as it stands today is in the custody register
        and the case package.

        Every download is itself a custody event: an exported copy leaving the
        system is exactly what a court will ask about.
        """
        certificate = self.get_object()
        stored = Path(certificate.pdf_path) if certificate.pdf_path else None
        missing = stored is None or not stored.is_file()
        if missing and certificate.pdf_sha256:
            # A new rendering would show today's custody log and get a new
            # hash, replacing the record of the document that was handed over
            # (audit of 28 Dec 2026, bug 40).
            return Response({'detail': (
                f'The document issued for {certificate.reference} is missing from the '
                f'certificate store. Its recorded SHA-256 is {certificate.pdf_sha256}. '
                f'Restore the file from a backup, or issue a new certificate.')},
                status=status.HTTP_409_CONFLICT)
        if missing:
            # Never rendered: render the current state once.
            path = render_certificate_pdf(certificate)
        else:
            digest = hashlib.sha256(stored.read_bytes()).hexdigest()
            if certificate.pdf_sha256 and digest != certificate.pdf_sha256:
                return Response({'detail': (
                    f'The stored document for {certificate.reference} no longer matches the '
                    f'SHA-256 recorded when it was rendered ({certificate.pdf_sha256}); it is '
                    f'{digest}. It has not been served.')},
                    status=status.HTTP_409_CONFLICT)
            if not certificate.pdf_sha256:
                # Rendered before hashes were recorded: record this file's now.
                certificate.pdf_sha256 = digest
                certificate.save(update_fields=['pdf_sha256'])
            path = stored

        # A read-only account's download is recorded in the audit log only.
        # The custody log is the exhibit's record, written by those with
        # standing to handle it; a viewer's GET used to append to it (blind
        # audit, 31 Oct 2026, M1), so anyone who could read could lengthen it.
        if getattr(request.user, 'role', None) != User.Role.VIEWER:
            record_custody(
                certificate.evidence, CustodyEvent.Action.EXPORTED, actor=request.user,
                detail=f'Certificate {certificate.reference} exported as PDF',
                actor_ip=get_client_ip(request),
            )
        log_action(
            request, AuditLog.Action.EXPORT_EVIDENCE, user=request.user,
            username_attempted=request.user.username,
            detail=f'Downloaded certificate {certificate.reference}',
        )

        response = FileResponse(
            open(path, 'rb'), content_type='application/pdf',
            as_attachment=True, filename=f'{certificate.reference}.pdf',
        )
        return response


class PublicVerifyView(APIView):
    """
    Confirm an exhibit's integrity without holding an account.

    Why this is open
    ----------------
    A §63 certificate asserts that a file has a particular SHA-256. Defence
    counsel, a magistrate, or an FSL officer receiving that certificate has no
    way to test the assertion if checking it requires credentials to the
    investigating agency's own system — they would be taking the investigator's
    word for the investigator's own exhibit. That is precisely the thing a
    court is entitled to be sceptical about.

    So this endpoint answers one question, to anyone, about an exhibit number
    printed on a certificate: does the sealed file still hash to what the
    certificate says, and is its custody chain unbroken?

    What it deliberately does not disclose
    --------------------------------------
    No filename, no case reference, no FIR number, no seizure details, no
    findings, no officer names, and never any content. An exhibit number is not
    a secret — it is printed on a document handed to the other side — but the
    case around it is. The reply is the same shape whether or not the caller
    supplies a digest, so it cannot be used to enumerate.

    The provenance field is included on purpose: it is what stops a
    demonstration capture being verified in front of a court and mistaken for
    seized evidence. A "synthetic" answer here is as important as an "intact"
    one.
    """

    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = 'public_verify'

    def get(self, request, exhibit_number):
        # As printed first; ignoring capitals only when that leaves one exhibit.
        # EX-7 and ex-7 can both exist, and one must never answer for the other.
        asked = exhibit_number.replace('\x00', '').strip()
        record = EvidenceRecord.objects.filter(exhibit_number=asked).first()
        if record is None:
            near = list(EvidenceRecord.objects.filter(exhibit_number__iexact=asked)[:2])
            record = near[0] if len(near) == 1 else None

        if not record:
            # Same wording whichever way it fails: an exhibit that does not
            # exist and one the caller mistyped are not distinguished.
            return Response(
                {'found': False,
                 'detail': 'No sealed exhibit matches that number.'},
                status=status.HTTP_404_NOT_FOUND,
            )

        intact, computed, checked_at, fresh = record.recent_verification(
            settings.SEAL_CHECK_REUSE_SECONDS)
        chain_ok, chain_problems = verify_custody_chain(record)

        # An optional digest lets the holder of a certificate check their own
        # copy of the file against the register, rather than trusting that the
        # number printed on the page was transcribed correctly.
        supplied = (request.query_params.get('h') or '').strip().lower()
        supplied_matches = (supplied == record.sha256_hash) if supplied else None

        certificate = record.certificates.order_by('-generated_at').first()

        log_action(
            request, AuditLog.Action.VERIFY_EVIDENCE,
            username_attempted='(public)',
            detail=(
                f'Public verification of {record.exhibit_number}: '
                f'content {_seal_word(intact)}'
                f'{"" if fresh else " (reused check)"}, '
                f'chain {"intact" if chain_ok else "BROKEN"}'
            ),
        )

        return Response({
            'found': True,
            'exhibit_number': record.exhibit_number,
            'sealed_at': record.created_at,
            'status': record.status,

            # The two questions a court actually has.
            # True, False, or None: the stored copy could not be read, which
            # is reported as that and not as tampering.
            'content_intact': intact,
            # When the content was last hashed, and whether this request did
            # it. A check up to SEAL_CHECK_REUSE_SECONDS old is reused rather
            # than re-reading the exhibit for every anonymous caller.
            'content_checked_at': checked_at,
            'content_checked_now': fresh,
            'custody_chain_intact': chain_ok,
            'custody_chain_problems': chain_problems,
            'custody_event_count': record.custody_events.count(),

            # What the register says the file hashes to, so a holder of the
            # file can check it themselves offline.
            'recorded_sha256': record.sha256_hash,
            'computed_sha256': computed,
            'supplied_digest_matches': supplied_matches,

            # The claim this exhibit is entitled to make about itself.
            'provenance': record.provenance,
            'provenance_label': record.get_provenance_display(),
            'is_demonstration_only': record.is_demonstration_only,

            'certificate_reference': certificate.reference if certificate else None,
            'certificate_complete': certificate.is_complete if certificate else None,
        })
