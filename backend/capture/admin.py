# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
from django.contrib import admin

from accounts.models import AuditLog
from accounts.utils import log_action

from .models import CaptureSession, Flow, DNSRecord


class DerivedAnalysisAdmin(admin.ModelAdmin):
    """
    Rows the software computed: readable here, not editable, and a deletion is
    audited. Deleting a capture session takes its findings and the decisions
    on them with it, and used to leave no trace (audit of 28 Dec 2026, bug 63).
    """

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def _audit(self, request, obj):
        detail = f'Deleted {obj._meta.verbose_name} #{obj.pk} ({obj}) through /admin/'
        if isinstance(obj, CaptureSession):
            findings = obj.detections.count()
            decided = obj.detections.exclude(triage_status='new').count()
            detail += (f', with {obj.flows.count()} conversations and {findings} findings, '
                       f'{decided} of them decided by an officer')
        log_action(request, AuditLog.Action.DELETE_SESSION, user=request.user,
                   username_attempted=request.user.username, detail=detail)

    def delete_model(self, request, obj):
        self._audit(request, obj)
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            self._audit(request, obj)
        super().delete_queryset(request, queryset)


@admin.register(CaptureSession)
class CaptureSessionAdmin(DerivedAnalysisAdmin):
    list_display = ('id', 'name', 'source_type', 'state', 'packet_count', 'flow_count', 'started_at')
    list_filter = ('source_type', 'state')
    search_fields = ('name', 'interface', 'pcap_filename')


@admin.register(Flow)
class FlowAdmin(DerivedAnalysisAdmin):
    list_display = (
        'id', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol',
        'app_protocol', 'bytes_sent', 'bytes_received', 'payload_entropy', 'risk_score',
    )
    list_filter = ('protocol', 'app_protocol', 'is_analyzed')
    search_fields = ('src_ip', 'dst_ip', 'tls_sni', 'http_host')


@admin.register(DNSRecord)
class DNSRecordAdmin(DerivedAnalysisAdmin):
    list_display = ('timestamp', 'src_ip', 'query_name', 'subdomain_length', 'query_entropy')
    search_fields = ('query_name', 'src_ip')
