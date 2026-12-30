# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.utils import timezone

from .models import User
from .models import AuditLog

class CustomUserAdmin(UserAdmin):
    list_display = ('username', 'email', 'role', 'badge_id', 'is_approved', 'is_active')
    list_filter = ('role', 'is_approved', 'is_active')
    fieldsets = UserAdmin.fieldsets + (
        ('NetForensiq Details', {
            'fields': ('role', 'badge_id', 'department', 'is_approved', 'approved_by', 'approved_at')
        }),
    )
    # Set by the act of approving, below; editable, they were a way to change
    # who had approved an account without a trace.
    readonly_fields = UserAdmin.readonly_fields + ('approved_by', 'approved_at')

    def save_model(self, request, obj, form, change):
        obj._decided_by = request.user
        if 'is_approved' in form.changed_data:
            obj.approved_by = request.user if obj.is_approved else None
            obj.approved_at = timezone.now() if obj.is_approved else None
        super().save_model(request, obj, form, change)


admin.site.register(User, CustomUserAdmin)

class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'action', 'username_attempted', 'user', 'ip_address')
    list_filter = ('action', 'timestamp')
    search_fields = ('username_attempted', 'ip_address')
    readonly_fields = [f.name for f in AuditLog._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


admin.site.register(AuditLog, AuditLogAdmin)