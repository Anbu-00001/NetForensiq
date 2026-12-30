# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
from django.contrib.auth.models import AbstractUser, UserManager as DjangoUserManager
from django.core.validators import RegexValidator
from django.db import models
from django.db.models.signals import post_init, post_save
from django.dispatch import receiver


class UserManager(DjangoUserManager):
    def create_superuser(self, username, email=None, password=None, **extra):
        """
        The first administrator, made at the command line, can sign in. Whoever
        can run manage.py could approve the account anyway; until 29 Dec 2026
        it was refused as "pending Admin approval" with no administrator to
        approve it (field audit of 9 Nov 2026, F-21).
        """
        extra.setdefault('role', 'admin')
        extra.setdefault('is_approved', True)
        return super().create_superuser(username, email, password, **extra)


class User(AbstractUser):
    class Role(models.TextChoices):
        ADMIN = 'admin', 'Admin'
        INVESTIGATOR = 'investigator', 'Investigator'
        # The examiner. A separate role and not a flavour of investigator,
        # because BSA 2023 s.63(4) needs the person in charge of the device and
        # the expert to be *different people*, and a rule that two usernames
        # must differ is not that — two investigators are interchangeable, so
        # the guarantee reduces to "somebody remembered to use a second login".
        #
        # Giving the examiner its own role makes the separation structural: an
        # investigator cannot countersign at all, and an examiner cannot triage
        # a finding or seal an exhibit. The two halves of the certificate are
        # then signed by two people who could not have done each other's job.
        EXPERT = 'expert', 'FSL / Examiner'
        VIEWER = 'viewer', 'Viewer'

    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.VIEWER,
    )
    # `manage.py createsuperuser` asks for these as well as the username.
    REQUIRED_FIELDS = ['email', 'badge_id']
    objects = UserManager()

    # A badge is copied into every custody entry the officer makes, and the entry's
    # hash joins its fields with '|'. If a badge could contain '|', the same hashed
    # text could be split into different fields (evidence/models.py, CustodyEvent).
    badge_id = models.CharField(max_length=50, unique=True, validators=[RegexValidator(
        r'^[^|]*$', message="A badge number cannot contain '|'.")])
    department = models.CharField(max_length=100)

    # Security / approval workflow fields
    is_approved = models.BooleanField(default=False)
    approved_by = models.ForeignKey(
        'self',
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='approved_users',
    )
    approved_at = models.DateTimeField(null=True, blank=True)

    # Account security tracking
    failed_login_attempts = models.PositiveIntegerField(default=0)
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta(AbstractUser.Meta):
        constraints = [
            # The validator above gives a readable message on forms; this holds
            # for every other way a row can be written (create_user, the shell).
            models.CheckConstraint(condition=~models.Q(badge_id__contains='|'),
                                   name='badge_id_has_no_pipe'),
        ]

    def __str__(self):
        return f"{self.username} ({self.role})"
    
class AuditLog(models.Model):
    class Action(models.TextChoices):
        # Each act gets its own name. Triage decisions, detection runs and
        # certificate signatures were all filed as VIEW_EVIDENCE or
        # EXPORT_EVIDENCE, which made the audit trail unreadable in exactly
        # the situation it exists for: an officer asked in court which of
        # these entries records the moment a finding was confirmed.
        LOGIN_SUCCESS = 'login_success', 'Login Success'
        LOGIN_FAILED = 'login_failed', 'Login Failed'
        # A sign-in that failed for a reason that is not the credentials —
        # the database was locked, a dependency was down. Kept distinct
        # because recording a server fault as "credentials rejected" puts a
        # false statement about an officer into the permanent record, and the
        # record is the artefact that goes to court.
        LOGIN_ERROR = 'login_error', 'Sign-in Failed — Server Fault'
        LOGOUT = 'logout', 'Logout'
        REGISTER = 'register', 'Registration Submitted'
        APPROVE_USER = 'approve_user', 'User Approved'
        REJECT_USER = 'reject_user', 'Application Rejected'
        WITHDRAW_APPROVAL = 'withdraw_approval', 'Approval Withdrawn'
        CHANGE_ROLE = 'change_role', 'Clearance Changed'
        CHANGE_CASE = 'change_case', 'Case Created or Changed'
        DELETE_SESSION = 'delete_session', 'Capture Analysis Deleted'
        VIEW_EVIDENCE = 'view_evidence', 'Evidence Viewed'
        VERIFY_EVIDENCE = 'verify_evidence', 'Evidence Integrity Verified'
        EXPORT_EVIDENCE = 'export_evidence', 'Evidence Exported'
        ANALYSE_SESSION = 'analyse_session', 'Detection Run'
        TRIAGE_DETECTION = 'triage_detection', 'Finding Triaged'
        ISSUE_CERTIFICATE = 'issue_certificate', 'Section 63 Certificate Issued'
        SIGN_CERTIFICATE = 'sign_certificate', 'Section 63 Part B Signed'

    user = models.ForeignKey(
        User, null=True, blank=True,
        on_delete=models.SET_NULL, related_name='audit_logs',
    )
    username_attempted = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=32, choices=Action.choices)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    detail = models.TextField(blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} · {self.action} · {self.username_attempted or self.user}"


# ── approval is an auditable act, wherever it happens ────────────────────
#
# AuditLog.Action.APPROVE_USER was defined and never written: there is no
# approval endpoint, because approving an officer is done through the Django
# admin. So the one administrative act that decides who may touch evidence was
# the only one leaving no trace.
#
# The signal catches it at the model layer, which covers the admin, a shell,
# a data migration and any endpoint added later — none of which can approve an
# account without saving the row.

@receiver(post_init, sender=User)
def _remember_approval_state(sender, instance, **kwargs):
    instance._was_approved = instance.is_approved
    instance._was_role = instance.role


@receiver(post_save, sender=User)
def _record_approval_change(sender, instance, created, **kwargs):
    was = False if created else getattr(instance, '_was_approved', False)
    if instance.is_approved != was:
        # `user` is who acted, as in every other row. It used to be the account
        # that was approved, so the log named the applicant as the approver
        # (audit of 28 Dec 2026, bug 43). A caller that knows who is acting
        # sets `_decided_by`; without it the row says that it is not known.
        actor = getattr(instance, '_decided_by', None)
        if actor is None and instance.is_approved:
            actor = instance.approved_by
        AuditLog.objects.create(
            user=actor,
            username_attempted=instance.username,
            action=(AuditLog.Action.APPROVE_USER if instance.is_approved
                    else AuditLog.Action.WITHDRAW_APPROVAL),
            detail=(
                f'Account {"approved" if instance.is_approved else "approval withdrawn"}: '
                f'{instance.username} '
                f'(badge {instance.badge_id or "—"}, role {instance.role}) '
                f'by {actor.username if actor else "someone outside the application"}'
            ),
        )
    instance._was_approved = instance.is_approved
    # Clearance decides who may certify, and a change to it left no trace.
    was_role = instance.role if created else getattr(instance, '_was_role', instance.role)
    if instance.role != was_role:
        actor = getattr(instance, '_decided_by', None)
        AuditLog.objects.create(
            user=actor, username_attempted=instance.username,
            action=AuditLog.Action.CHANGE_ROLE,
            detail=(f'Clearance of {instance.username} (badge {instance.badge_id or "—"}) changed '
                    f'from {was_role} to {instance.role} by '
                    f'{actor.username if actor else "someone outside the application"}'),
        )
    instance._was_role = instance.role
