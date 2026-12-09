from django.conf import settings
from django.db import models
from django.utils import timezone

# Create your models here.
class Tour(models.Model):

    machine = models.CharField(max_length=64)
    threat_description = models.CharField(max_length=64)
    date = models.DateField(auto_now_add=True)
    pid = models.IntegerField(help_text="pid of the process that generated the threat")

# This is a nice string representation of what you want to display

    def __str__(self):
        return (f"ID: {self.id} : Host {self.machine} , Has encountered a threat : {self.threat_description}, on the date of {self.date}, PID is : {self.pid}")

class Contact(models.Model):
    name = models.CharField(max_length=100)
    email = models.EmailField()
    message = models.TextField()

    def __str__(self):
        return (f"ID:{self.id} : Hi Admin, User : {self.name} , Has a message for you Their contact is {self.email} , Recorded this message {self.message}")

class Alert(models.Model):
    machine = models.CharField(max_length=255)
    threat_description = models.CharField(max_length=64)
    date = models.DateTimeField(auto_now_add=True)
    pid = models.IntegerField(help_text="pid of the process that generated the threat")
    source = models.CharField(max_length=128, blank=True, default="")
    source_event_id = models.CharField(max_length=128, null=True, blank=True)
    event_id = models.CharField(max_length=32, blank=True, default="", verbose_name="Event Tag")
    event_details = models.TextField(blank=True)
    event_time = models.DateTimeField(null=True, blank=True)
    deleted_at = models.DateTimeField(null=True, blank=True, db_index=True)
    analyst_email_sent_at = models.DateTimeField(null=True, blank=True, db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("machine", "source", "source_event_id"),
                condition=models.Q(source_event_id__isnull=False),
                name="unique_alert_source_event",
            ),
        ]

    @property
    def is_attack_detection(self):
        attack_event_ids = {
            '4625', 'ssh_failure', 'telnet_failure', 'login_failure',
            '4672', '4720', '4726', '4728', '4732', 'sudo', 'su',
            'privilege_change',
        }
        threat_description = self.threat_description.casefold()
        return (
            self.event_id in attack_event_ids
            or 'brute-force login' in threat_description
            or 'repeated ' in threat_description and 'login failures' in threat_description
        )

    def __str__(self):
        return (f"ID: {self.id} : Host {self.machine} , Has encountered a threat : {self.threat_description}, on the date of {self.date}, PID is : {self.pid}")

class LoginAttempt(models.Model):
    source_ip = models.GenericIPAddressField(db_index=True)
    successful = models.BooleanField()
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        indexes = [
            models.Index(fields=('source_ip', 'created_at'), name='login_ip_time_idx'),
        ]

class HostEvent(models.Model):
    OUTCOME_CHOICES = [
        ('success', 'Success'),
        ('failure', 'Failure'),
        ('privilege', 'Privilege-related'),
        ('other', 'Other'),
    ]

    host = models.CharField(max_length=255, db_index=True)
    source = models.CharField(max_length=32)
    source_event_id = models.CharField(max_length=128)
    event_code = models.CharField(max_length=32, db_index=True)
    event_time = models.DateTimeField(db_index=True)
    event_details = models.TextField(blank=True)
    account = models.CharField(max_length=255, blank=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    logon_type = models.PositiveSmallIntegerField(null=True, blank=True)
    outcome = models.CharField(max_length=16, choices=OUTCOME_CHOICES, db_index=True)
    received_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=('host', 'source', 'source_event_id'),
                name='unique_host_event_source_id',
            ),
        ]
        indexes = [
            models.Index(fields=('host', 'source_ip', 'event_time'), name='hostevent_ip_time_idx'),
            models.Index(fields=('outcome', 'event_time'), name='hostevent_outcome_time_idx'),
        ]

class NetworkFlow(models.Model):
    host = models.CharField(max_length=255, db_index=True)
    flow_id = models.CharField(max_length=128)
    source_ip = models.GenericIPAddressField()
    destination_ip = models.GenericIPAddressField(db_index=True)
    bytes_transferred = models.PositiveBigIntegerField()
    event_time = models.DateTimeField(db_index=True)
    direction = models.CharField(max_length=16)
    action = models.CharField(max_length=16)
    is_egress = models.BooleanField(db_index=True)
    is_public_destination = models.BooleanField()
    is_anomalous = models.BooleanField(default=False, db_index=True)
    received_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=('host', 'flow_id'),
                name='unique_network_flow_host_id',
            ),
        ]
        indexes = [
            models.Index(fields=('host', 'event_time'), name='netflow_host_time_idx'),
            models.Index(fields=('is_anomalous', 'event_time'), name='netflow_anomaly_time_idx'),
        ]

class SecurityActivity(models.Model):
    activity_type = models.CharField(max_length=32, db_index=True)
    summary = models.TextField()
    object_id = models.CharField(max_length=128, blank=True)
    occurred_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        ordering = ('-occurred_at', '-pk')


class IncidentResponseRequest(models.Model):
    ACTION_BLOCK_IP = 'block_ip'
    ACTION_BLOCK_PORT = 'block_port'
    ACTION_TERMINATE_PROCESS = 'terminate_process'
    ACTION_RESTART_HOST = 'restart_host'
    ACTION_CHOICES = (
        (ACTION_BLOCK_IP, 'Block IP address'),
        (ACTION_BLOCK_PORT, 'Block port'),
        (ACTION_TERMINATE_PROCESS, 'Terminate process'),
        (ACTION_RESTART_HOST, 'Restart host'),
    )

    STATUS_PENDING = 'pending'
    STATUS_APPROVED = 'approved'
    STATUS_REJECTED = 'rejected'
    STATUS_CHOICES = (
        (STATUS_PENDING, 'Awaiting analyst review'),
        (STATUS_APPROVED, 'Approved for manual action'),
        (STATUS_REJECTED, 'Rejected'),
    )

    action_type = models.CharField(max_length=32, choices=ACTION_CHOICES)
    target_host = models.CharField(max_length=255)
    value = models.CharField(max_length=255, blank=True)
    status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        help_text='Review status only; changing this value does not execute commands.',
        db_index=True,
    )
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='incident_response_requests',
    )
    requested_at = models.DateTimeField(auto_now_add=True, db_index=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='reviewed_incident_response_requests',
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ('-requested_at', '-pk')

    def __str__(self):
        return f'{self.get_action_type_display()} for {self.target_host} ({self.get_status_display()})'


class FileIntegrityRecord(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='file_integrity_records',
    )
    file_name = models.CharField(max_length=255)
    sha256_hash = models.CharField(max_length=64, null=True, blank=True, verbose_name='SHA256 Hash')
    file_changed = models.BooleanField(default=False, verbose_name='File Changed')

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=('user', 'file_name'), name='unique_user_integrity_filename'),
        ]
        ordering = ('file_name', 'pk')

    def __str__(self):
        return f'{self.file_name} ({self.user})'


class Keystroke(models.Model):
    key_pressed = models.CharField(max_length=10)
    count = models.IntegerField()
    date = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return (f"ID: {self.id} : Key Pressed: {self.key_pressed} , Total Count: {self.count}, Recorded on: {self.date}")

class AttackTechnique(models.Model):
    domain = models.CharField(max_length=100, default='enterprise')
    stix_id = models.CharField(max_length=100, unique=True)
    attack_id = models.CharField(max_length=100, db_index=True)
    name = models.CharField(max_length=255, db_index=True)
    description = models.TextField(blank=True)
    tactics = models.JSONField(default=list)
    platform = models.JSONField(default=list)
    url = models.URLField(blank=True)

    def __str__(self):
        return (f"ID: {self.id} : Domain: {self.domain} , STIX ID: {self.stix_id}, Attack ID: {self.attack_id}, Name: {self.name}, Description: {self.description}, Tactics: {self.tactics}, Platform: {self.platform}, URL: {self.url}")


class URLhausEntry(models.Model):
    urlhaus_id = models.CharField(max_length=32, unique=True)
    date_added = models.DateTimeField(null=True, blank=True, db_index=True)
    url = models.TextField()
    url_status = models.CharField(max_length=32, blank=True)
    threat = models.CharField(max_length=128, blank=True)
    tags = models.TextField(blank=True)

    class Meta:
        ordering = ('-date_added', '-pk')

    def __str__(self):
        return f"{self.urlhaus_id}: {self.url}"
