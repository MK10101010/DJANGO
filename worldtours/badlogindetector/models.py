from django.db import models
from django.utils import timezone

# Create your models here.
class Tour(models.Model):

    machine = models.CharField(max_length=64)
    threat_description = models.CharField(max_length=64)
    date = models.DateField(auto_now_add=True)
    pid = models.IntegerField(help_text="pid of the process that generated the threat")

# This is a nice string represntation of what you want to display

    def __str__(self):
        return (f"ID: {self.id} : Host {self.machine} , Has encountered a threat : {self.threat_description}, on the date of {self.date}, PID is : {self.pid}")

class Contact(models.Model):
    name = models.CharField(max_length=100)
    email = models.EmailField()
    message = models.TextField()

    def __str__(self):
        return (f"ID:{self.id} : Hi Admin, User : {self.name} , Has a message for you Their contact is {self.email} , Recorded this message {self.message}")

class Alert(models.Model):
    machine = models.CharField(max_length=64)
    threat_description = models.CharField(max_length=64)
    date = models.DateField(auto_now_add=True)
    pid = models.IntegerField(help_text="pid of the process that generated the threat")
    source = models.CharField(max_length=128, blank=True, default="")
    source_event_id = models.CharField(max_length=128, null=True, blank=True)
    event_time = models.DateTimeField(null=True, blank=True)
    deleted_at = models.DateTimeField(null=True, blank=True, db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("machine", "source", "source_event_id"),
                condition=models.Q(source_event_id__isnull=False),
                name="unique_alert_source_event",
            ),
        ]

    def __str__(self):
        return (f"ID: {self.id} : Host {self.machine} , Has encountered a threat : {self.threat_description}, on the date of {self.date}, PID is : {self.pid}")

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
