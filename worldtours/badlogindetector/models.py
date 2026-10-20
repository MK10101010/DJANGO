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

    def __str__(self):
        return (f"ID: {self.id} : Host {self.machine} , Has encountered a threat : {self.threat_description}, on the date of {self.date}, PID is : {self.pid}")

class Keystroke(models.Model):
    key_pressed = models.CharField(max_length=10)
    count = models.IntegerField()
    date = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return (f"ID: {self.id} : Key Pressed: {self.key_pressed} , Total Count: {self.count}, Recorded on: {self.date}")