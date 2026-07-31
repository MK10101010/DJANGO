from django.db import models

# Create your models here.
class Tour(models.Model):
    machine = models.CharField(max_length=64)
    threat_description = models.CharField(max_length=64)
    cost = models.DecimalField(max_digits=10, decimal_places=2)
    duration = models.IntegerField(help_text="Duration in days")
    image = models.ImageField(upload_to='tour_images/', null=True, blank=True)

    def __str__(self):
        return (f"ID: {self.machine}: {self.threat_description}")