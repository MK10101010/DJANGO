from django.contrib import admin

# Register your models here.
from badlogindetector.models import Tour, Contact, Alert

admin.site.register(Tour)
admin.site.register(Contact)
admin.site.register(Alert)