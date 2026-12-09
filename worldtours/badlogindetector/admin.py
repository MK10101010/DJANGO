from django.contrib import admin

# Register your models here.
from badlogindetector.models import Alert, Contact, FileIntegrityRecord, IncidentResponseRequest, Tour

admin.site.register(Tour)
admin.site.register(Contact)


@admin.register(FileIntegrityRecord)
class FileIntegrityRecordAdmin(admin.ModelAdmin):
    list_display = ('file_name', 'user', 'sha256_hash', 'file_changed')
    search_fields = ('file_name', 'user__username', 'sha256_hash')


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ('id', 'machine', 'threat_description', 'source', 'event_id', 'date', 'pid')


@admin.register(IncidentResponseRequest)
class IncidentResponseRequestAdmin(admin.ModelAdmin):
    list_display = (
        'id',
        'action_type',
        'target_host',
        'value',
        'status',
        'requested_by',
        'requested_at',
        'reviewed_by',
        'reviewed_at',
    )
    list_filter = ('action_type', 'status', 'requested_at')
    search_fields = ('target_host', 'value', 'requested_by__username', 'reviewed_by__username')
    readonly_fields = (
        'action_type',
        'target_host',
        'value',
        'status',
        'requested_by',
        'requested_at',
        'reviewed_by',
        'reviewed_at',
    )

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False