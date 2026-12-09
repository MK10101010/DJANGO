from django.core.management.base import BaseCommand, CommandError

from badlogindetector.sysmon import SysmonImportError, import_recent_sysmon_events


class Command(BaseCommand):
    help = "Import the latest 20 Sysmon events with an Image field into the alerts table."

    def handle(self, *args, **options):
        try:
            scanned_count, created_count = import_recent_sysmon_events()
        except SysmonImportError as error:
            raise CommandError(str(error)) from error

        self.stdout.write(
            self.style.SUCCESS(
                f"Checked {scanned_count} Sysmon events; added {created_count} new alerts "
                f"and skipped {scanned_count - created_count} duplicates."
            )
        )
