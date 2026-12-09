from django.core.management.base import BaseCommand, CommandError

from badlogindetector.securitylogs import (
    SecurityLogImportError,
    import_recent_windows_security_events,
)


class Command(BaseCommand):
    help = "Import recent Windows Security, Firewall, System, PowerShell, and Defender events."

    def handle(self, *args, **options):
        try:
            scanned_count, created_count = import_recent_windows_security_events()
        except SecurityLogImportError as error:
            raise CommandError(str(error)) from error

        self.stdout.write(
            self.style.SUCCESS(
                f"Checked {scanned_count} Windows Security events; added {created_count} new "
                f"events and skipped {scanned_count - created_count} duplicates."
            )
        )
