from django.core.management.base import BaseCommand, CommandError

from badlogindetector.startup_alerts import collect_and_email_startup_alerts


class Command(BaseCommand):
    help = 'Collect recent local Windows alerts and email unsent red-highlighted alerts.'

    def handle(self, *args, **options):
        del args, options
        import_results, emailed_count, errors = collect_and_email_startup_alerts()

        for label, (scanned_count, created_count) in import_results:
            self.stdout.write(
                f'{label}: checked {scanned_count}; added {created_count} new event(s).'
            )

        if emailed_count and not errors:
            self.stdout.write(f'Emailed {emailed_count} high-priority alert(s) to the analyst.')
        elif not emailed_count:
            self.stdout.write('No new high-priority alerts need an email.')

        if errors:
            raise CommandError(' '.join(errors))
