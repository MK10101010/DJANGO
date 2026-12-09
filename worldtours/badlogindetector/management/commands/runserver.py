from django.contrib.staticfiles.management.commands.runserver import (
    Command as StaticFilesRunserverCommand,
)
from django.core.management import call_command
from django.core.management.base import CommandError


class Command(StaticFilesRunserverCommand):
    def inner_run(self, *args, **options):
        try:
            call_command('startup_alerts')
        except CommandError as error:
            self.stderr.write(self.style.ERROR(f'Startup alert check failed: {error}'))

        super().inner_run(*args, **options)
