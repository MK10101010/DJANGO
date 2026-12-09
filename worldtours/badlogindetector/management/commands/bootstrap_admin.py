import secrets

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Create the initial admin account with a unique, one-time password.'

    def handle(self, *args, **options):
        user_model = get_user_model()
        if user_model.USERNAME_FIELD != 'username':
            raise CommandError(
                'This command requires username-based authentication. '
                'Use createsuperuser for the configured user model.'
            )

        existing_user = user_model._default_manager.filter(username='admin').first()
        if existing_user:
            if existing_user.is_superuser:
                self.stdout.write('The admin superuser already exists; no changes were made.')
                return
            raise CommandError(
                "The username 'admin' already exists without superuser privileges. "
                'Resolve that account before bootstrapping the administrator.'
            )

        password = secrets.token_urlsafe(32)
        user_model._default_manager.create_superuser(
            username='admin',
            password=password,
        )
        self.stdout.write(self.style.SUCCESS('Created the initial superuser: admin'))
        self.stdout.write(f'One-time password: {password}')
        self.stdout.write(
            'Store this password securely, sign in at /admin/, and change it at '
            '/admin/password_change/. This password will not be shown again.'
        )
