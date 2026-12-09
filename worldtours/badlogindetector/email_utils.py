from django.conf import settings


SMTP_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'


def is_default_mailer_configured():
    mailer = settings.MAILERS.get('default', {})
    backend = mailer.get('BACKEND')
    if backend != SMTP_BACKEND:
        return bool(backend)

    options = mailer.get('OPTIONS', {})
    return all(options.get(key) for key in ('host', 'username', 'password'))
