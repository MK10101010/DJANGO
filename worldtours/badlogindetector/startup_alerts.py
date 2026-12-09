import smtplib

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db import transaction
from django.utils import timezone
from django.utils.html import format_html, format_html_join

from .email_utils import is_default_mailer_configured
from .models import Alert
from .securitylogs import SecurityLogImportError, import_recent_windows_security_events
from .sysmon import SysmonImportError, import_recent_sysmon_events


class StartupAlertError(Exception):
    pass


def _build_alert_email(alerts):
    subject = f'[Lightweight SIEM] {len(alerts)} high-priority alert(s)'
    text_rows = [
        (
            f'Host: {alert.machine} | Event: {alert.threat_description} | '
            f'Source: {alert.source or "Manual"} | Event ID: {alert.event_id or "N/A"} | '
            f'Time: {alert.event_time or alert.date} | PID: {alert.pid}'
        )
        for alert in alerts
    ]
    text_body = (
        'New high-priority alerts require analyst review:\n\n'
        + '\n'.join(text_rows)
    )
    html_rows = format_html_join(
        '',
        '<tr style="background-color:#fee2e2">'
        '<td style="padding:8px;border:1px solid #fecaca">{}</td>'
        '<td style="padding:8px;border:1px solid #fecaca">{}</td>'
        '<td style="padding:8px;border:1px solid #fecaca">{}</td>'
        '<td style="padding:8px;border:1px solid #fecaca">{}</td>'
        '<td style="padding:8px;border:1px solid #fecaca">{}</td>'
        '<td style="padding:8px;border:1px solid #fecaca">{}</td>'
        '</tr>',
        (
            (
                alert.machine,
                alert.threat_description,
                alert.source or 'Manual',
                alert.event_id or 'N/A',
                alert.event_time or alert.date,
                alert.pid,
            )
            for alert in alerts
        ),
    )
    html_body = format_html(
        '<html><body><h2>New high-priority alerts require analyst review</h2>'
        '<table style="border-collapse:collapse"><thead><tr>'
        '<th>Host</th><th>Event / threat</th><th>Source</th><th>Event ID</th>'
        '<th>Time</th><th>PID</th></tr></thead><tbody>{}</tbody></table></body></html>',
        html_rows,
    )
    return subject, text_body, html_body


def collect_and_email_startup_alerts():
    errors = []
    import_results = []

    for label, importer, expected_error in (
        ('Sysmon', import_recent_sysmon_events, SysmonImportError),
        ('Windows host security', import_recent_windows_security_events, SecurityLogImportError),
    ):
        try:
            import_results.append((label, importer()))
        except expected_error as error:
            errors.append(f'{label} collection failed: {error}')

    pending_alerts = [
        alert
        for alert in Alert.objects.filter(
            deleted_at__isnull=True,
            analyst_email_sent_at__isnull=True,
        ).order_by('date', 'pk')
        if alert.is_attack_detection
    ]

    if pending_alerts:
        analyst_email = getattr(settings, 'ANALYST_EMAIL', '').strip()
        if not analyst_email:
            errors.append('No analyst email is configured.')
        elif not is_default_mailer_configured():
            errors.append(
                'SMTP is not configured. Set EMAIL_HOST, EMAIL_HOST_USER, and '
                'EMAIL_HOST_PASSWORD.'
            )
        else:
            subject, text_body, html_body = _build_alert_email(pending_alerts)
            email = EmailMultiAlternatives(
                subject=subject,
                body=text_body,
                from_email=settings.DEFAULT_FROM_EMAIL,
                to=[analyst_email],
            )
            email.attach_alternative(html_body, 'text/html')
            try:
                sent_count = email.send(fail_silently=False)
            except (OSError, smtplib.SMTPException) as error:
                errors.append(f'Could not email the analyst: {error}')
            else:
                if sent_count != 1:
                    errors.append('The email backend did not confirm delivery.')
                else:
                    alert_ids = [alert.pk for alert in pending_alerts]
                    with transaction.atomic():
                        Alert.objects.filter(
                            pk__in=alert_ids,
                            analyst_email_sent_at__isnull=True,
                        ).update(analyst_email_sent_at=timezone.now())

    return import_results, len(pending_alerts), errors
