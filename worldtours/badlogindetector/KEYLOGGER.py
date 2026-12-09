import ipaddress
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.db.models import Count, Q
from django.dispatch import receiver
from django.utils import timezone

from .models import Alert, LoginAttempt


def _source_ip(request):
    if request is None:
        return None

    value = request.META.get('REMOTE_ADDR')
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError):
        return None


def _record_attempt(request, successful):
    source_ip = _source_ip(request)
    if source_ip is None:
        return

    now = timezone.now()
    LoginAttempt.objects.create(source_ip=source_ip, successful=successful)

    window_seconds = max(1, int(getattr(settings, 'LOGIN_BRUTE_FORCE_WINDOW_SECONDS', 300)))
    minimum_attempts = max(1, int(getattr(settings, 'LOGIN_BRUTE_FORCE_MIN_ATTEMPTS', 10)))
    failure_percent = min(
        100,
        max(1, int(getattr(settings, 'LOGIN_BRUTE_FORCE_FAILURE_PERCENT', 80))),
    )
    window_start = now - timedelta(seconds=window_seconds)
    attempts = LoginAttempt.objects.filter(
        source_ip=source_ip,
        created_at__gte=window_start,
    ).aggregate(
        total=Count('pk'),
        failures=Count('pk', filter=Q(successful=False)),
    )

    if attempts['total'] < minimum_attempts:
        return
    if attempts['failures'] * 100 < attempts['total'] * failure_percent:
        return

    window_id = int(now.timestamp()) // window_seconds
    Alert.objects.get_or_create(
        machine=source_ip,
        source='DjangoAuth',
        source_event_id=f'bruteforce:{source_ip}:{window_id}',
        defaults={
            'threat_description': 'Brute-force login pattern',
            'pid': 0,
            'event_time': now,
        },
    )


@receiver(user_login_failed, dispatch_uid='badlogindetector.login_failed')
def record_failed_login(sender, request, **kwargs):
    _record_attempt(request, successful=False)


@receiver(user_logged_in, dispatch_uid='badlogindetector.login_succeeded')
def record_successful_login(sender, request, **kwargs):
    _record_attempt(request, successful=True)