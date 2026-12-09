from datetime import timedelta
import hashlib
import ipaddress

import numpy as np
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .models import Alert, HostEvent, LoginAttempt


EVENT_OUTCOMES = {
    '4624': 'success',
    '4625': 'failure',
    '4672': 'privilege',
    '4688': 'other',
    '4740': 'privilege',
    '4720': 'privilege',
    '4726': 'privilege',
    '4728': 'privilege',
    '4732': 'privilege',
    '4719': 'privilege',
    '1102': 'privilege',
    '4698': 'privilege',
    '7045': 'other',
    '4103': 'other',
    '4104': 'other',
    '1116': 'other',
    '1117': 'other',
    '5007': 'other',
    '5152': 'other',
    '5156': 'other',
    '5157': 'other',
    'ssh_success': 'success',
    'ssh_failure': 'failure',
    'telnet_success': 'success',
    'telnet_failure': 'failure',
    'login_success': 'success',
    'login_failure': 'failure',
    'sudo': 'privilege',
    'su': 'privilege',
    'privilege_change': 'privilege',
}
WINDOWS_EVENT_IDS_BY_SOURCE = {
    'WindowsSecurity': {
        '4624', '4625', '4672', '4688', '4740', '4720', '4726', '4728', '4732',
        '4719', '1102', '4698',
    },
    'WindowsSystem': {'7045'},
    'WindowsPowerShell': {'4103', '4104'},
    'WindowsDefender': {'1116', '1117', '5007'},
    'WindowsFirewall': {'5152', '5156', '5157'},
}
WINDOWS_HOST_SOURCES = tuple(WINDOWS_EVENT_IDS_BY_SOURCE)
EVENT_ALERT_DESCRIPTIONS = {
    '4625': 'Windows failed logon; review the account and source',
    '4672': 'Windows special privileges assigned; review activity',
    '4740': 'Windows account locked out; review authentication activity',
    '4720': 'Windows user account created; review activity',
    '4726': 'Windows user account deleted; review activity',
    '4728': 'Windows privileged group membership changed; review activity',
    '4732': 'Windows local group membership changed; review activity',
    '4719': 'Windows audit policy changed; review configuration',
    '1102': 'Windows Security audit log cleared; investigate immediately',
    '4698': 'Windows scheduled task created; review task configuration',
    '7045': 'Windows service installed; review service configuration',
    '4104': 'PowerShell script block logged; review script content',
    '1116': 'Microsoft Defender detected a threat',
    '1117': 'Microsoft Defender took action on a threat',
    '5007': 'Microsoft Defender configuration changed; review activity',
    '5152': 'Windows Firewall blocked a packet',
    '5156': 'Windows Firewall allowed a connection',
    '5157': 'Windows Firewall blocked a connection',
    'sudo': 'Linux sudo activity; review privileged command',
    'su': 'Linux user switch activity; review privileged access',
    'privilege_change': 'Privileged account or group changed; review activity',
}
LOGIN_FAILURE_EVENTS = {'4625', 'ssh_failure', 'telnet_failure', 'login_failure'}
LOGIN_SUCCESS_EVENTS = {'4624', 'ssh_success', 'telnet_success', 'login_success'}
ALLOWED_SOURCES = set(WINDOWS_EVENT_IDS_BY_SOURCE) | {'OpenSSH', 'LinuxAuth', 'Telnet'}


def _bounded_text(value, field, maximum, required=False):
    if value is None:
        value = ''
    if not isinstance(value, str):
        raise ValueError(f'{field} must be a string.')
    value = value.strip()
    if required and not value:
        raise ValueError(f'{field} is required.')
    if len(value) > maximum or any(ord(char) < 32 for char in value):
        raise ValueError(f'{field} is invalid.')
    return value


def _normalize_event(raw_event):
    if not isinstance(raw_event, dict):
        raise ValueError('Each event must be a JSON object.')

    host = _bounded_text(raw_event.get('host'), 'host', 255, required=True)
    source_event_id = _bounded_text(
        raw_event.get('source_event_id'), 'source_event_id', 128, required=True,
    )
    source = _bounded_text(raw_event.get('source'), 'source', 32, required=True)
    if source not in ALLOWED_SOURCES:
        raise ValueError('source is not an accepted telemetry source.')
    event_code = _bounded_text(raw_event.get('event_id'), 'event_id', 32, required=True)
    if source in WINDOWS_EVENT_IDS_BY_SOURCE and event_code not in WINDOWS_EVENT_IDS_BY_SOURCE[source]:
        raise ValueError(f'Windows event {event_code} is not accepted for {source}.')
    if source not in WINDOWS_EVENT_IDS_BY_SOURCE and event_code not in EVENT_OUTCOMES:
        raise ValueError('event_id is not an accepted normalized event type.')
    outcome = EVENT_OUTCOMES.get(event_code)
    if outcome is None:
        raise ValueError(f'Windows event {event_code} is not accepted.')

    timestamp_value = raw_event.get('timestamp')
    if not isinstance(timestamp_value, str):
        raise ValueError('timestamp must be an ISO-8601 string.')
    event_time = parse_datetime(timestamp_value)
    if event_time is None:
        raise ValueError('timestamp must be a valid ISO-8601 datetime.')
    if timezone.is_naive(event_time):
        event_time = timezone.make_aware(event_time, timezone.get_current_timezone())

    account = _bounded_text(raw_event.get('account'), 'account', 255)
    event_details_value = raw_event.get('details', '')
    if event_details_value is None:
        event_details_value = ''
    if not isinstance(event_details_value, str):
        raise ValueError('details must be a string.')
    event_details = ' '.join(event_details_value.split())
    if len(event_details) > 4000:
        raise ValueError('details is invalid.')
    source_ip_value = raw_event.get('source_ip')
    source_ip = None
    if source_ip_value not in (None, ''):
        try:
            source_ip = str(ipaddress.ip_address(source_ip_value))
        except (TypeError, ValueError) as error:
            raise ValueError('source_ip must be a valid IP address.') from error

    logon_type = raw_event.get('logon_type')
    if logon_type not in (None, ''):
        if isinstance(logon_type, bool) or not str(logon_type).isdigit():
            raise ValueError('logon_type must be a positive integer.')
        logon_type = int(logon_type)
        if not 0 <= logon_type <= 255:
            raise ValueError('logon_type is outside the accepted range.')
    else:
        logon_type = None

    return {
        'host': host,
        'source': source,
        'source_event_id': source_event_id,
        'event_code': event_code,
        'event_time': event_time,
        'event_details': event_details,
        'account': account,
        'source_ip': source_ip,
        'logon_type': logon_type,
        'outcome': outcome,
    }


def _create_event_alert(event):
    alert_key = f"{event.source.lower()}:{event.event_code}:{event.pk}"
    Alert.objects.get_or_create(
        machine=event.host,
        source=event.source,
        source_event_id=alert_key,
        defaults={
            'threat_description': EVENT_ALERT_DESCRIPTIONS[event.event_code],
            'pid': 0,
            'event_id': event.event_code,
            'event_details': event.event_details,
            'event_time': event.event_time,
        },
    )


def _check_login_burst(event):
    if event.event_code not in LOGIN_FAILURE_EVENTS | LOGIN_SUCCESS_EVENTS:
        return

    window_seconds = max(1, int(getattr(settings, 'REMOTE_BRUTE_FORCE_WINDOW_SECONDS', 300)))
    minimum_attempts = max(1, int(getattr(settings, 'REMOTE_BRUTE_FORCE_MIN_ATTEMPTS', 10)))
    failure_percent = min(
        100,
        max(1, int(getattr(settings, 'REMOTE_BRUTE_FORCE_FAILURE_PERCENT', 80))),
    )
    window_start = event.event_time - timedelta(seconds=window_seconds)
    attempts = HostEvent.objects.filter(
        host=event.host,
        source=event.source,
        event_code__in=LOGIN_FAILURE_EVENTS | LOGIN_SUCCESS_EVENTS,
        event_time__gte=window_start,
        event_time__lte=event.event_time,
    )
    if event.source_ip:
        attempts = attempts.filter(source_ip=event.source_ip)
        alert_subject = event.source_ip
    elif event.account:
        attempts = attempts.filter(account=event.account)
        alert_subject = event.account
    else:
        return

    counts = attempts.aggregate(
        total=Count('pk'),
        failures=Count('pk', filter=Q(event_code__in=LOGIN_FAILURE_EVENTS)),
    )
    if counts['total'] < minimum_attempts:
        return
    if counts['failures'] * 100 < counts['total'] * failure_percent:
        return

    window_id = int(event.event_time.timestamp()) // window_seconds
    subject_id = hashlib.sha256(alert_subject.encode('utf-8')).hexdigest()[:16]
    descriptions = {
        'WindowsSecurity': 'Repeated Windows login failures',
        'OpenSSH': 'Repeated SSH login failures',
        'LinuxAuth': 'Repeated Linux login failures',
        'Telnet': 'Repeated Telnet login failures',
    }
    Alert.objects.get_or_create(
        machine=event.host,
        source=event.source,
        source_event_id=f'windows-bruteforce:{subject_id}:{window_id}',
        defaults={
            'threat_description': descriptions.get(
                event.source,
                f'Repeated {event.source} login failures',
            ),
            'pid': 0,
            'event_id': event.event_code,
            'event_time': event.event_time,
        },
    )


def ingest_host_events(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get('events'), list):
        raise ValueError('Payload must contain an events array.')
    raw_events = payload['events']
    if not raw_events or len(raw_events) > 250:
        raise ValueError('events must contain between 1 and 250 records.')
    normalized_events = [_normalize_event(raw_event) for raw_event in raw_events]

    created = 0
    duplicates = 0
    for normalized in normalized_events:
        try:
            with transaction.atomic():
                event = HostEvent.objects.create(**normalized)
        except IntegrityError:
            duplicates += 1
            continue

        created += 1
        if event.event_code in EVENT_ALERT_DESCRIPTIONS:
            _create_event_alert(event)
        _check_login_burst(event)

    return created, duplicates


def build_telemetry_stats(now=None):
    now = now or timezone.now()
    hours = max(1, min(168, int(getattr(settings, 'TELEMETRY_GRAPH_HOURS', 24))))
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours - 1)
    events = list(
        HostEvent.objects.filter(event_time__gte=start, event_time__lte=now)
        .values('event_time', 'outcome', 'host')
    )
    app_attempts = list(
        LoginAttempt.objects.filter(created_at__gte=start, created_at__lte=now)
        .values('created_at', 'successful')
    )

    bucket_indexes = np.array(
        [int((event['event_time'] - start).total_seconds() // 3600) for event in events],
        dtype=np.int64,
    )
    outcomes = np.array([event['outcome'] for event in events], dtype=object)
    size = hours
    success = np.bincount(bucket_indexes[outcomes == 'success'], minlength=size)[:size]
    failure = np.bincount(bucket_indexes[outcomes == 'failure'], minlength=size)[:size]
    privilege = np.bincount(bucket_indexes[outcomes == 'privilege'], minlength=size)[:size]
    other = np.bincount(bucket_indexes[outcomes == 'other'], minlength=size)[:size]
    app_bucket_indexes = np.array(
        [int((attempt['created_at'] - start).total_seconds() // 3600) for attempt in app_attempts],
        dtype=np.int64,
    )
    app_outcomes = np.array([attempt['successful'] for attempt in app_attempts], dtype=bool)
    app_success = np.bincount(app_bucket_indexes[app_outcomes], minlength=size)[:size]
    app_failure = np.bincount(app_bucket_indexes[~app_outcomes], minlength=size)[:size]
    combined_success = success + app_success
    combined_failure = failure + app_failure
    total_login_attempts = int(combined_success.sum() + combined_failure.sum())
    total_failures = int(combined_failure.sum())

    hourly_failure_rate = np.divide(
        combined_failure * 100.0,
        combined_success + combined_failure,
        out=np.zeros(size, dtype=float),
        where=(combined_success + combined_failure) > 0,
    )
    host_counts = (
        HostEvent.objects.filter(event_time__gte=start, event_time__lte=now)
        .values('host')
        .annotate(event_count=Count('pk'))
        .order_by('-event_count', 'host')[:10]
    )
    source_counts = HostEvent.objects.filter(
        event_time__gte=start,
        event_time__lte=now,
    ).aggregate(
        firewall_events=Count('pk', filter=Q(source='WindowsFirewall')),
        defender_events=Count('pk', filter=Q(source='WindowsDefender')),
    )

    return {
        'labels': [
            (start + timedelta(hours=index)).strftime('%H:%M')
            for index in range(size)
        ],
        'success': success.astype(int).tolist(),
        'failure': failure.astype(int).tolist(),
        'app_success': app_success.astype(int).tolist(),
        'app_failure': app_failure.astype(int).tolist(),
        'privilege': privilege.astype(int).tolist(),
        'other': other.astype(int).tolist(),
        'failure_rate': np.round(hourly_failure_rate, 1).tolist(),
        'total_events': len(events) + len(app_attempts),
        'total_login_attempts': total_login_attempts,
        'total_failures': total_failures,
        'failure_percentage': round(total_failures * 100 / total_login_attempts, 1)
        if total_login_attempts else 0.0,
        'privilege_events': int(privilege.sum()),
        'firewall_events': source_counts['firewall_events'],
        'defender_events': source_counts['defender_events'],
        'hosts': list(host_counts),
        'window_hours': hours,
    }