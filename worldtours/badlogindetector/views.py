import csv
import hashlib
import hmac
import ipaddress
import json
import logging
import smtplib
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.mail import EmailMessage
from django.db import transaction
from django.db.models.functions import Coalesce
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from .forms import (
    IncidentEscalationForm,
    IncidentResponseActionForm,
    ServerConnectionPlanForm,
)
from .email_utils import is_default_mailer_configured
from .models import (
    Alert,
    AttackTechnique,
    Contact,
    FileIntegrityRecord,
    HostEvent,
    IncidentResponseRequest,
    NetworkFlow,
    SecurityActivity,
    URLhausEntry,
)
from .telemetry import WINDOWS_HOST_SOURCES, build_telemetry_stats, ingest_host_events
from .networkflows import (
    MAX_UPLOAD_BYTES,
    NetworkFlowExportError,
    build_network_flow_stats,
    export_tcp_connection_snapshot,
    ingest_network_flow_csv,
)
from .securitylogs import (
    SecurityLogImportError,
    import_recent_windows_security_events,
    import_recent_windows_source_events,
)
from .sysmon import SysmonImportError, import_recent_sysmon_events
from .tool1threatfeed.threatfeednews import fetch_threat_feed

logger = logging.getLogger(__name__)
ALERT_RESTORE_WINDOW = timedelta(minutes=30)
INCIDENT_HISTORY_WINDOW = timedelta(days=7)
INCIDENT_HISTORY_LIMIT = 100


def _known_incident_hosts():
    hosts = set()
    host_sources = (
        Alert.objects.order_by().values_list('machine', flat=True),
        HostEvent.objects.order_by().values_list('host', flat=True),
        NetworkFlow.objects.order_by().values_list('host', flat=True),
    )
    for source in host_sources:
        hosts.update(host for host in source if host and host.strip())
    return sorted(hosts, key=str.casefold)


def _incident_response_forms(hosts):
    action_descriptions = (
        (IncidentResponseRequest.ACTION_BLOCK_IP, 'Request firewall block for an IP'),
        (IncidentResponseRequest.ACTION_BLOCK_PORT, 'Request firewall block for a port'),
        (IncidentResponseRequest.ACTION_TERMINATE_PROCESS, 'Request process termination'),
        (IncidentResponseRequest.ACTION_RESTART_HOST, 'Request host restart'),
    )
    actions_with_value = {
        IncidentResponseRequest.ACTION_BLOCK_IP,
        IncidentResponseRequest.ACTION_BLOCK_PORT,
        IncidentResponseRequest.ACTION_TERMINATE_PROCESS,
    }
    return [
        {
            'key': action_type,
            'title': title,
            'form': IncidentResponseActionForm(hosts=hosts, action_type=action_type),
            'has_value': action_type in actions_with_value,
        }
        for action_type, title in action_descriptions
    ]


def _response_action_return(request):
    return_url = request.POST.get('return_url', '')
    if return_url and url_has_allowed_host_and_scheme(
        return_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return redirect(return_url)
    return redirect('escalate_incident')


def _purge_expired_alerts(now=None):
    now = now or timezone.now()
    Alert.objects.filter(
        deleted_at__lte=now - ALERT_RESTORE_WINDOW,
    ).delete()


def index(request):
    context = {'new_activity_count': 0, 'new_activity': []}
    if request.user.is_authenticated:
        now = timezone.now()
        last_seen_value = request.session.get('security_activity_last_seen')
        last_seen = parse_datetime(last_seen_value) if last_seen_value else None
        if last_seen is None:
            last_seen = now - INCIDENT_HISTORY_WINDOW
        elif timezone.is_naive(last_seen):
            last_seen = timezone.make_aware(last_seen, timezone.get_current_timezone())

        recent_activity = SecurityActivity.objects.filter(
            occurred_at__gte=last_seen,
            occurred_at__lte=now,
        )
        context.update(
            new_activity_count=recent_activity.count(),
            new_activity=list(recent_activity[:10]),
        )
        request.session['security_activity_last_seen'] = now.isoformat()

    return render(request, 'theapphtmls/index.html', context)


@login_required
def home_view(request):
    featured_techniques = AttackTechnique.objects.filter(
        domain='enterprise',
    ).order_by('-pk')[:10]
    feed_error = False
    try:
        threat_feed = cache.get_or_set(
            'urlhaus_recent_entries',
            fetch_threat_feed,
            timeout=900,
        )
    except (OSError, UnicodeError, ValueError, csv.Error) as error:
        logger.warning("Unable to load the URLhaus feed: %s", error, exc_info=True)
        threat_feed = []
        feed_error = True

    for entry in threat_feed:
        date_added = parse_datetime(entry['dateadded']) if entry['dateadded'] else None
        if date_added is not None and timezone.is_naive(date_added):
            date_added = timezone.make_aware(date_added, timezone.get_current_timezone())
        URLhausEntry.objects.update_or_create(
            urlhaus_id=entry['id'],
            defaults={
                'date_added': date_added,
                'url': entry['url'],
                'url_status': entry['url_status'],
                'threat': entry['threat'],
                'tags': entry['tags'],
            },
        )

    return render(
        request,
        'theapphtmls/home.html',
        {
            'featured_techniques': featured_techniques,
            'urlhaus_entries': URLhausEntry.objects.all()[:10],
            'file_integrity_records': FileIntegrityRecord.objects.filter(user=request.user),
            'feed_error': feed_error,
        },
    )


@login_required
@require_POST
def upload_file_integrity(request):
    uploaded_file = request.FILES.get('file')
    if uploaded_file is None:
        messages.error(request, 'Choose a file to check.')
        return redirect('home')

    digest = hashlib.sha256()
    for chunk in uploaded_file.chunks():
        digest.update(chunk)
    sha256_hash = digest.hexdigest()

    with transaction.atomic():
        record, created = FileIntegrityRecord.objects.select_for_update().get_or_create(
            user=request.user,
            file_name=uploaded_file.name,
            defaults={'sha256_hash': sha256_hash},
        )
        if created:
            messages.success(request, f'{uploaded_file.name} was added with its SHA256 baseline.')
        else:
            changed = record.sha256_hash is not None and record.sha256_hash != sha256_hash
            record.sha256_hash = sha256_hash
            record.file_changed = changed
            record.save(update_fields=('sha256_hash', 'file_changed'))
            if changed:
                messages.warning(
                    request,
                    f'{uploaded_file.name} changed. Its SHA256 baseline has been updated.',
                )
            else:
                messages.success(request, f'{uploaded_file.name} matches its SHA256 baseline.')
    return redirect('home')


@login_required
@require_POST
def clear_file_integrity(request, record_id):
    record = get_object_or_404(FileIntegrityRecord, pk=record_id, user=request.user)
    record.sha256_hash = None
    record.file_changed = False
    record.save(update_fields=('sha256_hash', 'file_changed'))
    messages.success(request, f'The SHA256 baseline for {record.file_name} was cleared.')
    return redirect('home')


@login_required
@require_POST
def delete_file_integrity(request, record_id):
    record = get_object_or_404(FileIntegrityRecord, pk=record_id, user=request.user)
    file_name = record.file_name
    record.delete()
    messages.success(request, f'The file integrity record for {file_name} was deleted.')
    return redirect('home')


@login_required
def alerts_view(request):
    now = timezone.now()
    _purge_expired_alerts(now)
    alerts = (
        Alert.objects.filter(deleted_at__isnull=True)
        .annotate(incident_timestamp=Coalesce('event_time', 'date'))
        .order_by('-incident_timestamp', '-id')
    )
    deleted_alerts = Alert.objects.filter(
        deleted_at__gt=now - ALERT_RESTORE_WINDOW,
    ).order_by('-deleted_at')
    return render(
        request,
        'theapphtmls/alerts.html',
        {'alerts': alerts, 'deleted_alerts': deleted_alerts},
    )


@csrf_exempt
@require_POST
def ingest_host_telemetry(request):
    expected_token = getattr(settings, 'TELEMETRY_INGEST_TOKEN', '')
    authorization = request.headers.get('Authorization', '')
    supplied_token = authorization.removeprefix('Bearer ').strip()
    if not expected_token:
        return JsonResponse({'error': 'Telemetry ingestion is not configured.'}, status=503)
    if not authorization.startswith('Bearer ') or not hmac.compare_digest(supplied_token, expected_token):
        return JsonResponse({'error': 'Invalid bearer token.'}, status=401)
    if len(request.body) > 65536:
        return JsonResponse({'error': 'Request body is too large.'}, status=413)

    try:
        payload = json.loads(request.body)
        created, duplicates = ingest_host_events(payload)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        return JsonResponse({'error': str(error)}, status=400)

    return JsonResponse({'accepted': created, 'duplicates': duplicates}, status=202)


@login_required
def server_configuration(request):
    connection_plan_form = ServerConnectionPlanForm(request.POST or None)
    connection_plan = None
    if request.method == 'POST' and connection_plan_form.is_valid():
        plan = connection_plan_form.cleaned_data
        server_ip = plan['server_ip']
        port = plan['web_port']
        endpoint_host = f'[{server_ip}]' if ':' in server_ip else server_ip
        endpoint = f'{endpoint_host}:{port}'
        if plan['server_mode'] == 'development':
            server_command = f'python manage.py runserver {endpoint}'
            browser_test = f'http://{endpoint}/login/'
            mode_note = 'Development server is for local testing only; do not expose it to the public internet.'
        else:
            server_command = (
                f'waitress-serve --listen={endpoint} '
                'LightweightSIEM.wsgi:application'
            )
            browser_test = ''
            mode_note = (
                'Install and pin a production WSGI server before using this command. '
                'For deployment, put the WSGI service behind HTTPS.'
            )

        if plan['database_type'] == 'postgresql':
            database_host = server_ip
            database_note = (
                f'PostgreSQL host is fixed to {server_ip}, the same IP as the selected server. '
                'Its port is separate from the web port (5432 by default). '
                'This planner does not change the running database; configure PostgreSQL support '
                'and its Django driver before switching from the current backend.'
            )
            database_test_command = (
                f'psql -h {server_ip} -p 5432 -U <db_user> -d <db_name> -c "SELECT 1;"'
            )
        else:
            database_host = ''
            database_note = (
                'SQLite is a local database file on the Django server; it has no database-server IP or port. '
                'Each independent SQLite installation has separate users and records.'
            )
            database_test_command = 'python manage.py migrate'

        connection_plan = {
            'server_ip': server_ip,
            'endpoint': endpoint,
            'server_command': server_command,
            'mode_note': mode_note,
            'browser_test': browser_test,
            'tcp_test_command': (
                f'Test-NetConnection -ComputerName {server_ip} -Port {port}'
            ),
            'tcp_test_instruction': (
                'Run on the server computer; loopback is not reachable from other devices.'
                if ipaddress.ip_address(server_ip).is_loopback
                else 'Run from a second Windows computer on the same network.'
            ),
            'database_type': plan['database_type'],
            'database_host': database_host,
            'database_note': database_note,
            'database_test_command': database_test_command,
        }

    active_database_engine = settings.DATABASES['default']['ENGINE']
    if 'postgresql' in active_database_engine:
        active_database = 'PostgreSQL'
    elif 'sqlite' in active_database_engine:
        active_database = 'SQLite'
    else:
        active_database = active_database_engine

    return render(
        request,
        'theapphtmls/server_configuration.html',
        {
            'connection_plan_form': connection_plan_form,
            'connection_plan': connection_plan,
            'active_database': active_database,
        },
    )


@login_required
def telemetry_dashboard(request):
    return render(
        request,
        'theapphtmls/telemetry.html',
        {
            'telemetry': build_telemetry_stats(),
            'network_flows': build_network_flow_stats(),
        },
    )


@login_required
@require_POST
def ingest_network_flows(request):
    uploaded_file = request.FILES.get('flow_file')
    if uploaded_file is None:
        messages.error(request, 'Choose a CSV file to upload.')
        return redirect('telemetry')
    if uploaded_file.size > MAX_UPLOAD_BYTES:
        messages.error(request, 'The CSV file exceeds the 5 MB upload limit.')
        return redirect('telemetry')

    try:
        contents = uploaded_file.read().decode('utf-8-sig')
        created, duplicates, anomalies = ingest_network_flow_csv(contents)
    except (UnicodeDecodeError, csv.Error, ValueError) as error:
        messages.error(request, f'Network flow import failed: {error}')
    else:
        messages.success(
            request,
            f'Imported {created} flow(s), skipped {duplicates} duplicate(s), '
            f'and detected {anomalies} egress outlier(s).',
        )
    return redirect('telemetry')


@login_required
@require_POST
def export_network_flows(request):
    try:
        output_path = export_tcp_connection_snapshot()
        contents = output_path.read_text(encoding='utf-8-sig')
        created, duplicates, anomalies = ingest_network_flow_csv(contents, allow_empty=True)
    except (NetworkFlowExportError, OSError, UnicodeError, csv.Error, ValueError) as error:
        messages.error(request, f'Network flow export failed: {error}')
    else:
        messages.success(
            request,
            f'Exported and imported {created} current TCP connection(s); '
            f'skipped {duplicates} duplicate(s), detected {anomalies} egress outlier(s). '
            'network_flows.csv was replaced with the latest snapshot.',
        )
        messages.warning(
            request,
            'This TCP connection snapshot reports zero bytes and infers direction from the local port. '
            'It is useful for connection visibility, not traffic-volume anomaly detection.',
        )
    return redirect('telemetry')


@login_required
@require_POST
def clear_network_flows(request):
    deleted_count, _details = NetworkFlow.objects.all().delete()
    messages.success(
        request,
        f'Cleared {deleted_count} network flow record(s). Existing network-flow alerts '
        'and the network_flows.csv export were kept.',
    )
    return redirect('telemetry')


@login_required
@require_POST
def session_activity(request):
    return JsonResponse({'active': True})


def _clear_alerts(request, queryset, label):
    deleted_count = 0
    deleted_at = timezone.now()
    for alert in queryset.iterator():
        alert.deleted_at = deleted_at
        alert.save(update_fields=('deleted_at',))
        deleted_count += 1
    messages.success(
        request,
        f"{label}: {deleted_count} alert(s) cleared. They can be restored for 30 minutes.",
    )
    return redirect('alerts')


@login_required
@require_POST
def clear_sysmon_alerts(request):
    return _clear_alerts(
        request,
        Alert.objects.filter(source='Sysmon', deleted_at__isnull=True),
        'Clear Sysmon Events',
    )


@login_required
@require_POST
def clear_windows_security_alerts(request):
    return _clear_alerts(
        request,
        Alert.objects.filter(source__in=WINDOWS_HOST_SOURCES, deleted_at__isnull=True),
        'Clear Windows Host Security Events',
    )


@login_required
@require_POST
def clear_all_alerts(request):
    return _clear_alerts(
        request,
        Alert.objects.filter(deleted_at__isnull=True),
        'Clear All Event/Threat Logs',
    )


@login_required
@require_POST
def restore_alert(request, alert_id):
    now = timezone.now()
    _purge_expired_alerts(now)
    alert = Alert.objects.filter(
        pk=alert_id,
        deleted_at__gt=now - ALERT_RESTORE_WINDOW,
    ).first()
    if alert:
        alert.deleted_at = None
        alert.save(update_fields=('deleted_at',))
        messages.success(request, 'The alert has been restored.')
    else:
        messages.error(request, 'This alert can no longer be restored.')
    return redirect('alerts')


@login_required
@require_POST
def refresh_sysmon_alerts(request, redirect_view='home'):
    try:
        scanned_count, created_count = import_recent_sysmon_events()
    except SysmonImportError as error:
        messages.error(request, f"Sysmon refresh failed: {error}")
    else:
        messages.success(
            request,
            f"Checked {scanned_count} Sysmon events; added {created_count} new alerts "
            f"and skipped {scanned_count - created_count} duplicates.",
        )
    return redirect(redirect_view)


@login_required
@require_POST
def refresh_windows_security_events(request, redirect_view='home'):
    try:
        scanned_count, created_count = import_recent_windows_security_events()
    except SecurityLogImportError as error:
        messages.error(request, f"Windows Security log refresh failed: {error}")
    else:
        messages.success(
            request,
            f"Checked {scanned_count} Windows Security events; added {created_count} new "
            f"events and skipped {scanned_count - created_count} duplicates.",
        )
    return redirect(redirect_view)


def _refresh_windows_source(request, source, source_label, redirect_view):
    try:
        scanned_count, created_count = import_recent_windows_source_events(source)
    except SecurityLogImportError as error:
        messages.error(request, f"{source_label} refresh failed: {error}")
    else:
        messages.success(
            request,
            f"Checked {scanned_count} {source_label} events; added {created_count} new "
            f"events and skipped {scanned_count - created_count} duplicates.",
        )
    return redirect(redirect_view)


@login_required
@require_POST
def refresh_windows_firewall_events(request, redirect_view='alerts'):
    return _refresh_windows_source(
        request,
        'WindowsFirewall',
        'Windows Firewall',
        redirect_view,
    )


@login_required
@require_POST
def refresh_windows_defender_events(request, redirect_view='alerts'):
    return _refresh_windows_source(
        request,
        'WindowsDefender',
        'Windows Defender',
        redirect_view,
    )


@login_required
def escalate_incident_view(request, alert_id=None):
    alert = get_object_or_404(Alert, pk=alert_id) if alert_id is not None else None
    now = timezone.now()
    recent_activity_query = SecurityActivity.objects.filter(
        occurred_at__gte=now - INCIDENT_HISTORY_WINDOW,
        occurred_at__lte=now,
    )
    recent_activity_count = recent_activity_query.count()
    recent_activity = list(recent_activity_query[:INCIDENT_HISTORY_LIMIT])
    initial = {}
    if alert:
        initial['message'] = (
            f"Escalation for alert #{alert.pk}\n"
            f"Host: {alert.machine}\n"
            f"Threat: {alert.threat_description}\n"
            f"Source: {alert.source or 'Manual'}\n"
            f"Event Tag: {alert.event_id or 'Not available'}\n"
            f"Event details: {alert.event_details or 'Not available'}\n"
            f"Incident timestamp: {alert.event_time or alert.date}\n"
            f"PID: {alert.pid}\n\n"
            "Additional details:\n"
        )

    if request.method == 'POST':
        form = IncidentEscalationForm(request.POST)
        if form.is_valid():
            analyst_email = getattr(settings, 'ANALYST_EMAIL', '')
            if not analyst_email:
                messages.error(request, 'Incident email was not sent: no analyst email is configured.')
            elif not is_default_mailer_configured():
                messages.error(
                    request,
                    'Incident email was not sent: SMTP is not configured. '
                    'Set EMAIL_HOST, EMAIL_HOST_USER, and EMAIL_HOST_PASSWORD in the environment or .env file.',
                )
            else:
                activity_lines = [
                    f"- {item.occurred_at:%Y-%m-%d %H:%M:%S %Z}: {item.summary}"
                    for item in recent_activity
                ]
                if recent_activity_count > len(recent_activity):
                    activity_lines.append(
                        f"- Showing the {len(recent_activity)} most recent of "
                        f"{recent_activity_count} events."
                    )
                activity_summary = '\n'.join(activity_lines) or '- No security activity recorded.'
                incident_message = (
                    f"Submitted by: {form.cleaned_data['name']}\n"
                    f"Contact email: {form.cleaned_data['email']}\n\n"
                    f"Incident details:\n{form.cleaned_data['message']}\n\n"
                    f"Security activity from the last 7 days:\n{activity_summary}"
                )
                try:
                    email = EmailMessage(
                        subject='Incident escalation - Lightweight SIEM',
                        body=incident_message,
                        from_email=settings.DEFAULT_FROM_EMAIL,
                        to=[analyst_email],
                        reply_to=[form.cleaned_data['email']],
                    )
                    sent_count = email.send(fail_silently=False)
                except (OSError, smtplib.SMTPException) as error:
                    logger.exception('Could not send incident escalation email.')
                    messages.error(
                        request,
                        f'Incident email could not be sent. Check SMTP configuration: {error}',
                    )
                else:
                    if sent_count != 1:
                        messages.error(request, 'Incident email was not accepted by the email backend.')
                    else:
                        Contact.objects.create(
                            name=form.cleaned_data['name'],
                            email=form.cleaned_data['email'],
                            message=incident_message,
                        )
                        messages.success(
                            request,
                            f'Your incident report was emailed to the analyst ({analyst_email}) '
                            'and recorded for review.',
                        )
                        return redirect(request.path)
    else:
        form = IncidentEscalationForm(initial=initial)
    known_hosts = _known_incident_hosts()
    return render(
        request,
        'theapphtmls/escalate.html',
        {
            'form': form,
            'alert': alert,
            'recent_activity': recent_activity,
            'recent_activity_count': recent_activity_count,
            'recent_activity_limit': INCIDENT_HISTORY_LIMIT,
            'response_actions': _incident_response_forms(known_hosts) if known_hosts else [],
            'response_requests': IncidentResponseRequest.objects.select_related(
                'requested_by',
                'reviewed_by',
            )[:20],
            'return_url': request.path,
        },
    )


@login_required
@require_POST
def queue_incident_response_action(request):
    action_type = request.POST.get('action_type', '')
    if action_type not in dict(IncidentResponseRequest.ACTION_CHOICES):
        messages.error(request, 'Response request was not queued: unsupported action.')
        return _response_action_return(request)

    form = IncidentResponseActionForm(
        request.POST,
        hosts=_known_incident_hosts(),
        action_type=action_type,
    )
    if not form.is_valid():
        messages.error(request, f'Response request was not queued: {form.errors.as_text()}')
        return _response_action_return(request)

    value = form.cleaned_data.get('value', '')
    with transaction.atomic():
        response_request = IncidentResponseRequest.objects.create(
            action_type=action_type,
            target_host=form.cleaned_data['target_host'],
            value='' if value is None else str(value),
            requested_by=request.user,
        )
        summary = (
            f'{response_request.get_action_type_display()} requested for '
            f'{response_request.target_host}'
        )
        if response_request.value:
            summary += f': {response_request.value}'
        summary += '; awaiting analyst review.'
        SecurityActivity.objects.create(
            activity_type='response_action_requested',
            summary=summary,
            object_id=str(response_request.pk),
        )
    messages.success(
        request,
        f'Response request #{response_request.pk} queued for analyst review. '
        'No command was executed by Django.',
    )
    return _response_action_return(request)


@login_required
@require_POST
def review_incident_response_action(request, request_id):
    decision = request.POST.get('decision')
    if decision not in ('approve', 'reject'):
        messages.error(request, 'Choose whether to approve or reject the request.')
        return _response_action_return(request)

    with transaction.atomic():
        response_request = get_object_or_404(
            IncidentResponseRequest.objects.select_for_update(),
            pk=request_id,
        )
        if response_request.status != IncidentResponseRequest.STATUS_PENDING:
            messages.error(request, 'This response request has already been reviewed.')
        elif response_request.requested_by_id == request.user.pk:
            messages.error(request, 'A different user must review your request.')
        else:
            response_request.status = (
                IncidentResponseRequest.STATUS_APPROVED
                if decision == 'approve'
                else IncidentResponseRequest.STATUS_REJECTED
            )
            response_request.reviewed_by = request.user
            response_request.reviewed_at = timezone.now()
            response_request.save(update_fields=('status', 'reviewed_by', 'reviewed_at'))
            SecurityActivity.objects.create(
                activity_type='response_action_reviewed',
                summary=(
                    f'Response request #{response_request.pk} was '
                    f'{response_request.get_status_display().casefold()} by {request.user.username}. '
                    'Django did not execute the requested action.'
                ),
                object_id=str(response_request.pk),
            )
            messages.success(
                request,
                f'Response request #{response_request.pk} {response_request.get_status_display().casefold()}. '
                'Approved requests still require manual execution.',
            )
    return _response_action_return(request)


@login_required
def alert_view(request, id):
    alert = get_object_or_404(Alert, id=id, deleted_at__isnull=True)
    return render(request, 'theapphtmls/alert_detail.html', {'alert': alert})
