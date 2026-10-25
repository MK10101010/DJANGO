import csv
import logging
from datetime import timedelta

from django.core.cache import cache
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.contrib.admin.views.decorators import staff_member_required
from .forms import IncidentEscalationForm
from .models import Alert, AttackTechnique, Contact
from .sysmon import SysmonImportError, import_recent_sysmon_events
from .tool1threatfeed.threatfeednews import fetch_threat_feed

logger = logging.getLogger(__name__)
ALERT_RESTORE_WINDOW = timedelta(minutes=30)


def _purge_expired_alerts(now=None):
    now = now or timezone.now()
    Alert.objects.filter(
        deleted_at__lte=now - ALERT_RESTORE_WINDOW,
    ).delete()


def index(request):
    return render(request, 'theapphtmls/index.html')


@login_required
def home_view(request):
    featured_techniques = AttackTechnique.objects.order_by('attack_id')[:5]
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

    return render(
        request,
        'theapphtmls/home.html',
        {
            'featured_techniques': featured_techniques,
            'threat_feed': threat_feed,
            'feed_error': feed_error,
        },
    )


@login_required
def alerts_view(request):
    now = timezone.now()
    _purge_expired_alerts(now)
    alerts = Alert.objects.filter(deleted_at__isnull=True).order_by('-date', '-id')
    deleted_alerts = (
        Alert.objects.filter(deleted_at__gt=now - ALERT_RESTORE_WINDOW)
        .order_by('-deleted_at')
        if request.user.is_staff
        else Alert.objects.none()
    )
    return render(
        request,
        'theapphtmls/alerts.html',
        {'alerts': alerts, 'deleted_alerts': deleted_alerts},
    )


def _clear_alerts(request, queryset, label):
    deleted_count = queryset.update(deleted_at=timezone.now())
    messages.success(
        request,
        f"{label}: {deleted_count} alert(s) cleared. Staff can restore them for 30 minutes.",
    )
    return redirect('alerts')


@staff_member_required
@require_POST
def clear_sysmon_alerts(request):
    return _clear_alerts(
        request,
        Alert.objects.filter(source='Sysmon', deleted_at__isnull=True),
        'Clear Sysmon Events',
    )


@staff_member_required
@require_POST
def clear_all_alerts(request):
    return _clear_alerts(
        request,
        Alert.objects.filter(deleted_at__isnull=True),
        'Clear All Event/Threat Logs',
    )


@staff_member_required
@require_POST
def restore_alert(request, alert_id):
    now = timezone.now()
    _purge_expired_alerts(now)
    restored_count = Alert.objects.filter(
        pk=alert_id,
        deleted_at__gt=now - ALERT_RESTORE_WINDOW,
    ).update(deleted_at=None)
    if restored_count:
        messages.success(request, 'The alert has been restored.')
    else:
        messages.error(request, 'This alert can no longer be restored.')
    return redirect('alerts')


@staff_member_required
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
def escalate_incident_view(request, alert_id=None):
    alert = get_object_or_404(Alert, pk=alert_id) if alert_id is not None else None
    initial = {}
    if alert:
        initial['message'] = (
            f"Escalation for alert #{alert.pk}\n"
            f"Host: {alert.machine}\n"
            f"Threat: {alert.threat_description}\n"
            f"Date: {alert.date}\n"
            f"PID: {alert.pid}\n\n"
            "Additional details:\n"
        )

    if request.method == 'POST':
        form = IncidentEscalationForm(request.POST)
        if form.is_valid():
            Contact.objects.create(
                name=form.cleaned_data['name'],
                email=form.cleaned_data['email'],
                message=form.cleaned_data['message'],
            )
            messages.success(request, "Your incident report was recorded for analyst review.")
            return redirect(request.path)
    else:
        form = IncidentEscalationForm(initial=initial)
    return render(
        request,
        'theapphtmls/escalate.html',
        {'form': form, 'alert': alert},
    )


@login_required
def alert_view(request, id):
    alert = get_object_or_404(Alert, id=id, deleted_at__isnull=True)
    return render(request, 'theapphtmls/alert_detail.html', {'alert': alert})
