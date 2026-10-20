from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from .forms import IncidentEscalationForm
from .models import Alert, Contact


def index(request):
    return render(request, 'theapphtmls/index.html')


def home_view(request):
    return render(request, 'theapphtmls/home.html')


def alerts_view(request):
    alerts = Alert.objects.order_by('-date', '-id')
    return render(request, 'theapphtmls/alerts.html', {'alerts': alerts})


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


def alert_view(request, id):
    alert = get_object_or_404(Alert, id=id)
    return render(request, 'theapphtmls/alert_detail.html', {'alert': alert})
