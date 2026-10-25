from django.urls import path
from .views import (
    alert_view,
    alerts_view,
    clear_all_alerts,
    clear_sysmon_alerts,
    escalate_incident_view,
    home_view,
    index,
    refresh_sysmon_alerts,
    restore_alert,
)
from django.contrib.auth import views as auth_views


# Define a list of URL patterns for the Bad Login Detector app.
urlpatterns = [
    path('', index, name='index'),
    path('home/', home_view, name='home'),
    path(
        'home/refresh-sysmon/',
        refresh_sysmon_alerts,
        {'redirect_view': 'home'},
        name='refresh_sysmon_alerts',
    ),
    path(
        'alerts/refresh-sysmon/',
        refresh_sysmon_alerts,
        {'redirect_view': 'alerts'},
        name='refresh_sysmon_alerts_from_alerts',
    ),
    path('alerts/', alerts_view, name='alerts'),
    path('alerts/clear-sysmon/', clear_sysmon_alerts, name='clear_sysmon_alerts'),
    path('alerts/clear-all/', clear_all_alerts, name='clear_all_alerts'),
    path('alerts/<int:alert_id>/restore/', restore_alert, name='restore_alert'),
    path('alerts/<int:id>/', alert_view, name='alert_detail'),
    path('alerts/<int:alert_id>/escalate/', escalate_incident_view, name='escalate_alert'),
    path('escalate/', escalate_incident_view, name='escalate_incident'),
    # Django looks for a template named 'registration/login.html' by default
    path(
        'login/',
        auth_views.LoginView.as_view(
            template_name='theapphtmls/registration/login.html',
        ),
        name='login',
    ),
    path(
        'logout/',
        auth_views.LogoutView.as_view(next_page='index'),
        name='logout',
    ),
]