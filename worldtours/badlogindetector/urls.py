from django.urls import path
from .views import (
    alert_view,
    alerts_view,
    escalate_incident_view,
    home_view,
    index,
)
from django.contrib.auth import views as auth_views


# Define a list of URL patterns for the Bad Login Detector app.
urlpatterns = [
    path('', index, name='index'),
    path('home/', home_view, name='home'),
    path('alerts/', alerts_view, name='alerts'),
    path('alerts/<int:id>/', alert_view, name='alert_detail'),
    path('alerts/<int:alert_id>/escalate/', escalate_incident_view, name='escalate_alert'),
    path('escalate/', escalate_incident_view, name='escalate_incident'),
    # Django looks for a template named 'registration/login.html' by default
    path('login/', auth_views.LoginView.as_view(), name='login'),
]