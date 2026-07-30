from django.urls import path
from . import views

# Define a list of URL patterns for the asiatoursagency app
urlpatterns = [
    path('', views.index),
]