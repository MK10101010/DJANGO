from django.urls import include, path
from .views import index

# Define a list of URL patterns for the asiatoursagency app
urlpatterns = [
    path('', include('asiatoursagency.urls')),
]