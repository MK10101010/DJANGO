#This is the home page view
from django.shortcuts import render

from worldtours.asiatoursagency.apps import ContactForm

# Create your views here.
def index(request):
    return render(request, 'asiatoursagency/templates/theapphtmls/index.html')
def home_view(request):
    return render(request, 'asiatoursagency/templates/theapphtmls/home.html')
def contact_view(request):
    if request.method == 'POST':
        form = ContactForm(request.POST, request.FILES)
        if form.is_valid():
            form.send_email()
    else:
        form = ContactForm()
    return render(request, 'asiatoursagency/templates/theapphtmls/contact.html', {'form': form})