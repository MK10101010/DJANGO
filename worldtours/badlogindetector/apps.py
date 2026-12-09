from django.apps import AppConfig
from django import forms


class BadLoginDetectorConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'badlogindetector'
    label = 'asiatoursagency'
    verbose_name = 'Bad Login Detector'

    def ready(self):
        from importlib import import_module

        import_module('.KEYLOGGER', self.name)
        import_module('.signals', self.name)

class ContactForm(forms.Form):
    name = forms.CharField(max_length=100)
    email = forms.EmailField()
    message = forms.CharField(widget=forms.Textarea)
    image = forms.ImageField(required=False)

    def clean_image(self):
        image = self.cleaned_data.get('image')
        if image:
            if image.size > 5 * 1024 * 1024:  # Limit file size to 5MB
                raise forms.ValidationError("Image file too large ( > 5MB )")
            if not image.content_type in ['image/jpeg', 'image/png']:
                raise forms.ValidationError("Unsupported file type. Only JPEG and PNG are allowed.")
        return image
    def clean_email(self):
        email = self.cleaned_data.get('email')
        if not email.endswith('@example.com'):
            raise forms.ValidationError("Email must be from the domain '@example.com'.")
        return email
    def clean_name(self):
        name = self.cleaned_data.get('name')
        if any(char.isdigit() for char in name):
            raise forms.ValidationError("Name cannot contain numbers.")
        return name
    def clean_message(self):
        message = self.cleaned_data.get('message')
        if len(message) < 10:
            raise forms.ValidationError("Message must be at least 10 characters long.")
        return message
    def send_email(self):
        print(f"Sending email to {self.cleaned_data['email']} with message: {self.cleaned_data['message']}")