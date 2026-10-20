from django import forms


class IncidentEscalationForm(forms.Form):
    name = forms.CharField(max_length=100, label="Your name")
    email = forms.EmailField(label="Your email")
    message = forms.CharField(
        label="Incident details",
        widget=forms.Textarea(attrs={"rows": 6}),
        min_length=10,
        help_text="Include what happened, when it happened, and any response already taken.",
    )
