import ipaddress

from django import forms

from .models import IncidentResponseRequest


class IncidentEscalationForm(forms.Form):
    name = forms.CharField(max_length=100, label="Your name")
    email = forms.EmailField(label="Your email")
    message = forms.CharField(
        label="Incident details",
        widget=forms.Textarea(attrs={"rows": 6}),
        min_length=10,
        help_text="Include what happened, when it happened, and any response already taken.",
    )


class IncidentResponseActionForm(forms.Form):
    action_type = forms.ChoiceField(
        choices=IncidentResponseRequest.ACTION_CHOICES,
        widget=forms.HiddenInput,
    )
    target_host = forms.ChoiceField(label='Known endpoint')
    value = forms.CharField(required=False)

    def __init__(self, *args, hosts=(), action_type, **kwargs):
        super().__init__(*args, **kwargs)
        if action_type not in dict(IncidentResponseRequest.ACTION_CHOICES):
            raise ValueError(f'Unsupported response action: {action_type}')

        self.action_type = action_type
        self.fields['target_host'].choices = [('', 'Select a known endpoint')] + [
            (host, host) for host in hosts
        ]
        self.fields['action_type'].initial = action_type

        if action_type == IncidentResponseRequest.ACTION_BLOCK_IP:
            self.fields['value'] = forms.GenericIPAddressField(
                label='IP address to block',
                protocol='both',
                required=True,
            )
        elif action_type == IncidentResponseRequest.ACTION_BLOCK_PORT:
            self.fields['value'] = forms.IntegerField(
                label='Port to block',
                min_value=1,
                max_value=65535,
                required=True,
            )
        elif action_type == IncidentResponseRequest.ACTION_TERMINATE_PROCESS:
            self.fields['value'] = forms.CharField(
                label='Process name or PID',
                max_length=255,
                strip=True,
                required=True,
            )
        else:
            del self.fields['value']


class ServerConnectionPlanForm(forms.Form):
    server_ip = forms.GenericIPAddressField(
        label='Preferred server IP address',
        protocol='both',
        unpack_ipv4=True,
        initial='127.0.0.1',
        help_text='127.0.0.1 is reachable only from this computer. Use the server LAN IP for other computers.',
        widget=forms.TextInput(attrs={'placeholder': '127.0.0.1', 'autocomplete': 'off'}),
    )
    web_port = forms.IntegerField(
        label='Preferred web server port',
        min_value=1,
        max_value=65535,
        initial=8000,
        help_text='This is the web service port. PostgreSQL uses its own database port (5432 by default).',
    )
    server_mode = forms.ChoiceField(
        label='Server mode',
        choices=(
            ('development', 'Development server (testing only)'),
            ('wsgi', 'WSGI server (deployment)'),
        ),
        initial='development',
        widget=forms.RadioSelect,
    )
    database_type = forms.ChoiceField(
        label='Database type',
        choices=(
            ('sqlite', 'SQLite'),
            ('postgresql', 'PostgreSQL'),
        ),
        initial='sqlite',
        widget=forms.RadioSelect,
    )

    def clean_server_ip(self):
        value = self.cleaned_data['server_ip']
        address = ipaddress.ip_address(value)
        if address.is_unspecified or address.is_multicast:
            raise forms.ValidationError('Enter a specific server IP address, not a wildcard or multicast address.')
        if address == ipaddress.ip_address('255.255.255.255'):
            raise forms.ValidationError('Enter the server IP address, not the IPv4 broadcast address.')
        return str(address)
