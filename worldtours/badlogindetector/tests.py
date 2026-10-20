from django.test import TestCase
from django.urls import reverse

from .models import Alert, Contact


class SecurityDashboardTests(TestCase):
    def test_home_links_to_learning_and_security_pages(self):
        response = self.client.get(reverse('home'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'https://attack.mitre.org/')
        self.assertContains(response, reverse('alerts'))
        self.assertContains(response, reverse('escalate_incident'))

    def test_alerts_page_lists_alert_and_escalation_link(self):
        alert = Alert.objects.create(
            machine='test-host',
            threat_description='Repeated failed logins',
            pid=1234,
        )

        response = self.client.get(reverse('alerts'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Repeated failed logins')
        self.assertContains(response, reverse('escalate_alert', args=[alert.id]))

    def test_alert_detail_escapes_alert_content(self):
        alert = Alert.objects.create(
            machine='<script>alert(1)</script>',
            threat_description='Repeated failed logins',
            pid=1234,
        )

        response = self.client.get(reverse('alert_detail', args=[alert.id]))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '&lt;script&gt;alert(1)&lt;/script&gt;', html=True)

    def test_escalation_is_recorded_for_analyst_review(self):
        alert = Alert.objects.create(
            machine='test-host',
            threat_description='Repeated failed logins',
            pid=1234,
        )

        response = self.client.post(
            reverse('escalate_alert', args=[alert.id]),
            {
                'name': 'Security Operator',
                'email': 'operator@example.org',
                'message': 'Please review this suspected brute-force incident.',
            },
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(Contact.objects.count(), 1)
        self.assertContains(response, 'recorded for analyst review')
