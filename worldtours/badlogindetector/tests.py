from datetime import timedelta
from io import BytesIO, StringIO
import sys
from types import ModuleType
from unittest.mock import Mock, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone
from django.urls import reverse

from .models import Alert, AttackTechnique, Contact
from .sysmon import MAX_EVENTS, _parse_event, import_recent_sysmon_events
from .tool1threatfeed.threatfeednews import fetch_threat_feed


class SecurityDashboardTests(TestCase):
    def login_as_analyst(self):
        user = get_user_model().objects.create_user(
            username='analyst',
            password='test-password',
        )
        self.client.force_login(user)

    def login_as_staff(self):
        user = get_user_model().objects.create_user(
            username='admin',
            password='test-password',
            is_staff=True,
        )
        self.client.force_login(user)

    @patch('badlogindetector.views.fetch_threat_feed', return_value=[])
    def test_home_links_to_learning_and_security_pages(self, fetch_feed):
        self.login_as_analyst()
        cache.delete('urlhaus_recent_entries')
        response = self.client.get(reverse('home'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'https://attack.mitre.org/')
        self.assertContains(response, reverse('alerts'))
        self.assertContains(response, reverse('escalate_incident'))
        self.assertContains(response, 'URLhaus Terms of Use')
        fetch_feed.assert_called_once_with()

    @patch('badlogindetector.views.fetch_threat_feed')
    def test_login_redirects_to_home(self, fetch_feed):
        user = get_user_model().objects.create_user(
            username='analyst',
            password='test-password',
        )

        response = self.client.post(
            reverse('login'),
            {'username': user.username, 'password': 'test-password'},
        )

        self.assertRedirects(response, reverse('home'))

    def test_logout_redirects_to_index_and_clears_session(self):
        user = get_user_model().objects.create_user(
            username='analyst',
            password='test-password',
        )
        self.client.force_login(user)

        response = self.client.post(reverse('logout'))

        self.assertRedirects(response, reverse('index'))
        self.assertNotIn('_auth_user_id', self.client.session)

        response = self.client.get(reverse('home'))

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('home')}",
        )

    def test_siem_pages_require_authentication(self):
        protected_urls = (
            reverse('home'),
            reverse('alerts'),
            reverse('alert_detail', args=[1]),
            reverse('escalate_alert', args=[1]),
            reverse('escalate_incident'),
        )

        for url in protected_urls:
            with self.subTest(url=url):
                response = self.client.get(url)

                self.assertRedirects(
                    response,
                    f"{reverse('login')}?next={url}",
                )

    @patch('badlogindetector.views.import_recent_sysmon_events', return_value=(20, 3))
    def test_staff_can_refresh_sysmon_alerts(self, import_events):
        user = get_user_model().objects.create_user(
            username='admin',
            password='test-password',
            is_staff=True,
        )
        self.client.force_login(user)

        response = self.client.post(reverse('refresh_sysmon_alerts'), follow=True)

        self.assertEqual(response.status_code, 200)
        import_events.assert_called_once_with()
        self.assertContains(response, 'added 3 new alerts and skipped 17 duplicates')

    @patch('badlogindetector.views.import_recent_sysmon_events', return_value=(20, 2))
    def test_alerts_page_staff_refresh_redirects_to_alerts(self, import_events):
        user = get_user_model().objects.create_user(
            username='admin',
            password='test-password',
            is_staff=True,
        )
        self.client.force_login(user)

        response = self.client.post(
            reverse('refresh_sysmon_alerts_from_alerts'),
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.redirect_chain[-1][0], reverse('alerts'))
        import_events.assert_called_once_with()
        self.assertContains(response, 'added 2 new alerts and skipped 18 duplicates')

    def test_non_staff_cannot_refresh_sysmon_alerts(self):
        user = get_user_model().objects.create_user(
            username='analyst',
            password='test-password',
        )
        self.client.force_login(user)

        response = self.client.post(reverse('refresh_sysmon_alerts'))

        self.assertEqual(response.status_code, 302)
        self.assertEqual(Alert.objects.count(), 0)

    @patch('badlogindetector.views.import_recent_sysmon_events', return_value=(20, 0))
    def test_alerts_page_shows_refresh_button_only_to_staff(self, import_events):
        self.login_as_staff()
        response = self.client.get(reverse('alerts'))

        self.assertContains(response, 'Refresh Sysmon logs (20 unique entries)')
        self.assertContains(response, reverse('refresh_sysmon_alerts_from_alerts'))
        self.assertContains(response, 'Clear Sysmon Events')
        self.assertContains(response, 'Clear All Event/Threat Logs')

        self.login_as_analyst()
        response = self.client.get(reverse('alerts'))

        self.assertNotContains(response, 'Refresh Sysmon logs (20 unique entries)')
        self.assertNotContains(response, 'Clear Sysmon Events')
        self.assertNotContains(response, 'Clear All Event/Threat Logs')

    def test_staff_can_clear_sysmon_events_and_restore_them(self):
        sysmon_alert = Alert.objects.create(
            machine='sysmon-host',
            threat_description='sysmon-event',
            pid=1234,
            source='Sysmon',
        )
        manual_alert = Alert.objects.create(
            machine='manual-host',
            threat_description='manual-event',
            pid=4321,
        )
        self.login_as_staff()

        response = self.client.post(reverse('clear_sysmon_alerts'), follow=True)

        self.assertEqual(response.status_code, 200)
        sysmon_alert.refresh_from_db()
        manual_alert.refresh_from_db()
        self.assertIsNotNone(sysmon_alert.deleted_at)
        self.assertIsNone(manual_alert.deleted_at)
        self.assertContains(response, 'Recently cleared alerts')

        response = self.client.post(
            reverse('restore_alert', args=[sysmon_alert.pk]),
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        sysmon_alert.refresh_from_db()
        self.assertIsNone(sysmon_alert.deleted_at)

    def test_staff_can_clear_all_alerts_without_affecting_training_data(self):
        alerts = [
            Alert.objects.create(
                machine=f'host-{index}',
                threat_description=f'threat-{index}',
                pid=index,
                source=source,
            )
            for index, source in enumerate(('Sysmon', 'Manual'), start=1)
        ]
        technique = AttackTechnique.objects.create(
            stix_id='attack-pattern--clear-test',
            attack_id='T1000',
            name='Training technique',
        )
        self.login_as_staff()

        response = self.client.post(reverse('clear_all_alerts'), follow=True)

        self.assertEqual(response.status_code, 200)
        for alert in alerts:
            alert.refresh_from_db()
            self.assertIsNotNone(alert.deleted_at)
        self.assertTrue(AttackTechnique.objects.filter(pk=technique.pk).exists())
        self.assertContains(response, 'Recently cleared alerts')

    def test_non_staff_cannot_clear_alerts(self):
        alert = Alert.objects.create(
            machine='sysmon-host',
            threat_description='sysmon-event',
            pid=1234,
            source='Sysmon',
        )
        self.login_as_analyst()

        response = self.client.post(reverse('clear_all_alerts'))

        self.assertEqual(response.status_code, 302)
        alert.refresh_from_db()
        self.assertIsNone(alert.deleted_at)

    def test_expired_cleared_alerts_are_permanently_purged(self):
        alert = Alert.objects.create(
            machine='old-host',
            threat_description='expired-event',
            pid=1234,
            deleted_at=timezone.now() - timedelta(minutes=31),
        )
        self.login_as_staff()

        response = self.client.get(reverse('alerts'))

        self.assertEqual(response.status_code, 200)
        self.assertFalse(Alert.objects.filter(pk=alert.pk).exists())

    @patch(
        'badlogindetector.sysmon._read_recent_events',
        return_value=[
            {
                'machine': 'test-host',
                'record_id': '42',
                'event_time': None,
                'pid': 1234,
                'threat_description': 'test.exe',
            },
            {
                'machine': 'test-host',
                'record_id': '43',
                'event_time': None,
                'pid': 5678,
                'threat_description': 'example.exe',
            },
        ],
    )
    def test_sysmon_import_skips_duplicate_record_ids(self, read_events):
        scanned, created = import_recent_sysmon_events()
        scanned_again, created_again = import_recent_sysmon_events()

        self.assertEqual((scanned, created), (2, 2))
        self.assertEqual((scanned_again, created_again), (2, 0))
        self.assertEqual(Alert.objects.filter(source='Sysmon').count(), 2)
        self.assertEqual(read_events.call_args_list[0].args, (MAX_EVENTS,))
        self.assertEqual(read_events.call_args_list[1].args, (MAX_EVENTS,))

    def test_sysmon_event_parser_extracts_alert_fields(self):
        event_xml = """
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <EventID>3</EventID>
                <EventRecordID>123</EventRecordID>
                <Computer>workstation-1</Computer>
                <TimeCreated SystemTime="2026-10-21T12:00:00.000Z" />
              </System>
              <EventData>
                <Data Name="ProcessId">4321</Data>
                <Data Name="Image">C:\\Program Files\\Example\\malware.exe</Data>
              </EventData>
            </Event>
        """

        event = _parse_event(event_xml)

        self.assertEqual(event['machine'], 'workstation-1')
        self.assertEqual(event['record_id'], '123')
        self.assertEqual(event['pid'], 4321)
        self.assertEqual(event['threat_description'], 'alware.exe')

    def test_sysmon_query_only_selects_events_with_image_and_caps_at_20(self):
        win32evtlog = ModuleType('win32evtlog')
        win32evtlog.EvtQueryChannelPath = 1
        win32evtlog.EvtQueryReverseDirection = 2
        win32evtlog.EvtRenderEventXml = 3
        win32evtlog.EvtQuery = Mock(return_value='query-handle')
        win32evtlog.EvtNext = Mock(return_value=['event-handle'])
        win32evtlog.EvtRender = Mock(return_value='<event />')
        pywintypes = ModuleType('pywintypes')
        pywintypes.error = OSError
        from .sysmon import _read_recent_events

        with patch.dict(
            sys.modules,
            {'win32evtlog': win32evtlog, 'pywintypes': pywintypes},
        ), patch(
            'badlogindetector.sysmon._parse_event',
            return_value={'record_id': '1'},
        ):
            events = _read_recent_events(MAX_EVENTS)

        self.assertEqual(events, [{'record_id': '1'}])
        self.assertEqual(
            win32evtlog.EvtQuery.call_args.args[2],
            "*[EventData[Data[@Name='Image']]]",
        )
        self.assertEqual(win32evtlog.EvtNext.call_args.args[1], 20)

    @patch('badlogindetector.management.commands.import_sysmon_alerts.import_recent_sysmon_events')
    def test_sysmon_management_command_reports_duplicates(self, import_events):
        import_events.return_value = (20, 3)
        output = StringIO()

        call_command('import_sysmon_alerts', stdout=output)

        self.assertIn('added 3 new alerts and skipped 17 duplicates', output.getvalue())

    @patch('badlogindetector.views.fetch_threat_feed')
    def test_home_displays_feed_indicators_as_non_clickable_text(self, fetch_feed):
        self.login_as_analyst()
        cache.delete('urlhaus_recent_entries')
        fetch_feed.return_value = [
            {
                'id': str(index),
                'dateadded': '2026-10-21 12:00:00',
                'url': f'http://indicator-{index}.invalid/payload',
                'url_status': 'online',
                'threat': 'malware_download',
                'tags': 'training',
            }
            for index in range(1, 21)
        ]

        response = self.client.get(reverse('home'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['threat_feed']), 20)
        self.assertContains(response, 'http://indicator-1.invalid/payload')
        self.assertNotContains(response, 'href="http://indicator-1.invalid/payload"')

    @patch('badlogindetector.tool1threatfeed.threatfeednews.urllib.request.urlopen')
    def test_urlhaus_feed_returns_at_most_20_parsed_entries(self, urlopen):
        csv_rows = [
            '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter',
        ]
        csv_rows.extend(
            f'"{index}","2026-10-21 12:00:00","http://indicator-{index}.invalid/payload",'
            '"online","2026-10-21 12:00:00","malware_download","test",'
            f'"https://urlhaus.abuse.ch/url/{index}/","test-reporter"'
            for index in range(1, 22)
        )
        urlopen.return_value = BytesIO('\n'.join(csv_rows).encode())

        entries = fetch_threat_feed()

        self.assertEqual(len(entries), 20)
        self.assertEqual(entries[0]['id'], '1')
        self.assertEqual(entries[0]['url'], 'http://indicator-1.invalid/payload')
        self.assertEqual(entries[-1]['id'], '20')

    def test_alerts_page_lists_alert_and_escalation_link(self):
        self.login_as_analyst()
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
        self.login_as_analyst()
        alert = Alert.objects.create(
            machine='<script>alert(1)</script>',
            threat_description='Repeated failed logins',
            pid=1234,
        )

        response = self.client.get(reverse('alert_detail', args=[alert.id]))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '&lt;script&gt;alert(1)&lt;/script&gt;', html=True)

    def test_escalation_is_recorded_for_analyst_review(self):
        self.login_as_analyst()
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
