from datetime import datetime, timedelta, timezone as datetime_timezone
import hashlib
from io import BytesIO, StringIO
import json
import sys
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import ModuleType
from unittest.mock import Mock, call, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core import mail
from django.core.management import call_command
from django.core.management.base import CommandError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone
from django.urls import reverse

from .models import (
    Alert,
    AttackTechnique,
    Contact,
    FileIntegrityRecord,
    HostEvent,
    IncidentResponseRequest,
    LoginAttempt,
    NetworkFlow,
    SecurityActivity,
    URLhausEntry,
)
from .securitylogs import (
    MAX_EVENTS as SECURITY_MAX_EVENTS,
    _parse_event as parse_security_event,
    _read_recent_events as read_security_events,
    import_recent_windows_security_events,
    import_recent_windows_source_events,
)
from .startup_alerts import collect_and_email_startup_alerts
from .sysmon import MAX_EVENTS, _parse_event, import_recent_sysmon_events
from .telemetry import WINDOWS_HOST_SOURCES, build_telemetry_stats
from .networkflows import ingest_network_flow_csv
from .tool1threatfeed.threatfeednews import fetch_threat_feed


class SecurityDashboardTests(TestCase):
    def test_bootstrap_admin_creates_unique_password_once_and_preserves_account(self):
        output = StringIO()

        call_command('bootstrap_admin', stdout=output)

        admin = get_user_model().objects.get(username='admin')
        password_line = next(
            line for line in output.getvalue().splitlines()
            if line.startswith('One-time password: ')
        )
        generated_password = password_line.removeprefix('One-time password: ')
        self.assertTrue(admin.is_superuser)
        self.assertTrue(admin.is_staff)
        self.assertTrue(admin.check_password(generated_password))
        self.assertIn('/admin/password_change/', output.getvalue())

        repeat_output = StringIO()
        call_command('bootstrap_admin', stdout=repeat_output)

        admin.refresh_from_db()
        self.assertNotIn('One-time password:', repeat_output.getvalue())
        self.assertTrue(admin.check_password(generated_password))

    def test_bootstrap_admin_does_not_promote_existing_regular_user(self):
        get_user_model().objects.create_user(username='admin', password='existing-password')

        with self.assertRaises(CommandError):
            call_command('bootstrap_admin', stdout=StringIO())

        self.assertFalse(get_user_model().objects.get(username='admin').is_superuser)

    @override_settings(
        ANALYST_EMAIL='analyst@example.org',
        MAILERS={
            'default': {
                'BACKEND': 'django.core.mail.backends.locmem.EmailBackend',
            },
        },
    )
    @patch('badlogindetector.startup_alerts.import_recent_windows_security_events')
    @patch('badlogindetector.startup_alerts.import_recent_sysmon_events')
    def test_startup_alert_collection_emails_only_unsent_red_alerts(
        self,
        import_sysmon,
        import_windows,
    ):
        import_sysmon.return_value = (20, 1)
        import_windows.return_value = (10, 1)
        high_priority = Alert.objects.create(
            machine='workstation-21',
            threat_description='Failed logon',
            pid=123,
            event_id='4625',
        )
        Alert.objects.create(
            machine='workstation-22',
            threat_description='Ordinary process event',
            pid=456,
            event_id='4688',
        )

        first_result = collect_and_email_startup_alerts()
        second_result = collect_and_email_startup_alerts()

        self.assertEqual(first_result, ([('Sysmon', (20, 1)), ('Windows host security', (10, 1))], 1, []))
        self.assertEqual(second_result[1:], (0, []))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ['analyst@example.org'])
        self.assertIn('Failed logon', mail.outbox[0].body)
        self.assertEqual(len(mail.outbox[0].alternatives), 1)
        self.assertIn('#fee2e2', mail.outbox[0].alternatives[0][0])
        high_priority.refresh_from_db()
        self.assertIsNotNone(high_priority.analyst_email_sent_at)

    @override_settings(SESSION_IDLE_TIMEOUT_SECONDS=60)
    def test_idle_authenticated_session_is_logged_out(self):
        self.login_as_analyst()
        session = self.client.session
        session['_last_activity'] = int(timezone.now().timestamp()) - 61
        session.save()

        response = self.client.get(reverse('telemetry'))

        self.assertRedirects(response, f"{reverse('login')}?next={reverse('telemetry')}")
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_authenticated_activity_endpoint_refreshes_session_activity(self):
        self.login_as_analyst()

        response = self.client.post(reverse('session_activity'))

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()['active'])
        self.assertIn('_last_activity', self.client.session)

    def test_login_page_explains_idle_logout(self):
        response = self.client.get(f"{reverse('login')}?idle=1")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'You were logged out after 30 minutes without activity.')

    @override_settings(
        TELEMETRY_INGEST_TOKEN='test-ingest-token',
        REMOTE_BRUTE_FORCE_MIN_ATTEMPTS=3,
        REMOTE_BRUTE_FORCE_FAILURE_PERCENT=60,
    )
    def test_windows_telemetry_ingestion_detects_login_burst(self):
        event_time = timezone.now().isoformat()
        events = [
            {
                'host': 'workstation-17',
                'source': 'WindowsSecurity',
            'source_event_id': f'event-{index}',
                'event_id': event_id,
                'timestamp': event_time,
                'account': 'analyst',
                'source_ip': '192.0.2.25',
                'logon_type': 10,
            }
            for index, event_id in enumerate(('4625', '4625', '4624'))
        ]

        response = self.client.post(
            reverse('ingest_host_telemetry'),
            data=json.dumps({'events': events}),
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer test-ingest-token',
        )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), {'accepted': 3, 'duplicates': 0})
        self.assertEqual(HostEvent.objects.count(), 3)
        alert = Alert.objects.get(
            source='WindowsSecurity',
            threat_description='Repeated Windows login failures',
        )
        self.assertEqual(alert.machine, 'workstation-17')
        self.assertEqual(alert.threat_description, 'Repeated Windows login failures')
        self.assertTrue(alert.is_attack_detection)

    @override_settings(TELEMETRY_INGEST_TOKEN='test-ingest-token')
    def test_windows_telemetry_rejects_missing_token_and_duplicate_events(self):
        event = {
            'host': 'workstation-18',
            'source': 'WindowsSecurity',
            'source_event_id': '4625-unique-id',
            'event_id': '4625',
            'timestamp': timezone.now().isoformat(),
            'source_ip': '192.0.2.26',
        }
        url = reverse('ingest_host_telemetry')
        body = json.dumps({'events': [event]})

        denied = self.client.post(url, data=body, content_type='application/json')
        accepted = self.client.post(
            url,
            data=body,
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer test-ingest-token',
        )
        duplicate = self.client.post(
            url,
            data=body,
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer test-ingest-token',
        )

        self.assertEqual(denied.status_code, 401)
        self.assertEqual(accepted.json(), {'accepted': 1, 'duplicates': 0})
        self.assertEqual(duplicate.json(), {'accepted': 0, 'duplicates': 1})
        self.assertEqual(HostEvent.objects.count(), 1)

    @override_settings(TELEMETRY_INGEST_TOKEN='test-ingest-token')
    def test_invalid_event_rejects_the_whole_telemetry_batch(self):
        timestamp = timezone.now().isoformat()
        events = [
            {
                'host': 'workstation-19',
                'source': 'WindowsSecurity',
                'source_event_id': 'valid-event',
                'event_id': '4625',
                'timestamp': timestamp,
                'source_ip': '192.0.2.27',
            },
            {
                'host': 'workstation-19',
                'source': 'WindowsSecurity',
                'source_event_id': 'invalid-event',
                'event_id': '9999',
                'timestamp': timestamp,
            },
        ]

        response = self.client.post(
            reverse('ingest_host_telemetry'),
            data=json.dumps({'events': events}),
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer test-ingest-token',
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(HostEvent.objects.count(), 0)

    @override_settings(TELEMETRY_INGEST_TOKEN='test-ingest-token')
    def test_recommended_windows_events_create_viewable_alerts(self):
        timestamp = timezone.now().isoformat()
        events = [
            {
                'host': 'workstation-20',
                'source': source,
                'source_event_id': f'{source}-{event_id}',
                'event_id': event_id,
                'timestamp': timestamp,
                'account': 'analyst',
            }
            for source, event_id in (
                ('WindowsSecurity', '4625'),
                ('WindowsSecurity', '4740'),
                ('WindowsSecurity', '4719'),
                ('WindowsSecurity', '1102'),
                ('WindowsSecurity', '4698'),
                ('WindowsSystem', '7045'),
                ('WindowsPowerShell', '4104'),
                ('WindowsDefender', '1116'),
                ('WindowsDefender', '5007'),
            )
        ]

        response = self.client.post(
            reverse('ingest_host_telemetry'),
            data=json.dumps({'events': events}),
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer test-ingest-token',
        )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), {'accepted': len(events), 'duplicates': 0})
        failed_logon_alert = Alert.objects.get(
            source='WindowsSecurity',
            threat_description='Windows failed logon; review the account and source',
        )
        self.assertEqual(failed_logon_alert.event_id, '4625')
        self.login_as_analyst()
        alert_response = self.client.get(reverse('alerts'))
        self.assertContains(alert_response, 'Windows failed logon')
        self.assertContains(alert_response, 'Windows account locked out')
        self.assertContains(alert_response, 'Windows audit policy changed')
        self.assertContains(alert_response, 'Windows Security audit log cleared')
        self.assertContains(alert_response, 'Windows scheduled task created')
        self.assertContains(alert_response, 'Windows service installed')
        self.assertContains(alert_response, 'PowerShell script block logged')
        self.assertContains(alert_response, 'Microsoft Defender detected a threat')
        self.assertContains(alert_response, 'Microsoft Defender configuration changed')

    @override_settings(
        TELEMETRY_INGEST_TOKEN='test-ingest-token',
        REMOTE_BRUTE_FORCE_MIN_ATTEMPTS=2,
        REMOTE_BRUTE_FORCE_FAILURE_PERCENT=80,
    )
    def test_ssh_failures_and_sudo_activity_create_alerts(self):
        timestamp = timezone.now().isoformat()
        events = [
            {
                'host': 'linux-host-1',
                'source': 'OpenSSH',
                'source_event_id': f'ssh-{index}',
                'event_id': 'ssh_failure',
                'timestamp': timestamp,
                'account': 'deploy',
                'source_ip': '192.0.2.40',
            }
            for index in range(2)
        ]
        events.append({
            'host': 'linux-host-1',
            'source': 'LinuxAuth',
            'source_event_id': 'sudo-1',
            'event_id': 'sudo',
            'timestamp': timestamp,
            'account': 'deploy',
        })

        response = self.client.post(
            reverse('ingest_host_telemetry'),
            data=json.dumps({'events': events}),
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer test-ingest-token',
        )

        self.assertEqual(response.status_code, 202)
        self.assertTrue(Alert.objects.filter(source='OpenSSH').exists())
        self.assertTrue(Alert.objects.filter(source='LinuxAuth').exists())

    @override_settings(
        TELEMETRY_INGEST_TOKEN='test-ingest-token',
        REMOTE_BRUTE_FORCE_MIN_ATTEMPTS=3,
        REMOTE_BRUTE_FORCE_FAILURE_PERCENT=80,
    )
    def test_simulated_brute_force_ssh_and_privilege_events_are_highlighted(self):
        timestamp = timezone.now().isoformat()
        token = ''.join(('test', '-ingest-token'))
        events = []
        for index in range(3):
            events.append({
                'host': 'windows-test-host',
                'source': 'WindowsSecurity',
                'source_event_id': f'windows-failed-login-{index}',
                'event_id': '4625',
                'timestamp': timestamp,
                'account': 'test-user',
                'source_ip': '192.0.2.90',
            })
            events.append({
                'host': 'linux-test-host',
                'source': 'OpenSSH',
                'source_event_id': f'ssh-failed-login-{index}',
                'event_id': 'ssh_failure',
                'timestamp': timestamp,
                'account': 'test-user',
                'source_ip': '192.0.2.91',
            })
        events.append({
            'host': 'linux-test-host',
            'source': 'LinuxAuth',
            'source_event_id': 'sudo-privilege-event',
            'event_id': 'sudo',
            'timestamp': timestamp,
            'account': 'test-user',
            'details': 'command=systemctl status',
        })

        response = self.client.post(
            reverse('ingest_host_telemetry'),
            data=json.dumps({'events': events}),
            content_type='application/json',
            HTTP_AUTHORIZATION=f'Bearer {token}',
        )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), {'accepted': 7, 'duplicates': 0})
        self.assertTrue(Alert.objects.filter(
            source='WindowsSecurity',
            threat_description='Repeated Windows login failures',
        ).exists())
        self.assertTrue(Alert.objects.filter(
            source='OpenSSH',
            threat_description='Repeated SSH login failures',
        ).exists())
        privilege_alert = Alert.objects.get(source='LinuxAuth', event_id='sudo')
        self.assertIn('systemctl status', privilege_alert.event_details)

        self.login_as_analyst()
        alerts_response = self.client.get(reverse('alerts'))
        self.assertContains(alerts_response, 'Repeated Windows login failures')
        self.assertContains(alerts_response, 'Repeated SSH login failures')
        self.assertContains(alerts_response, 'Linux sudo activity')
        self.assertEqual(alerts_response.content.count(b'class="alert-threat-row"'), 6)
        self.assertContains(alerts_response, 'Useful logs for attack detection')

    def test_telemetry_dashboard_requires_login_and_displays_numpy_series(self):
        self.assertEqual(self.client.get(reverse('telemetry')).status_code, 302)
        self.login_as_analyst()
        response = self.client.get(reverse('telemetry'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '/static/css/bootstrap.min.css')
        self.assertContains(response, '/static/css/tooplate.css')
        self.assertContains(response, 'dashboard-page')
        self.assertContains(response, 'Hourly activity')
        self.assertContains(response, 'Other monitored host events')
        self.assertContains(response, 'telemetry.other')
        self.assertContains(response, 'Windows Firewall events')
        self.assertContains(response, 'Windows Defender events')
        self.assertContains(response, 'No Windows telemetry has been received yet.')
        self.assertContains(response, 'Export current TCP connections')
        self.assertContains(response, 'Clear network flow records')
        self.assertNotContains(response, 'Server and database setup')

    def test_server_configuration_page_requires_login(self):
        response = self.client.get(reverse('server_configuration'))

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('server_configuration')}",
        )

    def test_connection_planner_recommends_development_and_local_sqlite_steps(self):
        self.login_as_analyst()

        response = self.client.post(
            reverse('server_configuration'),
            {
                'server_ip': '127.0.0.1',
                'web_port': '8000',
                'server_mode': 'development',
                'database_type': 'sqlite',
            },
        )

        self.assertEqual(response.status_code, 200)
        plan = response.context['connection_plan']
        self.assertEqual(plan['endpoint'], '127.0.0.1:8000')
        self.assertEqual(plan['server_command'], 'python manage.py runserver 127.0.0.1:8000')
        self.assertEqual(plan['database_host'], '')
        self.assertIn('loopback is not reachable', plan['tcp_test_instruction'])
        self.assertContains(response, 'Test-NetConnection -ComputerName 127.0.0.1 -Port 8000')
        self.assertContains(response, 'SQLite is a local database file')

    def test_connection_planner_uses_server_ip_for_postgresql_and_supports_wsgi(self):
        self.login_as_analyst()

        response = self.client.post(
            reverse('server_configuration'),
            {
                'server_ip': '192.168.1.20',
                'web_port': '8443',
                'server_mode': 'wsgi',
                'database_type': 'postgresql',
            },
        )

        self.assertEqual(response.status_code, 200)
        plan = response.context['connection_plan']
        self.assertEqual(plan['database_host'], plan['server_ip'])
        self.assertEqual(plan['database_host'], '192.168.1.20')
        self.assertEqual(
            plan['server_command'],
            'waitress-serve --listen=192.168.1.20:8443 LightweightSIEM.wsgi:application',
        )
        self.assertIn('-p 5432', plan['database_test_command'])
        self.assertContains(response, 'PostgreSQL host is fixed to 192.168.1.20')
        self.assertContains(response, 'does not change the running database')

    def test_connection_planner_rejects_invalid_ip_and_port(self):
        self.login_as_analyst()

        response = self.client.post(
            reverse('server_configuration'),
            {
                'server_ip': '0.0.0.0',
                'web_port': '70000',
                'server_mode': 'development',
                'database_type': 'sqlite',
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.context['connection_plan'])
        self.assertContains(response, 'Enter a specific server IP address')
        self.assertContains(response, 'Ensure this value is less than or equal to 65535')

    def test_telemetry_dashboard_lists_recent_flows_that_are_not_anomalies(self):
        NetworkFlow.objects.create(
            host='recent-flow-host',
            flow_id='recent-flow-1',
            source_ip='10.0.0.5',
            destination_ip='8.8.8.8',
            bytes_transferred=0,
            event_time=timezone.now(),
            direction='egress',
            action='ACCEPT',
            is_egress=True,
            is_public_destination=True,
        )
        self.login_as_analyst()

        response = self.client.get(reverse('telemetry'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Recent network flows')
        self.assertContains(response, 'recent-flow-host')
        self.assertContains(response, '8.8.8.8')
        self.assertContains(response, '<td>0</td>', html=True)
        self.assertContains(response, 'No egress outliers found in this time window.')
        self.assertEqual(response.context['network_flows']['total_flows'], 1)

    @patch(
        'badlogindetector.networkflows.shutil.which',
        return_value='powershell.exe',
    )
    @patch('badlogindetector.networkflows.subprocess.run')
    def test_regular_user_export_replaces_csv_and_imports_new_tcp_connections(
        self,
        run_powershell,
        _which_powershell,
    ):
        self.login_as_analyst()
        timestamp = timezone.now().isoformat()
        csv_contents = (
            'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id\n'
            f'exported-host,{timestamp},10.0.0.5,8.8.8.8,0,egress,ACCEPT,exported-flow\n'
        )

        with TemporaryDirectory() as directory:
            output_path = Path(directory) / 'network_flows.csv'
            output_path.write_text('old snapshot', encoding='utf-8')
            snapshots = iter((
                csv_contents,
                'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id\n',
            ))

            def export_csv(command, **_kwargs):
                self.assertIn('-OutputPath', command)
                self.assertEqual(command[command.index('-OutputPath') + 1], str(output_path))
                output_path.write_text(next(snapshots), encoding='utf-8')
                return subprocess.CompletedProcess(command, 0, stdout='', stderr='')

            run_powershell.side_effect = export_csv
            with override_settings(BASE_DIR=Path(directory)):
                response = self.client.post(reverse('export_network_flows'), follow=True)
                empty_response = self.client.post(reverse('export_network_flows'), follow=True)

            self.assertContains(response, 'Exported and imported 1 current TCP connection(s)')
            self.assertContains(response, 'network_flows.csv was replaced')
            self.assertContains(response, 'reports zero bytes')
            self.assertContains(empty_response, 'Exported and imported 0 current TCP connection(s)')
            self.assertEqual(
                output_path.read_text(encoding='utf-8'),
                'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id\n',
            )
            self.assertTrue(NetworkFlow.objects.filter(flow_id='exported-flow').exists())
            self.assertEqual(run_powershell.call_count, 2)

    @patch('badlogindetector.networkflows.subprocess.run')
    def test_tcp_connection_export_button_is_available_to_regular_users(self, run_powershell):
        self.login_as_analyst()

        response = self.client.get(reverse('telemetry'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Export current TCP connections')
        run_powershell.assert_not_called()

    def test_network_flow_table_prunes_oldest_received_rows_at_size_limit(self):
        timestamp = timezone.now()
        csv_contents = 'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id\n'
        csv_contents += ''.join(
            f'bounded-host,{(timestamp + timedelta(seconds=index)).isoformat()},'
            f'10.0.0.5,8.8.8.8,{index},egress,ACCEPT,flow-{index}\n'
            for index in range(3)
        )

        with (
            patch('badlogindetector.networkflows.MAX_NETWORK_FLOW_TABLE_BYTES', 10),
            patch('badlogindetector.networkflows._network_flow_storage_size_bytes', return_value=6),
        ):
            result = ingest_network_flow_csv(csv_contents)

        self.assertEqual(result, (3, 0, 0))
        self.assertEqual(NetworkFlow.objects.count(), 1)
        self.assertTrue(NetworkFlow.objects.filter(flow_id='flow-2').exists())
        self.assertFalse(NetworkFlow.objects.filter(flow_id='flow-0').exists())
        self.assertFalse(NetworkFlow.objects.filter(flow_id='flow-1').exists())

    def test_staff_can_clear_network_flow_rows_without_deleting_alerts_or_csv(self):
        NetworkFlow.objects.create(
            host='clear-flow-host',
            flow_id='flow-to-clear',
            source_ip='10.0.0.5',
            destination_ip='8.8.8.8',
            bytes_transferred=123,
            event_time=timezone.now(),
            direction='egress',
            action='ACCEPT',
            is_egress=True,
            is_public_destination=True,
        )
        alert = Alert.objects.create(
            machine='clear-flow-host',
            threat_description='Anomalous data egress flow',
            pid=0,
            source='NetworkFlow',
            source_event_id='egress-outlier:flow-to-clear',
        )
        self.login_as_staff()

        response = self.client.post(reverse('clear_network_flows'), follow=True)

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Cleared 1 network flow record(s)')
        self.assertContains(response, 'Existing network-flow alerts')
        self.assertEqual(NetworkFlow.objects.count(), 0)
        self.assertTrue(Alert.objects.filter(pk=alert.pk).exists())
        self.assertContains(response, 'Clear network flow records')

    def test_nonstaff_can_clear_network_flow_rows(self):
        NetworkFlow.objects.create(
            host='protected-flow-host',
            flow_id='protected-flow',
            source_ip='10.0.0.5',
            destination_ip='8.8.8.8',
            bytes_transferred=123,
            event_time=timezone.now(),
            direction='egress',
            action='ACCEPT',
            is_egress=True,
            is_public_destination=True,
        )
        self.login_as_analyst()

        response = self.client.post(reverse('clear_network_flows'), follow=True)

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Cleared 1 network flow record(s)')
        self.assertEqual(NetworkFlow.objects.count(), 0)

    def test_index_reports_security_activity_since_authenticated_user_last_visit(self):
        self.login_as_analyst()
        initial = self.client.get(reverse('index'))
        self.assertContains(initial, 'No new security activity since your last visit.')

        alert = Alert.objects.create(
            machine='history-host',
            threat_description='New suspicious activity',
            pid=0,
        )
        updated = self.client.get(reverse('index'))
        self.assertContains(updated, '1 change(s) since your last visit.')
        self.assertContains(updated, 'New suspicious activity')
        self.assertContains(updated, reverse('escalate_incident'))

        revisited = self.client.get(reverse('index'))
        self.assertContains(revisited, 'No new security activity since your last visit.')
        self.assertTrue(
            SecurityActivity.objects.filter(
                activity_type='alert_created',
                object_id=str(alert.pk),
            ).exists()
        )

    def test_index_does_not_expose_security_activity_to_anonymous_visitors(self):
        Alert.objects.create(
            machine='private-history-host',
            threat_description='Private security event',
            pid=0,
        )

        response = self.client.get(reverse('index'))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, 'Private security event')
        self.assertNotContains(response, 'new security activity')

    def test_escalation_history_is_limited_to_the_last_seven_days(self):
        self.login_as_analyst()
        SecurityActivity.objects.create(
            activity_type='alert_created',
            summary='Recent suspicious event',
            occurred_at=timezone.now() - timedelta(days=6),
        )
        SecurityActivity.objects.create(
            activity_type='alert_created',
            summary='Expired suspicious event',
            occurred_at=timezone.now() - timedelta(days=8),
        )

        response = self.client.get(reverse('escalate_incident'))

        self.assertContains(response, 'Recent suspicious event')
        self.assertNotContains(response, 'Expired suspicious event')

    def test_security_activity_tracks_host_flows_and_login_records(self):
        now = timezone.now()
        HostEvent.objects.create(
            host='audit-host',
            source='WindowsSecurity',
            source_event_id='audit-event-1',
            event_code='4625',
            event_time=now,
            source_ip='192.0.2.15',
            outcome='failure',
        )
        NetworkFlow.objects.create(
            host='audit-host',
            flow_id='audit-flow-1',
            source_ip='10.0.0.1',
            destination_ip='8.8.8.8',
            bytes_transferred=4096,
            event_time=now,
            direction='egress',
            action='ACCEPT',
            is_egress=True,
            is_public_destination=True,
            is_anomalous=True,
        )
        LoginAttempt.objects.create(source_ip='192.0.2.15', successful=False)

        self.assertTrue(SecurityActivity.objects.filter(activity_type='host_event').exists())
        self.assertTrue(SecurityActivity.objects.filter(activity_type='network_flow').exists())
        self.assertTrue(SecurityActivity.objects.filter(activity_type='login_attempt').exists())

    def test_network_flow_csv_upload_flags_public_egress_outliers(self):
        self.login_as_analyst()
        now = timezone.now()
        rows = [
            'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id',
        ]
        for index, byte_count in enumerate((90, 100, 105, 110, 95)):
            timestamp = (now - timedelta(minutes=10 - index)).isoformat()
            rows.append(
                f'workstation-flow,{timestamp},10.0.0.5,8.8.8.8,{byte_count},egress,ACCEPT,baseline-{index}'
            )
        rows.append(
            f'workstation-flow,{now.isoformat()},10.0.0.5,8.8.8.8,10000,egress,ACCEPT,large-flow'
        )
        upload = SimpleUploadedFile(
            'flows.csv',
            '\n'.join(rows).encode('utf-8'),
            content_type='text/csv',
        )

        response = self.client.post(
            reverse('ingest_network_flows'),
            {'flow_file': upload},
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(NetworkFlow.objects.count(), 6)
        anomaly = NetworkFlow.objects.get(flow_id='large-flow')
        self.assertTrue(anomaly.is_anomalous)
        self.assertEqual(
            Alert.objects.filter(source='NetworkFlow', machine='workstation-flow').count(),
            1,
        )
        self.assertContains(response, 'detected 1 egress outlier(s)')
        self.assertContains(response, 'Recent anomalous egress flows')
        self.assertContains(response, '8.8.8.8')

    def test_network_flow_upload_is_idempotent_and_rejects_invalid_batches(self):
        self.login_as_analyst()
        upload_contents = (
            'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id\n'
            f'workstation-flow,{timezone.now().isoformat()},10.0.0.5,8.8.8.8,300,egress,ACCEPT,unique-flow\n'
        )
        url = reverse('ingest_network_flows')
        first = self.client.post(
            url,
            {'flow_file': SimpleUploadedFile('flows.csv', upload_contents.encode('utf-8'))},
            follow=True,
        )
        duplicate = self.client.post(
            url,
            {'flow_file': SimpleUploadedFile('flows.csv', upload_contents.encode('utf-8'))},
            follow=True,
        )
        invalid = self.client.post(
            url,
            {
                'flow_file': SimpleUploadedFile(
                    'invalid.csv',
                    (
                        'host,timestamp,source_ip,destination_ip,bytes,direction,action,flow_id\n'
                        f'workstation-flow,{timezone.now().isoformat()},10.0.0.5,8.8.8.8,400,egress,ACCEPT,second-flow\n'
                        f'workstation-flow,{timezone.now().isoformat()},invalid-ip,8.8.8.8,500,egress,ACCEPT,bad-flow\n'
                    ).encode('utf-8'),
                ),
            },
            follow=True,
        )

        self.assertContains(first, 'Imported 1 flow(s)')
        self.assertContains(duplicate, 'skipped 1 duplicate(s)')
        self.assertContains(invalid, 'source_ip and destination_ip must be valid IP addresses')
        self.assertEqual(NetworkFlow.objects.count(), 1)

    def test_network_flow_upload_requires_login_and_enforces_file_size(self):
        upload = SimpleUploadedFile(
            'large.csv',
            b'x' * (5 * 1024 * 1024 + 1),
        )
        response = self.client.post(reverse('ingest_network_flows'), {'flow_file': upload})

        self.assertEqual(response.status_code, 302)
        self.login_as_analyst()
        upload = SimpleUploadedFile(
            'large.csv',
            b'x' * (5 * 1024 * 1024 + 1),
        )
        response = self.client.post(
            reverse('ingest_network_flows'),
            {'flow_file': upload},
            follow=True,
        )

        self.assertContains(response, 'exceeds the 5 MB upload limit')
        self.assertEqual(NetworkFlow.objects.count(), 0)

    def test_telemetry_stats_include_application_login_series(self):
        LoginAttempt.objects.create(source_ip='192.0.2.50', successful=False)
        LoginAttempt.objects.create(source_ip='192.0.2.51', successful=True)

        self.login_as_analyst()
        response = self.client.get(reverse('telemetry'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['telemetry']['total_login_attempts'], 2)
        self.assertEqual(sum(response.context['telemetry']['app_failure']), 1)
        self.assertEqual(sum(response.context['telemetry']['app_success']), 1)

    def test_windows_event_outcomes_are_available_in_numpy_graph_series(self):
        now = timezone.now()
        for index, (source, event_code, outcome) in enumerate((
            ('WindowsSecurity', '4624', 'success'),
            ('WindowsSecurity', '4625', 'failure'),
            ('WindowsSecurity', '4672', 'privilege'),
            ('WindowsSystem', '7045', 'other'),
            ('WindowsPowerShell', '4104', 'other'),
            ('WindowsDefender', '1116', 'other'),
            ('WindowsFirewall', '5157', 'other'),
        )):
            HostEvent.objects.create(
                host='graph-host',
                source=source,
                source_event_id=f'graph-{index}',
                event_code=event_code,
                event_time=now,
                outcome=outcome,
            )

        telemetry = build_telemetry_stats(now=now)

        self.assertEqual(sum(telemetry['success']), 1)
        self.assertEqual(sum(telemetry['failure']), 1)
        self.assertEqual(sum(telemetry['privilege']), 1)
        self.assertEqual(sum(telemetry['other']), 4)
        self.assertEqual(telemetry['firewall_events'], 1)
        self.assertEqual(telemetry['defender_events'], 1)

    @override_settings(
        LOGIN_BRUTE_FORCE_MIN_ATTEMPTS=3,
        LOGIN_BRUTE_FORCE_FAILURE_PERCENT=60,
    )
    def test_login_failure_percentage_creates_brute_force_alert(self):
        user = get_user_model().objects.create_user(
            username='login-monitor-test',
            password='test-password',
        )
        login_url = reverse('login')

        self.client.post(login_url, {'username': user.username, 'password': 'wrong'}, REMOTE_ADDR='192.0.2.10')
        self.client.post(login_url, {'username': user.username, 'password': 'wrong'}, REMOTE_ADDR='192.0.2.10')
        self.client.post(
            login_url,
            {'username': user.username, 'password': 'test-password'},
            REMOTE_ADDR='192.0.2.10',
        )

        self.assertEqual(LoginAttempt.objects.filter(source_ip='192.0.2.10').count(), 3)
        alert = Alert.objects.get(source='DjangoAuth')
        self.assertEqual(alert.machine, '192.0.2.10')
        self.assertEqual(alert.threat_description, 'Brute-force login pattern')

    @override_settings(
        LOGIN_BRUTE_FORCE_MIN_ATTEMPTS=3,
        LOGIN_BRUTE_FORCE_FAILURE_PERCENT=80,
    )
    def test_successful_logins_keep_failure_percentage_below_threshold(self):
        user = get_user_model().objects.create_user(
            username='login-monitor-success-test',
            password='test-password',
        )
        login_url = reverse('login')

        self.client.post(login_url, {'username': user.username, 'password': 'wrong'}, REMOTE_ADDR='192.0.2.11')
        self.client.post(
            login_url,
            {'username': user.username, 'password': 'test-password'},
            REMOTE_ADDR='192.0.2.11',
        )
        self.client.post(
            login_url,
            {'username': user.username, 'password': 'test-password'},
            REMOTE_ADDR='192.0.2.11',
        )

        self.assertEqual(LoginAttempt.objects.filter(source_ip='192.0.2.11').count(), 3)
        self.assertFalse(Alert.objects.filter(source='DjangoAuth').exists())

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

    @patch('badlogindetector.views.fetch_threat_feed', return_value=[])
    def test_file_integrity_upload_tracks_sha256_changes_and_clear_resets_baseline(self, _fetch_feed):
        self.login_as_analyst()
        user = get_user_model().objects.get(username='analyst')
        upload_url = reverse('upload_file_integrity')

        first_upload = self.client.post(
            upload_url,
            {'file': SimpleUploadedFile('report.txt', b'original contents')},
            follow=True,
        )
        record = FileIntegrityRecord.objects.get(user=user, file_name='report.txt')
        original_hash = hashlib.sha256(b'original contents').hexdigest()
        self.assertEqual(record.sha256_hash, original_hash)
        self.assertFalse(record.file_changed)
        self.assertContains(first_upload, original_hash)
        self.assertContains(first_upload, 'File Changed')

        self.client.post(
            upload_url,
            {'file': SimpleUploadedFile('report.txt', b'original contents')},
            follow=True,
        )
        record.refresh_from_db()
        self.assertEqual(record.sha256_hash, original_hash)
        self.assertFalse(record.file_changed)

        changed_contents = b'updated contents'
        changed_upload = self.client.post(
            upload_url,
            {'file': SimpleUploadedFile('report.txt', changed_contents)},
            follow=True,
        )
        record.refresh_from_db()
        changed_hash = hashlib.sha256(changed_contents).hexdigest()
        self.assertEqual(record.sha256_hash, changed_hash)
        self.assertTrue(record.file_changed)
        self.assertContains(changed_upload, 'File Changed')
        self.assertContains(changed_upload, 'True')

        self.client.post(
            reverse('clear_file_integrity', args=[record.pk]),
            follow=True,
        )
        record.refresh_from_db()
        self.assertIsNone(record.sha256_hash)
        self.assertFalse(record.file_changed)

        self.client.post(
            upload_url,
            {'file': SimpleUploadedFile('report.txt', changed_contents)},
            follow=True,
        )
        record.refresh_from_db()
        self.assertEqual(record.sha256_hash, changed_hash)
        self.assertFalse(record.file_changed)

    def test_file_integrity_clear_cannot_reset_another_users_record(self):
        self.login_as_analyst()
        other_user = get_user_model().objects.create_user(
            username='another-analyst',
            password='test-password',
        )
        record = FileIntegrityRecord.objects.create(
            user=other_user,
            file_name='private.txt',
            sha256_hash=hashlib.sha256(b'private').hexdigest(),
        )

        response = self.client.post(reverse('clear_file_integrity', args=[record.pk]))

        self.assertEqual(response.status_code, 404)
        record.refresh_from_db()
        self.assertIsNotNone(record.sha256_hash)

    @patch('badlogindetector.views.fetch_threat_feed', return_value=[])
    def test_file_integrity_record_can_be_deleted_by_its_owner(self, _fetch_feed):
        self.login_as_analyst()
        user = get_user_model().objects.get(username='analyst')
        record = FileIntegrityRecord.objects.create(
            user=user,
            file_name='to-delete.txt',
            sha256_hash=hashlib.sha256(b'delete me').hexdigest(),
        )

        response = self.client.post(reverse('delete_file_integrity', args=[record.pk]))

        self.assertRedirects(response, reverse('home'))
        self.assertFalse(FileIntegrityRecord.objects.filter(pk=record.pk).exists())
        self.assertContains(self.client.get(reverse('home')), 'No files have been checked yet.')

    def test_file_integrity_record_cannot_be_deleted_by_another_user(self):
        self.login_as_analyst()
        other_user = get_user_model().objects.create_user(
            username='another-analyst',
            password='test-password',
        )
        record = FileIntegrityRecord.objects.create(
            user=other_user,
            file_name='private.txt',
            sha256_hash=hashlib.sha256(b'private').hexdigest(),
        )

        response = self.client.post(reverse('delete_file_integrity', args=[record.pk]))

        self.assertEqual(response.status_code, 404)
        self.assertTrue(FileIntegrityRecord.objects.filter(pk=record.pk).exists())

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

    @patch('badlogindetector.views.import_recent_sysmon_events', return_value=(20, 1))
    def test_non_staff_can_refresh_sysmon_alerts(self, import_events):
        user = get_user_model().objects.create_user(
            username='analyst',
            password='test-password',
        )
        self.client.force_login(user)

        response = self.client.post(reverse('refresh_sysmon_alerts'), follow=True)

        self.assertEqual(response.status_code, 200)
        import_events.assert_called_once_with()
        self.assertContains(response, 'added 1 new alerts and skipped 19 duplicates')

    @patch(
        'badlogindetector.views.import_recent_windows_security_events',
        return_value=(20, 3),
    )
    def test_staff_can_refresh_windows_security_events(self, import_events):
        self.login_as_staff()

        response = self.client.post(reverse('refresh_windows_security_events'), follow=True)

        self.assertEqual(response.status_code, 200)
        import_events.assert_called_once_with()
        self.assertContains(response, 'added 3 new events and skipped 17 duplicates')

    @patch(
        'badlogindetector.views.import_recent_windows_security_events',
        return_value=(20, 1),
    )
    def test_non_staff_can_refresh_windows_security_events(self, import_events):
        self.login_as_analyst()

        response = self.client.post(reverse('refresh_windows_security_events'), follow=True)

        self.assertEqual(response.status_code, 200)
        import_events.assert_called_once_with()
        self.assertContains(response, 'added 1 new events and skipped 19 duplicates')

    @patch('badlogindetector.views.import_recent_sysmon_events', return_value=(20, 0))
    def test_alerts_page_shows_controls_to_regular_users_and_staff(self, import_events):
        self.login_as_staff()
        response = self.client.get(reverse('alerts'))

        self.assertContains(response, 'Refresh Sysmon logs (20 unique entries)')
        self.assertContains(response, reverse('refresh_sysmon_alerts_from_alerts'))
        self.assertContains(response, 'Refresh Windows host security events')
        self.assertContains(response, reverse('refresh_windows_firewall_events'))
        self.assertContains(response, reverse('refresh_windows_defender_events'))
        self.assertContains(response, 'Refresh Windows Firewall (latest 20)')
        self.assertContains(response, 'Refresh Windows Defender (latest 20)')
        self.assertContains(response, reverse('refresh_windows_firewall_events'))
        self.assertContains(response, reverse('refresh_windows_defender_events'))
        self.assertContains(response, 'Refresh Windows Firewall (latest 20)')
        self.assertContains(response, 'Refresh Windows Defender (latest 20)')
        self.assertContains(response, 'Clear Sysmon Events')
        self.assertContains(response, 'Clear Windows Host Security Events')
        self.assertContains(response, 'Clear All Event/Threat Logs')
        self.assertContains(response, 'class="button button-danger"')

        self.login_as_analyst()
        response = self.client.get(reverse('alerts'))

        self.assertContains(response, 'Refresh Sysmon logs (20 unique entries)')
        self.assertContains(response, 'Refresh Windows host security events')
        self.assertContains(response, 'Refresh Windows Firewall (latest 20)')
        self.assertContains(response, 'Refresh Windows Defender (latest 20)')
        self.assertContains(response, 'Clear Sysmon Events')
        self.assertContains(response, 'Clear Windows Host Security Events')
        self.assertContains(response, 'Clear All Event/Threat Logs')

    def test_staff_can_clear_sysmon_events_and_restore_them(self):
        sysmon_alert = Alert.objects.create(
            machine='sysmon-host',
            threat_description='sysmon-event',
            pid=1234,
            source='Sysmon',
            event_id='3',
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
        self.assertContains(response, 'Event Tag')
        self.assertContains(response, '<td>3</td>', html=True)
        self.assertTrue(SecurityActivity.objects.filter(activity_type='alert_cleared').exists())

        response = self.client.post(
            reverse('restore_alert', args=[sysmon_alert.pk]),
            follow=True,
        )

        self.assertEqual(response.status_code, 200)
        sysmon_alert.refresh_from_db()
        self.assertIsNone(sysmon_alert.deleted_at)
        self.assertTrue(SecurityActivity.objects.filter(activity_type='alert_restored').exists())

    def test_staff_can_clear_and_restore_windows_host_security_alerts(self):
        windows_alerts = [
            Alert.objects.create(
                machine='windows-host',
                threat_description='Security event',
                pid=0,
                source=source,
            )
            for source in WINDOWS_HOST_SOURCES
        ]
        sysmon_alert = Alert.objects.create(
            machine='windows-host',
            threat_description='Sysmon event',
            pid=1234,
            source='Sysmon',
        )
        self.login_as_staff()

        response = self.client.post(reverse('clear_windows_security_alerts'), follow=True)

        self.assertEqual(response.status_code, 200)
        for alert in windows_alerts:
            alert.refresh_from_db()
            self.assertIsNotNone(alert.deleted_at)
        sysmon_alert.refresh_from_db()
        self.assertIsNone(sysmon_alert.deleted_at)
        self.assertContains(response, 'Recently cleared alerts')

        self.client.post(reverse('restore_alert', args=[windows_alerts[0].pk]), follow=True)
        windows_alerts[0].refresh_from_db()
        self.assertIsNone(windows_alerts[0].deleted_at)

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

    def test_non_staff_can_clear_restore_and_view_alerts(self):
        alerts = [
            Alert.objects.create(
                machine='sysmon-host',
                threat_description='test-event',
                pid=1234,
                source=source,
            )
            for source in ('Sysmon', 'WindowsSecurity')
        ]
        self.login_as_analyst()

        response = self.client.post(reverse('clear_all_alerts'), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Recently cleared alerts')
        self.assertContains(response, 'Restore')
        for alert in alerts:
            alert.refresh_from_db()
            self.assertIsNotNone(alert.deleted_at)

        response = self.client.post(
            reverse('restore_alert', args=[alerts[0].pk]),
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        alerts[0].refresh_from_db()
        self.assertIsNone(alerts[0].deleted_at)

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
                'event_id': '3',
                'event_time': None,
                'pid': 1234,
                'threat_description': 'test.exe',
            },
            {
                'machine': 'test-host',
                'record_id': '43',
                'event_id': '1',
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
        self.assertEqual(event['event_id'], '3')
        self.assertEqual(event['pid'], 4321)
        self.assertEqual(event['threat_description'], 'alware.exe')

    def test_windows_security_parser_extracts_monitored_windows_events(self):
        for event_id in ('4624', '4625', '4740', '7045', '4104', '1116', '5157'):
            with self.subTest(event_id=event_id):
                source, channel = {
                    '7045': ('WindowsSystem', 'System'),
                    '4104': ('WindowsPowerShell', 'Microsoft-Windows-PowerShell/Operational'),
                    '5157': ('WindowsFirewall', 'Security'),
                    '1116': (
                        'WindowsDefender',
                        'Microsoft-Windows-Windows Defender/Operational',
                    ),
                }.get(event_id, ('WindowsSecurity', 'Security'))
                event_xml = f"""
                    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                      <System>
                        <EventID>{event_id}</EventID>
                        <EventRecordID>987</EventRecordID>
                        <Computer>workstation-2</Computer>
                        <TimeCreated SystemTime="2026-10-21T12:00:00.000Z" />
                      </System>
                      <EventData>
                        <Data Name="TargetUserName">analyst</Data>
                        <Data Name="IpAddress">192.0.2.45</Data>
                        <Data Name="LogonType">10</Data>
                        <Data Name="SourceAddress">192.0.2.46</Data>
                        <Data Name="DestAddress">198.51.100.10</Data>
                      </EventData>
                    </Event>
                """

                event = parse_security_event(event_xml, channel, source)

                self.assertEqual(event['event_id'], event_id)
                self.assertEqual(event['source'], source)
                self.assertEqual(event['source_event_id'], f'{channel}:987')
                self.assertEqual(event['host'], 'workstation-2')
                self.assertEqual(event['account'], 'analyst')
                self.assertEqual(event['source_ip'], '192.0.2.45')
                self.assertEqual(event['logon_type'], 10)
                self.assertIn('DestAddress=198.51.100.10', event['details'])

    @patch(
        'badlogindetector.securitylogs._read_recent_source_events',
        return_value=[
            {
                'host': 'firewall-host',
                'source': 'WindowsFirewall',
                'source_event_id': 'Security:5157:100',
                'event_id': '5157',
                'timestamp': '2026-10-21T12:00:00+00:00',
                'source_ip': '192.0.2.20',
                'details': 'Application=C:\\Windows\\System32\\example.exe',
            },
        ],
    )
    def test_firewall_and_defender_source_refreshes_create_alerts_once(self, read_source_events):
        firewall_result = import_recent_windows_source_events('WindowsFirewall')
        firewall_duplicate = import_recent_windows_source_events('WindowsFirewall')
        read_source_events.return_value = [
            {
                'host': 'defender-host',
                'source': 'WindowsDefender',
                'source_event_id': 'Defender:1116:200',
                'event_id': '1116',
                'timestamp': '2026-10-21T12:00:00+00:00',
                'details': 'Threat Name=Test malware',
            },
        ]
        defender_result = import_recent_windows_source_events('WindowsDefender')

        self.assertEqual(firewall_result, (1, 1))
        self.assertEqual(firewall_duplicate, (1, 0))
        self.assertEqual(defender_result, (1, 1))
        self.assertEqual(
            read_source_events.call_args_list,
            [
                call('WindowsFirewall', 20),
                call('WindowsFirewall', 20),
                call('WindowsDefender', 20),
            ],
        )
        self.assertEqual(
            Alert.objects.filter(source__in=('WindowsFirewall', 'WindowsDefender')).count(),
            2,
        )
        firewall_alert = Alert.objects.get(source='WindowsFirewall')
        self.assertEqual(firewall_alert.event_id, '5157')
        self.assertIn('example.exe', firewall_alert.event_details)
        self.login_as_analyst()
        alert_details = self.client.get(reverse('alert_detail', args=[firewall_alert.pk]))
        self.assertContains(alert_details, 'Application=C:\\Windows\\System32\\example.exe')
        self.assertTrue(
            HostEvent.objects.filter(
                source='WindowsFirewall',
                event_code='5157',
                event_details__contains='example.exe',
            ).exists()
        )

    def test_staff_can_refresh_latest_windows_firewall_and_defender_events(self):
        self.login_as_staff()
        with (
            patch(
                'badlogindetector.views.import_recent_windows_source_events',
                return_value=(20, 4),
            ) as import_events,
        ):
            firewall_response = self.client.post(
                reverse('refresh_windows_firewall_events'),
                follow=True,
            )
            defender_response = self.client.post(
                reverse('refresh_windows_defender_events'),
                follow=True,
            )

        self.assertEqual(firewall_response.status_code, 200)
        self.assertEqual(defender_response.status_code, 200)
        self.assertEqual(
            import_events.call_args_list,
            [call('WindowsFirewall'), call('WindowsDefender')],
        )
        self.assertContains(firewall_response, 'added 4 new events and skipped 16 duplicates')
        self.assertContains(defender_response, 'added 4 new events and skipped 16 duplicates')

    def test_non_staff_can_refresh_firewall_and_defender_events(self):
        self.login_as_analyst()

        with patch(
            'badlogindetector.views.import_recent_windows_source_events',
            return_value=(20, 2),
        ) as import_events:
            for route_name, source in (
                ('refresh_windows_firewall_events', 'WindowsFirewall'),
                ('refresh_windows_defender_events', 'WindowsDefender'),
            ):
                with self.subTest(route_name=route_name):
                    response = self.client.post(reverse(route_name), follow=True)
                    self.assertEqual(response.status_code, 200)
                    import_events.assert_called_with(source)

    @patch(
        'badlogindetector.securitylogs._read_recent_events',
        return_value=[
            {
                'host': 'workstation-3',
                'source': 'WindowsSecurity',
                'source_event_id': 'Security:100',
                'event_id': '4625',
                'timestamp': '2026-10-21T12:00:00+00:00',
                'account': 'analyst',
                'source_ip': '192.0.2.46',
                'logon_type': 10,
            },
        ],
    )
    def test_windows_security_import_is_idempotent(self, read_events):
        scanned, created = import_recent_windows_security_events()
        scanned_again, created_again = import_recent_windows_security_events()

        self.assertEqual((scanned, created), (1, 1))
        self.assertEqual((scanned_again, created_again), (1, 0))
        self.assertEqual(HostEvent.objects.filter(source='WindowsSecurity').count(), 1)
        self.assertEqual(read_events.call_args.args, (SECURITY_MAX_EVENTS,))

    def test_windows_security_query_covers_recommended_channels_and_caps_results(self):
        win32evtlog = ModuleType('win32evtlog')
        win32evtlog.EvtQueryChannelPath = 1
        win32evtlog.EvtQueryReverseDirection = 2
        win32evtlog.EvtRenderEventXml = 3
        win32evtlog.EvtQuery = Mock(
            side_effect=['security', 'firewall', 'system', 'powershell', 'defender'],
        )
        win32evtlog.EvtNext = Mock(side_effect=[['event-handle'], [], [], [], []])
        win32evtlog.EvtRender = Mock(return_value='<event />')
        pywintypes = ModuleType('pywintypes')
        pywintypes.error = OSError

        with patch.dict(
            sys.modules,
            {'win32evtlog': win32evtlog, 'pywintypes': pywintypes},
        ), patch(
            'badlogindetector.securitylogs._parse_event',
            return_value={
                'event_id': '4624',
                'timestamp': '2026-10-21T12:00:00+00:00',
            },
        ):
            events = read_security_events(SECURITY_MAX_EVENTS)

        self.assertEqual(len(events), 1)
        self.assertEqual(
            win32evtlog.EvtQuery.call_args_list[0].args[2],
            '*[System[(EventID=1102 or EventID=4624 or EventID=4625 or EventID=4672 or '
            'EventID=4688 or EventID=4698 or EventID=4719 or EventID=4720 or EventID=4726 '
            'or EventID=4728 or EventID=4732 or EventID=4740)]]',
        )
        self.assertEqual(
            win32evtlog.EvtQuery.call_args_list[1].args[2],
            '*[System[(EventID=5152 or EventID=5156 or EventID=5157)]]',
        )
        self.assertEqual(
            win32evtlog.EvtQuery.call_args_list[2].args[2],
            '*[System[(EventID=7045)]]',
        )
        self.assertEqual(
            win32evtlog.EvtQuery.call_args_list[3].args[2],
            '*[System[(EventID=4103 or EventID=4104)]]',
        )
        self.assertEqual(
            win32evtlog.EvtQuery.call_args_list[4].args[2],
            '*[System[(EventID=1116 or EventID=1117 or EventID=5007)]]',
        )
        self.assertEqual(win32evtlog.EvtQuery.call_count, 5)
        self.assertEqual(win32evtlog.EvtNext.call_count, 5)
        self.assertTrue(all(
            call.args[1] == SECURITY_MAX_EVENTS
            for call in win32evtlog.EvtNext.call_args_list
        ))

    @patch(
        'badlogindetector.management.commands.import_windows_security_events.'
        'import_recent_windows_security_events',
        return_value=(20, 3),
    )
    def test_windows_security_management_command_reports_duplicates(self, import_events):
        output = StringIO()

        call_command('import_windows_security_events', stdout=output)

        import_events.assert_called_once_with()
        self.assertIn('added 3 new events and skipped 17 duplicates', output.getvalue())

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
                'dateadded': f'2026-10-21 12:{index:02}:00',
                'url': f'http://indicator-{index}.invalid/payload',
                'url_status': 'online',
                'threat': 'malware_download',
                'tags': 'training',
            }
            for index in range(1, 21)
        ]

        response = self.client.get(reverse('home'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['urlhaus_entries']), 10)
        self.assertEqual(response.context['urlhaus_entries'][0].urlhaus_id, '20')
        self.assertEqual(URLhausEntry.objects.count(), 20)
        self.assertContains(response, 'http://indicator-20.invalid/payload')
        self.assertNotContains(response, 'http://indicator-10.invalid/payload')
        self.assertNotContains(response, 'href="http://indicator-20.invalid/payload"')
        self.assertNotContains(response, 'href="https://urlhaus.abuse.ch/url/20/"')

    @patch('badlogindetector.views.fetch_threat_feed', return_value=[])
    def test_home_lists_latest_ten_enterprise_techniques(self, fetch_feed):
        self.login_as_analyst()
        cache.delete('urlhaus_recent_entries')
        for index in range(12):
            AttackTechnique.objects.create(
                domain='enterprise',
                stix_id=f'attack-pattern--enterprise-{index}',
                attack_id=f'T{index:04}',
                name=f'Enterprise technique {index}',
                tactics=['initial-access'],
            )
        AttackTechnique.objects.create(
            domain='mobile',
            stix_id='attack-pattern--mobile-only',
            attack_id='T9999',
            name='Mobile-only technique',
        )

        response = self.client.get(reverse('home'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['featured_techniques']), 10)
        self.assertContains(response, 'Enterprise technique 11')
        self.assertNotContains(response, 'Enterprise technique 1</td>')
        self.assertNotContains(response, 'Mobile-only technique')
        self.assertEqual(URLhausEntry.objects.count(), 0)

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
            event_id='4625',
            source_event_id='Security:987',
            event_time=datetime(2026, 11, 18, 9, 24, 36, tzinfo=datetime_timezone.utc),
        )

        response = self.client.get(reverse('alerts'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Repeated failed logins')
        self.assertContains(response, 'Event Tag')
        self.assertContains(response, '<td>4625</td>', html=True)
        self.assertContains(
            response,
            f'href="{reverse("alert_detail", args=[alert.id])}#process-details"',
        )
        self.assertNotContains(response, 'Security:987')
        self.assertContains(response, reverse('escalate_alert', args=[alert.id]))
        self.assertContains(response, 'Incident timestamp')
        self.assertContains(response, '2026-11-18 09:24:36 UTC')

        detail_response = self.client.get(reverse('alert_detail', args=[alert.id]))
        self.assertContains(detail_response, '2026-11-18 09:24:36 UTC')

    def test_alert_list_uses_creation_timestamp_fallback_and_shows_cleared_timestamp(self):
        self.login_as_staff()
        alert = Alert.objects.create(
            machine='timestamp-fallback-host',
            threat_description='Manual alert without an event time',
            pid=1234,
        )
        cleared_at = timezone.now()
        Alert.objects.create(
            machine='cleared-timestamp-host',
            threat_description='Cleared alert',
            pid=1234,
            deleted_at=cleared_at,
        )

        response = self.client.get(reverse('alerts'))

        self.assertContains(response, 'Incident timestamp')
        self.assertContains(response, alert.date.strftime('%Y-%m-%d %H:%M:%S'))
        self.assertContains(response, 'Cleared timestamp')
        self.assertContains(response, f'{cleared_at:%Y-%m-%d %H:%M:%S} UTC')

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
        self.assertContains(response, 'Event Tag')
        self.assertContains(response, 'id="process-details"')
        self.assertContains(response, 'href="#process-details"')

    @override_settings(
        MAILERS={
            'default': {
                'BACKEND': 'django.core.mail.backends.locmem.EmailBackend',
            },
        },
        ANALYST_EMAIL='smartops10101@gmail.com',
        DEFAULT_FROM_EMAIL='siem@example.org',
    )
    def test_escalation_is_emailed_to_analyst_with_recent_security_history(self):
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
        self.assertContains(response, 'emailed to the analyst')
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ['smartops10101@gmail.com'])
        self.assertEqual(mail.outbox[0].reply_to, ['operator@example.org'])
        self.assertIn('Repeated failed logins', mail.outbox[0].body)
        self.assertIn('Please review this suspected brute-force incident.', mail.outbox[0].body)
        self.assertIn('Security activity from the last 7 days:', mail.outbox[0].body)
        self.assertIn('New alert:', mail.outbox[0].body)

    def test_escalation_reports_missing_smtp_password(self):
        self.login_as_analyst()

        with override_settings(
            MAILERS={
                'default': {
                    'BACKEND': 'django.core.mail.backends.smtp.EmailBackend',
                    'OPTIONS': {
                        'host': 'smtp.test',
                        'username': 'sender@example.org',
                        'password': '',
                    },
                },
            },
        ):
            response = self.client.post(
                reverse('escalate_incident'),
                {
                    'name': 'Security Operator',
                    'email': 'operator@example.org',
                    'message': 'Please review this suspected incident.',
                },
                follow=True,
            )

        self.assertContains(response, 'SMTP is not configured')
        self.assertEqual(Contact.objects.count(), 0)

    def test_regular_users_can_queue_and_independently_review_response_requests(self):
        self.login_as_analyst()
        alert = Alert.objects.create(
            machine='response-host',
            threat_description='Suspicious activity',
            pid=123,
        )
        return_url = reverse('escalate_alert', args=[alert.pk])
        page = self.client.get(return_url)
        self.assertContains(page, 'Request a response action')
        self.assertContains(page, 'Select a known endpoint')
        self.assertContains(page, 'Request host restart')
        self.assertEqual(page.content.decode().count('Send for review'), 4)
        self.assertEqual(page.content.decode().count('name="value"'), 3)
        cases = (
            ('block_ip', '203.0.113.24'),
            ('block_port', '8443'),
            ('terminate_process', 'sample.exe'),
            ('restart_host', ''),
        )

        for action_type, value in cases:
            data = {
                'action_type': action_type,
                'target_host': 'response-host',
                'value': value,
                'return_url': return_url,
            }
            response = self.client.post(
                reverse('queue_incident_response_action'),
                data,
                follow=True,
            )
            self.assertEqual(response.status_code, 200)

        self.assertEqual(IncidentResponseRequest.objects.count(), 4)
        restart_request = IncidentResponseRequest.objects.get(action_type='restart_host')
        self.assertEqual(restart_request.value, '')
        self.assertTrue(
            SecurityActivity.objects.filter(
                activity_type='response_action_requested',
                object_id=str(restart_request.pk),
            ).exists()
        )
        self.assertContains(response, 'No command was executed by Django.')

        self.client.post(
            reverse('review_incident_response_action', args=[restart_request.pk]),
            {'decision': 'approve', 'return_url': return_url},
        )
        restart_request.refresh_from_db()
        self.assertEqual(restart_request.status, IncidentResponseRequest.STATUS_PENDING)

        reviewer = get_user_model().objects.create_user(
            username='independent-reviewer',
            password='test-password',
        )
        self.client.force_login(reviewer)
        reviewed = self.client.post(
            reverse('review_incident_response_action', args=[restart_request.pk]),
            {'decision': 'approve', 'return_url': return_url},
            follow=True,
        )

        restart_request.refresh_from_db()
        self.assertEqual(restart_request.status, IncidentResponseRequest.STATUS_APPROVED)
        self.assertEqual(restart_request.reviewed_by, reviewer)
        self.assertContains(reviewed, 'Approved requests still require manual execution.')

    def test_response_action_queue_is_available_to_users_and_rejects_unknown_hosts(self):
        alert = Alert.objects.create(
            machine='known-host',
            threat_description='Suspicious activity',
            pid=123,
        )
        data = {
            'action_type': 'block_ip',
            'target_host': 'unknown-host',
            'value': '203.0.113.24',
            'return_url': reverse('escalate_incident'),
        }

        self.login_as_analyst()
        escalation_page = self.client.get(reverse('escalate_incident'))
        self.assertContains(escalation_page, 'Request a response action')
        self.assertEqual(escalation_page.content.decode().count('Send for review'), 4)
        denied = self.client.post(
            reverse('queue_incident_response_action'),
            data,
            follow=True,
        )
        self.assertEqual(denied.status_code, 200)
        self.assertContains(denied, 'Response request was not queued')
        self.assertEqual(IncidentResponseRequest.objects.count(), 0)

        self.login_as_staff()
        invalid_host = self.client.post(
            reverse('queue_incident_response_action'),
            data,
            follow=True,
        )
        self.assertContains(invalid_host, 'Response request was not queued')
        self.assertEqual(IncidentResponseRequest.objects.count(), 0)

    def test_response_action_inputs_are_validated(self):
        self.login_as_staff()
        Alert.objects.create(
            machine='validated-host',
            threat_description='Suspicious activity',
            pid=123,
        )

        response = self.client.post(
            reverse('queue_incident_response_action'),
            {
                'action_type': 'block_port',
                'target_host': 'validated-host',
                'value': '65536',
                'return_url': reverse('escalate_incident'),
            },
            follow=True,
        )

        self.assertContains(response, 'Response request was not queued')
        self.assertEqual(IncidentResponseRequest.objects.count(), 0)

    def test_escalation_reports_missing_smtp_configuration(self):
        self.login_as_analyst()

        with override_settings(
            MAILERS={
                'default': {
                    'BACKEND': 'django.core.mail.backends.smtp.EmailBackend',
                    'OPTIONS': {
                        'host': '',
                        'username': 'sender@example.org',
                        'password': 'test-password',
                    },
                },
            },
        ):
            response = self.client.post(
                reverse('escalate_incident'),
                {
                    'name': 'Security Operator',
                    'email': 'operator@example.org',
                    'message': 'Please review this suspected incident.',
                },
                follow=True,
            )

        self.assertContains(response, 'SMTP is not configured')
        self.assertEqual(Contact.objects.count(), 0)
