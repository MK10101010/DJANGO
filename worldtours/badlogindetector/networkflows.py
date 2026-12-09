import csv
import hashlib
import io
import ipaddress
import json
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path
from statistics import median

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Count, Q, Sum
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .models import Alert, NetworkFlow


REQUIRED_COLUMNS = {
    'host',
    'timestamp',
    'source_ip',
    'destination_ip',
    'bytes',
    'direction',
    'action',
}
ACCEPTED_ACTIONS = {'ACCEPT', 'ALLOW'}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_FLOW_RECORDS = 5000
MAX_NETWORK_FLOW_TABLE_BYTES = 10 * 1024 * 1024
MIN_BASELINE_SAMPLES = 5
MAX_BASELINE_SAMPLES = 1000


class NetworkFlowExportError(Exception):
    pass


def export_tcp_connection_snapshot():
    script_path = Path(__file__).resolve().parent.parent / 'export_tcp_connections.ps1'
    output_path = Path(settings.BASE_DIR) / 'network_flows.csv'
    powershell = shutil.which('powershell.exe') or shutil.which('pwsh.exe')
    if not powershell:
        raise NetworkFlowExportError('PowerShell (powershell.exe or pwsh.exe) is not installed or on PATH.')
    if not script_path.is_file():
        raise NetworkFlowExportError(f'The TCP connection exporter was not found at {script_path}.')

    command = [
        powershell,
        '-NoProfile',
        '-NonInteractive',
        '-File',
        str(script_path),
        '-OutputPath',
        str(output_path),
    ]
    try:
        result = subprocess.run(
            command,
            cwd=script_path.parent,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise NetworkFlowExportError('The TCP connection export timed out after 120 seconds.') from error
    except OSError as error:
        raise NetworkFlowExportError(f'Could not start the TCP connection exporter: {error}') from error

    if result.returncode:
        output = (result.stderr or result.stdout).strip()
        if len(output) > 1000:
            output = f'{output[:1000]}...'
        detail = f': {output}' if output else ''
        raise NetworkFlowExportError(
            f'The TCP connection exporter exited with code {result.returncode}{detail}'
        )
    if not output_path.is_file():
        raise NetworkFlowExportError('The TCP connection exporter completed without creating network_flows.csv.')
    if output_path.stat().st_size > MAX_UPLOAD_BYTES:
        raise NetworkFlowExportError('The generated network_flows.csv exceeds the 5 MB import limit.')

    return output_path


def _network_flow_storage_size_bytes(flow):
    def value(field):
        return flow.get(field) if isinstance(flow, dict) else getattr(flow, field)

    received_at = value('received_at') or timezone.now()
    row_data = {
        'host': value('host'),
        'flow_id': value('flow_id'),
        'source_ip': value('source_ip'),
        'destination_ip': value('destination_ip'),
        'bytes_transferred': value('bytes_transferred'),
        'event_time': value('event_time').isoformat(),
        'direction': value('direction'),
        'action': value('action'),
        'is_egress': value('is_egress'),
        'is_public_destination': value('is_public_destination'),
        'is_anomalous': value('is_anomalous'),
        'received_at': received_at.isoformat(),
    }
    return len(json.dumps(row_data, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))


def _network_flow_table_size_bytes():
    fields = (
        'host',
        'flow_id',
        'source_ip',
        'destination_ip',
        'bytes_transferred',
        'event_time',
        'direction',
        'action',
        'is_egress',
        'is_public_destination',
        'is_anomalous',
        'received_at',
    )
    return sum(
        _network_flow_storage_size_bytes(flow)
        for flow in NetworkFlow.objects.only(*fields).iterator(chunk_size=1000)
    )


def _remove_oldest_network_flow(table_size):
    oldest_flow = NetworkFlow.objects.order_by('received_at', 'pk').first()
    if oldest_flow is None:
        raise ValueError('Could not free space in the network flow table.')
    table_size -= _network_flow_storage_size_bytes(oldest_flow)
    oldest_flow.delete()
    return table_size


def _normalize_flow(row, row_number):
    if None in row:
        raise ValueError(f'Row {row_number} has more columns than the CSV header.')

    host = (row.get('host') or '').strip()
    if not host or len(host) > 255 or any(ord(char) < 32 for char in host):
        raise ValueError(f'Row {row_number}: host is required and must be at most 255 characters.')

    timestamp = parse_datetime((row.get('timestamp') or '').strip())
    if timestamp is None:
        raise ValueError(f'Row {row_number}: timestamp must be a valid ISO-8601 datetime.')
    if timezone.is_naive(timestamp):
        timestamp = timezone.make_aware(timestamp, timezone.get_current_timezone())

    try:
        source_ip = str(ipaddress.ip_address((row.get('source_ip') or '').strip()))
        destination_ip = str(ipaddress.ip_address((row.get('destination_ip') or '').strip()))
    except ValueError as error:
        raise ValueError(f'Row {row_number}: source_ip and destination_ip must be valid IP addresses.') from error

    byte_count = (row.get('bytes') or '').strip()
    if not byte_count.isdecimal():
        raise ValueError(f'Row {row_number}: bytes must be a non-negative integer.')
    bytes_transferred = int(byte_count)
    if bytes_transferred > 2**63 - 1:
        raise ValueError(f'Row {row_number}: bytes exceeds the supported range.')

    direction = (row.get('direction') or '').strip().lower()
    if direction not in {'egress', 'outbound', 'ingress', 'inbound'}:
        raise ValueError(f'Row {row_number}: direction must be egress, outbound, ingress, or inbound.')
    action = (row.get('action') or '').strip().upper()
    if action not in ACCEPTED_ACTIONS | {'REJECT', 'DENY'}:
        raise ValueError(f'Row {row_number}: action must be ACCEPT, ALLOW, REJECT, or DENY.')

    flow_id = (row.get('flow_id') or '').strip()
    if flow_id:
        if len(flow_id) > 128 or any(ord(char) < 32 for char in flow_id):
            raise ValueError(f'Row {row_number}: flow_id must be at most 128 characters.')
    else:
        fingerprint = '|'.join((
            host,
            timestamp.isoformat(),
            source_ip,
            destination_ip,
            str(bytes_transferred),
            direction,
            action,
        ))
        flow_id = hashlib.sha256(fingerprint.encode('utf-8')).hexdigest()

    is_egress = direction in {'egress', 'outbound'}
    return {
        'host': host,
        'flow_id': flow_id,
        'source_ip': source_ip,
        'destination_ip': destination_ip,
        'bytes_transferred': bytes_transferred,
        'event_time': timestamp,
        'direction': direction,
        'action': action,
        'is_egress': is_egress,
        'is_public_destination': ipaddress.ip_address(destination_ip).is_global,
    }


def parse_network_flow_csv(contents, *, allow_empty=False):
    reader = csv.DictReader(io.StringIO(contents, newline=''))
    if not reader.fieldnames:
        raise ValueError('The CSV file must include a header row.')

    reader.fieldnames = [name.strip().lower() if name else '' for name in reader.fieldnames]
    if len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError('The CSV file contains duplicate column names.')
    missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)
    if missing_columns:
        raise ValueError(f"CSV is missing required columns: {', '.join(sorted(missing_columns))}.")

    flows = []
    for row_number, row in enumerate(reader, start=2):
        if not any(value and value.strip() for value in row.values() if isinstance(value, str)):
            continue
        if len(flows) >= MAX_FLOW_RECORDS:
            raise ValueError(f'The CSV file cannot contain more than {MAX_FLOW_RECORDS} flow records.')
        flows.append(_normalize_flow(row, row_number))
    if not flows:
        if allow_empty:
            return []
        raise ValueError('The CSV file does not contain any flow records.')
    return flows


def _is_outlier(value, baseline):
    if len(baseline) < MIN_BASELINE_SAMPLES:
        return False
    center = median(baseline)
    median_absolute_deviation = median(abs(sample - center) for sample in baseline)
    return value > center + 3 * 1.4826 * median_absolute_deviation


def ingest_network_flow_csv(contents, *, allow_empty=False):
    flows = parse_network_flow_csv(contents, allow_empty=allow_empty)
    created = 0
    duplicates = 0
    anomalies = 0

    with transaction.atomic():
        table_size = _network_flow_table_size_bytes()
        while table_size > MAX_NETWORK_FLOW_TABLE_BYTES:
            table_size = _remove_oldest_network_flow(table_size)

        for flow in sorted(flows, key=lambda item: item['event_time']):
            if NetworkFlow.objects.filter(
                host=flow['host'],
                flow_id=flow['flow_id'],
            ).exists():
                duplicates += 1
                continue

            eligible = (
                flow['is_egress']
                and flow['is_public_destination']
                and flow['action'] in ACCEPTED_ACTIONS
            )
            baseline = []
            if eligible:
                baseline = list(
                    NetworkFlow.objects.filter(
                        host=flow['host'],
                        is_egress=True,
                        is_public_destination=True,
                        action__in=ACCEPTED_ACTIONS,
                        is_anomalous=False,
                        event_time__lt=flow['event_time'],
                    )
                    .order_by('-event_time')
                    .values_list('bytes_transferred', flat=True)[:MAX_BASELINE_SAMPLES]
                )
            flow['is_anomalous'] = eligible and _is_outlier(
                flow['bytes_transferred'],
                baseline,
            )
            flow_size = _network_flow_storage_size_bytes(flow)
            if flow_size > MAX_NETWORK_FLOW_TABLE_BYTES:
                raise ValueError(
                    'A network flow record is larger than the 10 MiB table limit.'
                )

            try:
                with transaction.atomic():
                    network_flow = NetworkFlow.objects.create(**flow)
            except IntegrityError:
                duplicates += 1
                continue

            created += 1
            table_size += flow_size
            while table_size > MAX_NETWORK_FLOW_TABLE_BYTES:
                table_size = _remove_oldest_network_flow(table_size)

            if network_flow.is_anomalous:
                anomalies += 1
                Alert.objects.get_or_create(
                    machine=network_flow.host,
                    source='NetworkFlow',
                    source_event_id=(
                        'egress-outlier:'
                        f'{hashlib.sha256(network_flow.flow_id.encode("utf-8")).hexdigest()}'
                    ),
                    defaults={
                        'threat_description': 'Anomalous data egress flow',
                        'pid': 0,
                        'event_time': network_flow.event_time,
                    },
                )

    return created, duplicates, anomalies


def build_network_flow_stats(now=None):
    now = now or timezone.now()
    hours = max(1, min(168, int(getattr(settings, 'TELEMETRY_GRAPH_HOURS', 24))))
    start = now - timedelta(hours=hours)
    flows = NetworkFlow.objects.filter(event_time__gte=start, event_time__lte=now)
    public_egress = flows.filter(
        is_egress=True,
        is_public_destination=True,
        action__in=ACCEPTED_ACTIONS,
    )
    summary = public_egress.aggregate(
        flow_count=Count('pk'),
        total_bytes=Sum('bytes_transferred'),
        anomaly_count=Count('pk', filter=Q(is_anomalous=True)),
    )
    return {
        'total_flows': flows.count(),
        'egress_flows': summary['flow_count'] or 0,
        'egress_bytes': summary['total_bytes'] or 0,
        'anomaly_count': summary['anomaly_count'] or 0,
        'recent_flows': list(
            flows.order_by('-event_time', '-pk')
            .values(
                'event_time',
                'host',
                'source_ip',
                'destination_ip',
                'bytes_transferred',
                'direction',
                'action',
                'is_anomalous',
            )[:50]
        ),
        'anomalies': list(
            flows.filter(is_anomalous=True)
            .order_by('-event_time')
            .values(
                'event_time',
                'host',
                'source_ip',
                'destination_ip',
                'bytes_transferred',
            )[:20]
        ),
        'window_hours': hours,
    }
