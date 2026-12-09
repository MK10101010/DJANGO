import logging
from xml.etree import ElementTree

from django.utils.dateparse import parse_datetime

from .telemetry import WINDOWS_EVENT_IDS_BY_SOURCE, ingest_host_events

SECURITY_CHANNEL = "Security"
SECURITY_SOURCE = "WindowsSecurity"
WINDOWS_CHANNELS = (
    (SECURITY_CHANNEL, SECURITY_SOURCE),
    (SECURITY_CHANNEL, "WindowsFirewall"),
    ("System", "WindowsSystem"),
    ("Microsoft-Windows-PowerShell/Operational", "WindowsPowerShell"),
    ("Microsoft-Windows-Windows Defender/Operational", "WindowsDefender"),
)
MAX_EVENTS = 250
SECURITY_NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"
logger = logging.getLogger(__name__)


class SecurityLogImportError(Exception):
    pass


def _parse_event(event_xml, channel=SECURITY_CHANNEL, source=SECURITY_SOURCE):
    root = ElementTree.fromstring(event_xml)
    system = root.find(f"{SECURITY_NAMESPACE}System")
    if system is None:
        raise ValueError("Windows Security event is missing its System element.")

    event_id_element = system.find(f"{SECURITY_NAMESPACE}EventID")
    record_id_element = system.find(f"{SECURITY_NAMESPACE}EventRecordID")
    computer_element = system.find(f"{SECURITY_NAMESPACE}Computer")
    time_element = system.find(f"{SECURITY_NAMESPACE}TimeCreated")
    if (
        event_id_element is None
        or record_id_element is None
        or computer_element is None
        or time_element is None
    ):
        raise ValueError("Windows Security event is missing required identifying fields.")

    event_id = event_id_element.text or ""
    record_id = record_id_element.text or ""
    event_time = parse_datetime(time_element.get("SystemTime", ""))
    if event_id not in WINDOWS_EVENT_IDS_BY_SOURCE.get(source, set()):
        raise ValueError(f"Windows event {event_id!r} is not supported for {source}.")
    if not record_id.isdecimal():
        raise ValueError("Windows Security event has an invalid record ID.")
    if event_time is None:
        raise ValueError("Windows Security event has an invalid timestamp.")

    event_data = {}
    data_element = root.find(f"{SECURITY_NAMESPACE}EventData")
    if data_element is not None:
        for data in data_element.findall(f"{SECURITY_NAMESPACE}Data"):
            name = data.get("Name")
            if name:
                event_data[name] = data.text or ""

    account = (
        event_data.get("TargetUserName")
        or event_data.get("SubjectUserName")
        or event_data.get("User")
        or event_data.get("AccountName", "")
    )
    source_ip = (
        event_data.get("IpAddress")
        or event_data.get("ClientAddress")
        or event_data.get("SourceAddress", "")
    ).strip()
    if source_ip in {"", "-"}:
        source_ip = None

    logon_type_value = event_data.get("LogonType", "")
    logon_type = int(logon_type_value) if logon_type_value.isdecimal() else None
    details = "; ".join(
        f"{name}={value}" for name, value in event_data.items()
    )[:4000]

    host = (computer_element.text or "").strip()
    if not host:
        raise ValueError("Windows Security event is missing its computer name.")

    return {
        "host": host,
        "source": source,
        "source_event_id": f"{channel}:{record_id}",
        "event_id": event_id,
        "timestamp": event_time.isoformat(),
        "details": details,
        "account": account.strip(),
        "source_ip": source_ip,
        "logon_type": logon_type,
    }


def _read_recent_events(limit):
    try:
        import pywintypes
        import win32evtlog
    except ImportError as error:
        raise SecurityLogImportError(
            "The Windows pywin32 event-log package is not installed in this Python environment."
        ) from error

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    events = []
    for channel, source in WINDOWS_CHANNELS:
        event_ids = sorted(WINDOWS_EVENT_IDS_BY_SOURCE[source])
        event_filter = "*[System[(" + " or ".join(
            f"EventID={event_id}" for event_id in event_ids
        ) + ")]]"
        try:
            query = win32evtlog.EvtQuery(channel, flags, event_filter)
            event_handles = win32evtlog.EvtNext(query, limit, 1000, 0)
            events.extend(
                _parse_event(
                    win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml),
                    channel,
                    source,
                )
                for event in event_handles
            )
        except pywintypes.error as error:
            if channel == SECURITY_CHANNEL:
                raise SecurityLogImportError(
                    f"Could not read Windows Security channel {channel}: {error}"
                ) from error
            logger.warning("Could not read optional Windows event channel %s: %s", channel, error)
        except (ElementTree.ParseError, ValueError) as error:
            raise SecurityLogImportError(
                f"Could not parse an event from Windows channel {channel}: {error}"
            ) from error

    events.sort(key=lambda event: parse_datetime(event["timestamp"]), reverse=True)
    return events[:limit]


def _read_recent_source_events(source, limit):
    channels = [channel for channel, channel_source in WINDOWS_CHANNELS if channel_source == source]
    if not channels:
        raise SecurityLogImportError(f"Unknown Windows event source: {source}.")

    try:
        import pywintypes
        import win32evtlog
    except ImportError as error:
        raise SecurityLogImportError(
            "The Windows pywin32 event-log package is not installed in this Python environment."
        ) from error

    event_ids = sorted(WINDOWS_EVENT_IDS_BY_SOURCE[source])
    event_filter = "*[System[(" + " or ".join(
        f"EventID={event_id}" for event_id in event_ids
    ) + ")]]"
    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    events = []
    for channel in channels:
        try:
            query = win32evtlog.EvtQuery(channel, flags, event_filter)
            event_handles = win32evtlog.EvtNext(query, limit, 1000, 0)
            events.extend(
                _parse_event(
                    win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml),
                    channel,
                    source,
                )
                for event in event_handles
            )
        except pywintypes.error as error:
            raise SecurityLogImportError(
                f"Could not read Windows {source} events from {channel}: {error}"
            ) from error
        except (ElementTree.ParseError, ValueError) as error:
            raise SecurityLogImportError(
                f"Could not parse a Windows {source} event from {channel}: {error}"
            ) from error

    events.sort(key=lambda event: parse_datetime(event["timestamp"]), reverse=True)
    return events[:limit]


def import_recent_windows_security_events():
    events = _read_recent_events(MAX_EVENTS)
    if not events:
        return 0, 0

    created_count, _duplicate_count = ingest_host_events({"events": events})
    return len(events), created_count


def import_recent_windows_source_events(source, limit=20):
    if source not in {"WindowsFirewall", "WindowsDefender"}:
        raise ValueError("Only WindowsFirewall and WindowsDefender can be refreshed separately.")

    events = _read_recent_source_events(source, limit)
    if not events:
        return 0, 0

    created_count, _duplicate_count = ingest_host_events({"events": events})
    return len(events), created_count
