from xml.etree import ElementTree

from django.db import IntegrityError, transaction
from django.utils.dateparse import parse_datetime

from .models import Alert

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SYSMON_SOURCE = "Sysmon"
MAX_EVENTS = 20
SYSMON_NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class SysmonImportError(Exception):
    pass


def _parse_event(event_xml):
    root = ElementTree.fromstring(event_xml)
    system = root.find(f"{SYSMON_NAMESPACE}System")
    if system is None:
        raise ValueError("Sysmon event is missing its System element.")

    event_id_element = system.find(f"{SYSMON_NAMESPACE}EventID")
    record_id_element = system.find(f"{SYSMON_NAMESPACE}EventRecordID")
    computer_element = system.find(f"{SYSMON_NAMESPACE}Computer")
    time_element = system.find(f"{SYSMON_NAMESPACE}TimeCreated")
    if event_id_element is None or record_id_element is None or computer_element is None:
        raise ValueError("Sysmon event is missing required identifying fields.")

    event_data = {}
    data_element = root.find(f"{SYSMON_NAMESPACE}EventData")
    if data_element is not None:
        for data in data_element.findall(f"{SYSMON_NAMESPACE}Data"):
            name = data.get("Name")
            if name:
                event_data[name] = data.text or ""

    try:
        event_id = int(event_id_element.text or "")
        record_id = record_id_element.text or ""
    except ValueError as error:
        raise ValueError("Sysmon event has an invalid event or record ID.") from error
    if not record_id.isdecimal():
        raise ValueError("Sysmon event has an invalid record ID.")

    process_id = event_data.get("ProcessId", "")
    if not process_id.isdecimal():
        process_id = "0"
    image = event_data.get("Image", "").strip()
    if not image:
        raise ValueError("Sysmon event is missing its Image field.")

    event_time = None
    if time_element is not None:
        event_time = parse_datetime(time_element.get("SystemTime", ""))

    return {
        "machine": (computer_element.text or "unknown")[:64],
        "record_id": record_id,
        "event_id": str(event_id),
        "event_time": event_time,
        "pid": int(process_id),
        "threat_description": image[-10:],
    }


def _read_recent_events(limit):
    try:
        import pywintypes
        import win32evtlog
    except ImportError as error:
        raise SysmonImportError(
            "The Windows pywin32 event-log package is not installed in this Python environment."
        ) from error

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    try:
        query = win32evtlog.EvtQuery(
            SYSMON_CHANNEL,
            flags,
            "*[EventData[Data[@Name='Image']]]",
        )
        event_handles = win32evtlog.EvtNext(query, limit, 1000, 0)
        return [
            _parse_event(win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml))
            for event in event_handles
        ]
    except (pywintypes.error, ElementTree.ParseError, ValueError) as error:
        raise SysmonImportError(
            f"Could not read Sysmon channel {SYSMON_CHANNEL}: {error}"
        ) from error


def import_recent_sysmon_events():
    events = _read_recent_events(MAX_EVENTS)
    created_count = 0

    for event in events:
        try:
            with transaction.atomic():
                _, created = Alert.objects.get_or_create(
                    machine=event["machine"],
                    source=SYSMON_SOURCE,
                    source_event_id=event["record_id"],
                    defaults={
                        "threat_description": event["threat_description"],
                        "pid": event["pid"],
                        "event_id": event["event_id"],
                        "event_time": event["event_time"],
                    },
                )
        except IntegrityError:
            created = False
        if created:
            created_count += 1

    return len(events), created_count
