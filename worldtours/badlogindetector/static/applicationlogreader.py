from collections import Counter
import win32evtlog


def get_top_events(log_type="Application", num_top=10):
  server = "localhost"
  handle = win32evtlog.OpenEventLog(server, log_type)

  flags = (
      win32evtlog.EVENTLOG_BACKWARDS_READ
      | win32evtlog.EVENTLOG_SEQUENTIAL_READ
  )

  event_ids = []
  total_read = 0

  while True:
    events = win32evtlog.ReadEventLog(handle, flags, 0)
    if not events:
      break
    for event in events:
      # Mask the event ID to get the lower 16 bits standard ID
      event_ids.append(event.EventID & 0xFFFF)
    total_read += len(events)

  counter = Counter(event_ids)
  return counter.most_common(num_top), total_read


if __name__ == "__main__":
  top_logs, total = get_top_events("Application", 10)
  print(f"Scanned {total} total events. Top 10 Event IDs:")
  for event_id, count in top_logs:
    print(f"Event ID {event_id}: {count} times")
