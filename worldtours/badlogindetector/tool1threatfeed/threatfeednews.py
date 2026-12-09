import csv
import logging
from itertools import islice
import urllib.request

FEED_URL = "https://urlhaus.abuse.ch/downloads/csv_recent/"
FEED_LIMIT = 20
logger = logging.getLogger(__name__)


def fetch_threat_feed():
    request = urllib.request.Request(
          FEED_URL,
          headers={"User-Agent": "LightweightSIEM URLhaus feed reader"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
          lines = _csv_data_lines(response)
          reader = csv.DictReader(lines)
          entries = []

          for row in islice(reader, FEED_LIMIT):
              entry_id = row.get("id", "").strip()
              indicator = row.get("url", "").strip()
              if not entry_id.isdecimal() or not indicator:
                  continue
              entries.append(
                  {
                      "id": entry_id,
                      "dateadded": row.get("dateadded", "").strip(),
                      "url": indicator,
                      "url_status": row.get("url_status", "").strip(),
                      "threat": row.get("threat", "").strip(),
                      "tags": row.get("tags", "").strip(),
                  }
              )

    if not entries:
          raise ValueError("URLhaus returned no valid recent URL entries.")
    return entries


def _csv_data_lines(response):
    header_found = False
    for raw_line in response:
          line = raw_line.decode("utf-8-sig").strip()
          if not line:
              continue
          if line.startswith("#"):
              line = line.lstrip("#").strip()
              if not line.startswith("id,dateadded,url,"):
                  continue
              header_found = True
          elif not header_found:
              raise ValueError("URLhaus CSV is missing its expected header.")
          yield line

    if not header_found:
          raise ValueError("URLhaus CSV is missing its expected header.")