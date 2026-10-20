import json
import urllib.request

# Free public threat feed (URLhaus recent malicious URLs text feed)
FEED_URL = "https://abuse.ch"


def fetch_threat_feed():
  print(f"[-] Fetching data from {FEED_URL}...")
  try:
    req = urllib.request.Request(
        FEED_URL, headers={"User-Agent": "Python-ThreatIntel-Client"}
    )
    with urllib.request.urlopen(req) as response:
      lines = response.read().decode("utf-8").splitlines()

    print(f"[+] Successfully fetched data. Parsing indicators...\n")
    count = 0
    for line in lines:
      # Skip comment lines in URLhaus format
      if line.startswith("#") or not line.strip():
        continue

      # Print first 20 active malicious entries to console
      if count < 20:
        print(f"[ALERT] Malicious Indicator: {line.strip()}")
        count += 1
      else:
        break

    print(f"\n[+] Displayed first {count} indicators from the feed.")

  except Exception as e:
    print(f"[ERROR] Failed to fetch feed: {e}")


if __name__ == "__main__":
  fetch_threat_feed()


# For demonstration purposes, you can run this script to fetch and display the first 20 malicious indicators from the URLhaus feed.
# Comment out this section until you fix the code.

from badlogindetector.models import ThreatFeed

def fetch_and_store_threat_feed():

  qs = ThreatFeed.objects.filter(active=True).order_by('-created_at')[:20]
  response_data = []
  for obj in qs:
# Serialize our django data into python dicts
# we could use django rest framwork
# or django ninja
# or django model to dict
# or pydantic 

    response_data.append({
      "indicator": obj.indicator,
      "description": obj.description,
      "created_at": obj.created_at.strftime("%Y-%m-%d %H:%M:%S"),
    })
  return response_data

def fetch_and_store_threat_feed(document_id:int):
  obj = ThreatFeed.objects.get(id=document_id, active=True)
  response_data = {
     "id": obj.id,
      "indicator": obj.indicator,
      "description": obj.description,
      "created_at": obj.created_at.strftime("%Y-%m-%d %H:%M:%S"),
    }
  return response_data