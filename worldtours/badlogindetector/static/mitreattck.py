from flask import Flask, render_template
import requests


# copy MITRE ATT&CK data from the official MITRE repository and serve it through a Flask application

import requests
from stix2 import MemoryStore

url = 'https://githubusercontent.com'
stix_json = requests.get(url).json()
src = MemoryStore(stix_data=stix_json['objects'])





# End of Copy


app = Flask(__name__)

# Official MITRE ATT&CK STIX data URL
MITRE_STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

def fetch_mitre_data():
    try:
        response = requests.get(MITRE_STIX_URL, timeout=10)
        response.raise_for_status()
        data = response.json()
        
        techniques = []
        for obj in data.get("objects", []):
            # Filter for active attack techniques
            if obj.get("type") == "attack-pattern" and not obj.get("x_mitre_is_subtechnique", False):
                
                # Extract external IDs (e.g., T1059)
                external_id = "N/A"
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack":
                        external_id = ref.get("external_id", "N/A")
                        break
                
                # Extract tactics (phases)
                tactics = [phase.get("phase_name").replace("-", " ").title() 
                           for phase in obj.get("kill_chain_phases", [])]
                
                techniques.append({
                    "id": external_id,
                    "name": obj.get("name"),
                    "tactics": ", ".join(tactics) if tactics else "Unknown",
                    "description": obj.get("description", "No description available.")[:200] + "..."
                })
        
        # Sort techniques by their MITRE ID
        return sorted(techniques, key=lambda x: x["id"])
    except Exception as e:
        print(f"Error fetching MITRE data: {e}")
        return []

@app.route("/")
def home():
    threat_feed = fetch_mitre_data()
    return render_template("home.html", feed=threat_feed)

if __name__ == "__main__":
    app.run(debug=True)
