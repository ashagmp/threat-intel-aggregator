import requests

def fetch_cisa_alerts():
    try:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        response = requests.get(url, timeout=10)
        data = response.json()
        threats = []
        vulns = data.get("vulnerabilities", [])
        vulns_sorted = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)
        for item in vulns_sorted[:20]:
            threats.append({
                "source": "CISA KEV",
                "type": "Exploited CVE",
                "indicator": item.get("cveID", "N/A"),
                "threat": item.get("vulnerabilityName", "N/A"),
                "status": item.get("requiredAction", "N/A")[:60],
                "date": item.get("dateAdded", "N/A")
            })
        return threats
    except Exception as e:
        print(f"CISA error: {e}")
        return []

def fetch_all_threats():
    threats = []
    threats.extend(fetch_cisa_alerts())
    return threats
