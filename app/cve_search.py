import requests
import os
from dotenv import load_dotenv

load_dotenv()

NVD_API_KEY = os.getenv("NVD_API_KEY")
BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def search_cves(keyword=None, severity=None):
    headers = {"apiKey": NVD_API_KEY}
    params = {"resultsPerPage": 20}

    if keyword:
        params["keywordSearch"] = keyword

    if severity:
        params["cvssV3Severity"] = severity.upper()

    try:
        response = requests.get(BASE_URL, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        data = response.json()

        cves = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "N/A")
            description = cve.get("descriptions", [{}])[0].get("value", "No description")

            metrics = cve.get("metrics", {})
            cvss_data = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
            if cvss_data:
                severity_val = cvss_data[0].get("cvssData", {}).get("baseSeverity", "N/A")
                score = cvss_data[0].get("cvssData", {}).get("baseScore", "N/A")
            else:
                severity_val = "N/A"
                score = "N/A"

            cves.append({
                "id": cve_id,
                "description": description,
                "severity": severity_val,
                "score": score
            })

        return cves

    except requests.exceptions.RequestException as e:
        return {"error": str(e)}
