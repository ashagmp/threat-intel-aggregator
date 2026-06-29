# Threat Intelligence Aggregator

A SOC analyst dashboard for aggregating and analyzing cyber threat intelligence from public sources.

## Features
- CVE search and severity filtering (NVD API)
- Real-time threat feed dashboard
- Trend visualization
- Bookmark system for saving threats
- PDF report export
- Email alerts

## Tech Stack
- Python 3 + Flask
- SQLite
- HTML/CSS/JavaScript
- NVD API, VirusTotal API

## Setup
```bash
git clone https://github.com/ashagmp/threat-intel-aggregator
cd threat-intel-aggregator
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python run.py
```

## Author
Ashag MP — SOC Analyst in Training
