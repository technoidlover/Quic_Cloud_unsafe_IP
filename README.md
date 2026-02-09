# IP Check Tools (quic.cloud list)

This repository contains simple Python scripts to check a list of IPs using several public threat-intelligence services.

Important: the provided `iplist.txt` contains IP addresses obtained from quic.cloud (source: https://quic.cloud/ips). Use these tools only for monitoring and analysis purposes.

Files included:

- `check_ip_alienvault.py` - fast checks using AlienVault OTX (no API key required)
- `check_ip_abuseipdb.py` - checks using AbuseIPDB (requires API key, free tier available)
- `check_ip_virustotal.py` - checks using VirusTotal (requires API key, rate-limited)
- `iplist.txt` - IP list (from quic.cloud/ips)
- `requirements.txt` - Python dependency (`requests`)
- `QUICKSTART.md` - quick instructions
- `COMPARE.md` - brief comparison of tools

Quick usage (recommended fast check):

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Run AlienVault quick check:
```bash
python check_ip_alienvault.py
```

Notes:
- AlienVault OTX is suitable for a quick scan of the list (no API key).
- AbuseIPDB provides an abuse score and other metadata; obtain a free API key at https://www.abuseipdb.com/register if you want more details.
- VirusTotal provides the most sources but is rate-limited on the free tier.

Report:
- A simple report for this quic.cloud IP list has been added as `quic_cloud_report.txt`.

License and privacy:
- Only scan IPs you are allowed to monitor. Do not share API keys publicly.

--
Version: 1.0
Updated: 2026-02-09
