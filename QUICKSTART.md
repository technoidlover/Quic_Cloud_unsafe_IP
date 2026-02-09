# QUICK START

1) Install dependencies:

```bash
pip install -r requirements.txt
```

2) Quick scan (no API key required):

```bash
python check_ip_alienvault.py
```

3) For more details (requires API key):

AbuseIPDB:
```bash
python check_ip_abuseipdb.py
# provide API key when prompted
```

VirusTotal:
```bash
python check_ip_virustotal.py
# provide API key when prompted
```

Output files (examples):

- `alienvault_report.txt`, `alienvault_report.json`
- `abuseipdb_report.txt`, `abuseipdb_report.json`
- `virustotal_report.txt`, `virustotal_report.json`

Recommendation:

- Use `check_ip_alienvault.py` for a fast scan of the supplied quic.cloud IP list.
- Use AbuseIPDB or VirusTotal only for deeper analysis of suspicious IPs.
