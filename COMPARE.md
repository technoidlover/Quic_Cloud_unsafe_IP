# IP Security Tools Comparison

This file gives a short, icon-free comparison of the three IP checking tools included in this repository.

Quick comparison:

| Criterion | VirusTotal | AbuseIPDB | AlienVault OTX |
|-----------|------------|-----------|----------------|
| Speed | Slow (rate-limited) | Fast | Very fast |
| Time for 154 IPs (free tier) | ~40 min | ~2-3 min | ~10-15 s |
| Limits | 4 requests/min | ~1000/day | No API required |
| API key | Required | Required | Not required |
| Detail level | Highest | High | Moderate |

Recommendations:

- For the fastest scan use `check_ip_alienvault.py` (no API key needed).
- For detailed abuse scores use `check_ip_abuseipdb.py` (requires API key).
- For the most sources and investigative detail use `check_ip_virustotal.py` (API key, rate-limited).

Install dependencies:

```bash
pip install -r requirements.txt
```

Output files from runs (examples):

- `alienvault_report.json` / `alienvault_report.txt`
- `abuseipdb_report.json` / `abuseipdb_report.txt`
- `virustotal_report.json` / `virustotal_report.txt`

Notes:

- Use AlienVault for quick monitoring of the provided quic.cloud IP list.
- Use AbuseIPDB or VirusTotal for deeper investigation on suspicious IPs.

Version: 1.0
Updated: 2026-02-09
