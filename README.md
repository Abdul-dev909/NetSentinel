# NetSentinel

A Python-based network security tool that scans your local WiFi network, identifies connected devices, checks for open ports, and pulls real CVE vulnerabilities from the National Vulnerability Database (NVD).

Built this as a learning project to understand how network scanning and vulnerability assessment actually works under the hood.

---

## What it does

- Discovers all devices on your network using ARP scanning (more reliable than ping)
- Identifies device manufacturers using MAC address lookup
- Measures latency for each device
- Scans 13 common ports and flags risky ones
- Fetches real CVE vulnerabilities from NVD for any open ports found
- Generates a dark-themed HTML report with everything in one place

---

## Screenshots

> Add your terminal output screenshot and HTML report screenshot here

---

## Requirements

- Python 3.x
- Npcap (Windows only) — download from https://npcap.com

Install dependencies:
```bash
pip install scapy requests rich
```

---

## How to run

Clone the repo and run the scanner:
```bash
git clone https://github.com/Abdul-dev909/NetSentinel
cd wifi-security-scanner
python scanner.py
```

> Make sure to run as Administrator on Windows — ARP scanning requires elevated privileges.

---

## Ports scanned

| Port | Service | Risk Level |
|------|---------|------------|
| 21 | FTP | Risky |
| 22 | SSH | Risky |
| 23 | Telnet | Danger |
| 25 | SMTP | Risky |
| 80 | HTTP | Normal |
| 443 | HTTPS | Normal |
| 445 | SMB | Danger |
| 554 | RTSP | Risky |
| 1433 | MSSQL | Danger |
| 3306 | MySQL | Danger |
| 3389 | RDP | Danger |
| 8080 | HTTP-Alt | Risky |
| 8443 | HTTPS-Alt | Risky |

---

## CVE Integration

For every open port found, the tool queries the [NVD API](https://nvd.nist.gov/) and returns the top 3 known CVEs — with CVSS score, severity rating, and a direct link to the full vulnerability details. No API key required.

---

## Output

**Terminal** — live scan output with color-coded risk levels, device table, security warnings, and top CVEs found.

**HTML Report** — automatically saved to your project folder after every scan. Includes device cards, security warnings table, and full CVE report with clickable links.

---

## Legal

This tool is intended for use on networks you own or have explicit permission to scan. Scanning someone else's network without permission is illegal. Always use responsibly.

---

## Tech stack

- `scapy` — ARP scanning and packet crafting
- `requests` — MAC vendor lookup and NVD API
- `rich` — terminal formatting and tables
- `socket` — port scanning and hostname resolution
- `subprocess` — ping and ARP cache
- `threading` — parallel scanning for speed

---

## What I learned

Going into this I knew basic Python but had no idea how network scanning actually worked. Building this taught me how ARP works at a protocol level, what CVEs and CVSS scores actually mean, why open ports are a security risk, and how tools like Nmap do what they do under the hood.

Still a lot to learn but this was a good start.
