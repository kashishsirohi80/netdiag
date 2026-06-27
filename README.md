# NetDiag - Network Diagnostics Tool

A Python-based CLI tool for real-time network diagnostics. Built to apply and demonstrate core networking concepts including TCP/IP, ICMP, DNS resolution, port scanning, and route tracing — all from the command line with zero external dependencies.

---

## Features

| Feature | Description |
|---|---|
| **Host Scanner** | Scan an entire subnet and identify live hosts with latency |
| **Latency Monitor** | Continuously ping a host and track min/max/avg/jitter stats |
| **Traceroute** | Trace the hop-by-hop path packets take to a destination |
| **DNS Lookup** | Forward and reverse DNS resolution (IPv4 + IPv6) |
| **Port Scanner** | Check 17 common ports (SSH, HTTP, HTTPS, RDP, MySQL...) |
| **Report Export** | Save results as structured JSON and human-readable TXT |

---

## Screenshots

### DNS Lookup — Forward and reverse resolution
![DNS Lookup](screenshots/dns.png)

### Port Scanner — Detect open services on a host
![Port Scanner](screenshots/ports.png)

### Latency Monitor — Real-time ping stats with 0% packet loss
![Latency Monitor](screenshots/latency.png)

### Traceroute — Hop-by-hop path with latency stats
![Traceroute](screenshots/traceroute.png)

---

## Tech Stack

- **Language:** Python 3.x
- **Libraries:** All standard library — `socket`, `subprocess`, `threading`, `ipaddress`, `argparse`, `json`, `logging`, `concurrent.futures`
- **No external packages required**

---

## Networking Concepts Applied

This project was built to understand and apply the following networking fundamentals:

- **ICMP (Internet Control Message Protocol)** — Used by ping and traceroute to test host reachability and measure round-trip time
- **TCP/IP** — Port scanner uses TCP connection attempts to determine if services are listening on a host
- **DNS Resolution** — Forward lookup (hostname to IP) and reverse lookup (IP to hostname) using the socket library
- **Subnetting** — Host scanner accepts CIDR notation (e.g. `192.168.1.0/24`) and uses Python's `ipaddress` module to enumerate valid hosts
- **Traceroute / TTL** — Each hop in a traceroute represents a router decrementing the TTL field; when TTL hits 0 the router sends back an ICMP Time Exceeded message
- **Port States** — A port is open if a TCP connection succeeds, closed if refused, or filtered if it times out (common with firewalls)
- **Packet Loss & Jitter** — Latency monitor calculates jitter (variation in delay) which is a key metric for network quality

---

## Installation

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/netdiag.git
cd netdiag

# No pip install needed — pure standard library
python netdiag.py --help
```

> **Windows users:** Run `$env:PYTHONIOENCODING="utf-8"` in PowerShell before running the tool to ensure correct character display.

---

## Usage

```bash
# DNS lookup — resolve a hostname to IP (forward + reverse)
python netdiag.py --dns google.com

# Latency monitor — ping 10 times, alert if latency > 150ms
python netdiag.py --ping 8.8.8.8 --count 10 --alert 150

# Traceroute — show every router hop to destination
python netdiag.py --traceroute google.com

# Port scan — check 17 common ports on a host
python netdiag.py --ports github.com

# Subnet scan — find all live hosts in a network
python netdiag.py --scan 192.168.1.0/24

# Full diagnostics — run all features and save a report
python netdiag.py --full google.com --report
```

### All Options

```
--scan SUBNET        Scan all hosts in a subnet (e.g. 192.168.1.0/24)
--ping HOST          Monitor latency to a host
--count N            Number of pings (default: 10)
--interval N         Seconds between pings (default: 1.0)
--alert MS           Latency alert threshold in ms (default: 200)
--traceroute HOST    Trace route to a host
--dns HOST           DNS lookup for a hostname or IP
--ports HOST         Scan common ports on a host
--full HOST          Run all diagnostics on a host
--report             Export results to reports/ folder (JSON + TXT)
--workers N          Max concurrent threads (default: 100)
```

---

## Report Export

Running with `--report` creates two files in the `reports/` folder:

- `netdiag_report_TIMESTAMP.json` — structured data for programmatic use
- `netdiag_report_TIMESTAMP.txt` — human-readable summary

Example TXT output:
```
============================================================
        NetDiag - Network Diagnostics Report
============================================================
  Generated : 2026-06-27T17:53:00

DNS LOOKUP - google.com
----------------------------------------
  Forward : google.com -> 142.250.182.110
  Reverse : 142.250.182.110 -> iu-in-f110.1e100.net

PORT SCAN - google.com
----------------------------------------
  Open ports : 2
  80        HTTP
  443       HTTPS
============================================================
```

---

## Project Structure

```
netdiag/
├── netdiag.py        # Main tool — all features in one file
├── requirements.txt  # No external dependencies
├── reports/          # Auto-created when --report is used
└── screenshots/      # Terminal output screenshots
```

---

## What I Learned

Building this tool gave me hands-on experience with:

- How DNS resolution actually works at the socket level
- Why traceroute hop 3 shows `* * *` — firewalls dropping ICMP TTL-exceeded replies
- The difference between TCP connection refused (port closed) vs timeout (port filtered by firewall)
- How threading dramatically speeds up subnet scanning — 100 concurrent pings vs sequential
- Real-world latency characteristics: jitter matters as much as average latency for network quality

---

## Future Improvements

- [ ] Add bandwidth estimation between two hosts
- [ ] SNMP polling for network device monitoring  
- [ ] Web dashboard for visualising scan results
- [ ] Scheduled monitoring with email/Slack alerts
- [ ] CIDR range support for port scanner

---

## Author

**Kashish Sirohi**  
B.Tech Computer Science — Dr. A.P.J. Abdul Kalam Technical University  
[LinkedIn](https://linkedin.com/in/kashish-sirohi) · [GitHub](https://github.com/kashishsirohi80)