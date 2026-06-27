"""
NetDiag - Network Diagnostics Tool
------------------------------------
Features:
  - Host/subnet scanner
  - Traceroute
  - Latency monitor
  - DNS lookup
  - Port scanner
  - Report export (JSON + TXT)

Usage:
  python netdiag.py --scan 192.168.1.0/24
  python netdiag.py --ping google.com --count 10
  python netdiag.py --traceroute google.com
  python netdiag.py --dns google.com
  python netdiag.py --ports 192.168.1.1
  python netdiag.py --scan 192.168.1.0/24 --report
  python netdiag.py --full google.com --report
"""

import argparse
import ipaddress
import json
import logging
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ─────────────────────────────────────────────
# Logging setup
# ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("netdiag")

# ─────────────────────────────────────────────
# Colours (terminal)
# ─────────────────────────────────────────────
class C:
    GREEN  = "\033[92m"
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def ok(msg):   return f"{C.GREEN}[OK]  {msg}{C.RESET}"
def err(msg):  return f"{C.RED}[FAIL]  {msg}{C.RESET}"
def warn(msg): return f"{C.YELLOW}[WARN]  {msg}{C.RESET}"
def info(msg): return f"{C.CYAN}->  {msg}{C.RESET}"
def hdr(msg):  return f"\n{C.BOLD}{C.CYAN}{'─'*50}\n  {msg}\n{'─'*50}{C.RESET}"

IS_WINDOWS = platform.system().lower() == "windows"

# ─────────────────────────────────────────────
# 1. HOST SCANNER
# ─────────────────────────────────────────────
def ping_host(ip: str, timeout: int = 1) -> dict:
    """
    Ping a single host. Returns dict with ip, alive, latency_ms.
    Uses the OS ping command so no root/admin is needed.
    """
    ip = str(ip)
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip]

    start = time.time()
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 1,
        )
        elapsed = round((time.time() - start) * 1000, 2)
        alive = result.returncode == 0
    except subprocess.TimeoutExpired:
        elapsed = None
        alive = False

    return {"ip": ip, "alive": alive, "latency_ms": elapsed if alive else None}


def scan_subnet(subnet: str, max_workers: int = 100) -> list:
    """
    Scan all hosts in a subnet concurrently.
    Example subnet: '192.168.1.0/24'
    """
    print(hdr(f"Host Scanner - {subnet}"))
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError as e:
        print(err(f"Invalid subnet: {e}"))
        return []

    hosts = list(network.hosts())
    print(info(f"Scanning {len(hosts)} hosts with {max_workers} threads…\n"))

    results = []
    alive_count = 0
    lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(ping_host, str(h)): str(h) for h in hosts}
        for future in as_completed(futures):
            r = future.result()
            with lock:
                results.append(r)
                if r["alive"]:
                    alive_count += 1
                    print(ok(f"{r['ip']:<18} - {r['latency_ms']} ms"))

    results.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
    dead = len(results) - alive_count
    print(f"\n  Total: {len(hosts)}  |  {C.GREEN}Alive: {alive_count}{C.RESET}  |  {C.RED}Dead/filtered: {dead}{C.RESET}\n")
    return results


# ─────────────────────────────────────────────
# 2. LATENCY MONITOR
# ─────────────────────────────────────────────
def monitor_latency(host: str, count: int = 10, interval: float = 1.0,
                    alert_ms: float = 200.0) -> dict:
    """
    Ping a host `count` times at `interval` seconds.
    Alerts if latency exceeds alert_ms threshold.
    """
    print(hdr(f"Latency Monitor - {host}"))
    print(info(f"Sending {count} pings, interval={interval}s, alert threshold={alert_ms}ms\n"))

    samples = []
    lost = 0

    for i in range(1, count + 1):
        r = ping_host(host)
        ts = datetime.now().strftime("%H:%M:%S")

        if r["alive"]:
            ms = r["latency_ms"]
            samples.append(ms)
            if ms > alert_ms:
                line = warn(f"[{ts}] Ping {i:>3}/{count}  {ms:>8.2f} ms  ← HIGH LATENCY")
            else:
                line = ok(f"[{ts}] Ping {i:>3}/{count}  {ms:>8.2f} ms")
        else:
            lost += 1
            line = err(f"[{ts}] Ping {i:>3}/{count}  {'timeout':>11}")

        print(line)
        if i < count:
            time.sleep(interval)

    loss_pct = round(lost / count * 100, 1)
    stats = {}
    if samples:
        stats = {
            "min_ms":  round(min(samples), 2),
            "max_ms":  round(max(samples), 2),
            "avg_ms":  round(sum(samples) / len(samples), 2),
            "jitter_ms": round(max(samples) - min(samples), 2),
        }
        print(f"""
  ┌─ Stats ──────────────────────────────┐
  │  Min     : {stats['min_ms']:>8.2f} ms                │
  │  Max     : {stats['max_ms']:>8.2f} ms                │
  │  Avg     : {stats['avg_ms']:>8.2f} ms                │
  │  Jitter  : {stats['jitter_ms']:>8.2f} ms                │
  │  Loss    : {loss_pct:>7.1f} %                 │
  └──────────────────────────────────────┘""")
    else:
        print(err("100% packet loss - host unreachable"))

    return {
        "host": host, "count": count, "lost": lost,
        "loss_pct": loss_pct, "samples_ms": samples, **stats
    }


# ─────────────────────────────────────────────
# 3. TRACEROUTE
# ─────────────────────────────────────────────
def traceroute(host: str, max_hops: int = 30) -> list:
    """
    Run traceroute/tracert and parse the output hop by hop.
    """
    print(hdr(f"Traceroute - {host}"))

    if IS_WINDOWS:
        cmd = ["tracert", "-d", "-h", str(max_hops), host]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), host]

    print(info(f"Tracing route to {host} (max {max_hops} hops)…\n"))
    print(f"  {'Hop':<5} {'Address':<20} {'Latency'}")
    print(f"  {'─'*5} {'─'*20} {'─'*15}")

    hops = []
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue

            # Try to pull hop number + IP from the line
            parts = line.split()
            if not parts:
                continue

            # First token should be the hop number
            try:
                hop_num = int(parts[0])
            except ValueError:
                continue

            # Find an IP address in the parts
            ip_addr = "*"
            latency = "*"
            for p in parts[1:]:
                try:
                    ipaddress.ip_address(p)
                    ip_addr = p
                    break
                except ValueError:
                    pass

            # Find latency - first token ending with "ms"
            for j, p in enumerate(parts[1:]):
                if p.lower() == "ms" and j > 0:
                    try:
                        latency = f"{float(parts[1:][j-1]):.2f} ms"
                    except ValueError:
                        pass
                    break
                if p.endswith("ms"):
                    try:
                        latency = f"{float(p.replace('ms','')):.2f} ms"
                    except ValueError:
                        pass
                    break

            hop = {"hop": hop_num, "ip": ip_addr, "latency": latency}
            hops.append(hop)

            marker = ""
            if ip_addr == "*":
                marker = warn(f"  {hop_num:<5} {'* * *':<20} timeout")
            else:
                marker = ok(f"  {hop_num:<5} {ip_addr:<20} {latency}")
            print(marker)

        proc.wait()

    except FileNotFoundError:
        print(err("traceroute/tracert not found. Install it: sudo apt install traceroute"))

    print()
    return hops


# ─────────────────────────────────────────────
# 4. DNS LOOKUP
# ─────────────────────────────────────────────
def dns_lookup(host: str) -> dict:
    """
    Forward + reverse DNS lookup, plus common record info.
    """
    print(hdr(f"DNS Lookup - {host}"))
    result = {"query": host, "forward": [], "reverse": {}, "errors": []}

    # Forward lookup (hostname -> IPs)
    print(info("Forward lookup (hostname -> IP)…"))
    try:
        addr_infos = socket.getaddrinfo(host, None)
        ips = list({ai[4][0] for ai in addr_infos})  # deduplicate
        result["forward"] = ips
        for ip in ips:
            family = "IPv6" if ":" in ip else "IPv4"
            print(ok(f"  {host} -> {ip}  ({family})"))
    except socket.gaierror as e:
        msg = f"Forward lookup failed: {e}"
        result["errors"].append(msg)
        print(err(msg))

    # Reverse lookup (IP -> hostname)
    print(info("\nReverse lookup (IP -> hostname)…"))
    for ip in result["forward"]:
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            result["reverse"][ip] = hostname
            print(ok(f"  {ip} -> {hostname}"))
        except socket.herror:
            result["reverse"][ip] = "no PTR record"
            print(warn(f"  {ip} -> no PTR record"))

    # Check if host is already an IP (reverse only)
    if not result["forward"]:
        try:
            ipaddress.ip_address(host)
            print(info("Input looks like an IP - trying reverse only…"))
            try:
                hostname = socket.gethostbyaddr(host)[0]
                result["reverse"][host] = hostname
                print(ok(f"  {host} -> {hostname}"))
            except socket.herror:
                print(warn(f"  {host} -> no PTR record"))
        except ValueError:
            pass

    print()
    return result


# ─────────────────────────────────────────────
# 5. PORT SCANNER
# ─────────────────────────────────────────────
COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}

def scan_port(host: str, port: int, timeout: float = 0.5) -> dict:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "service": COMMON_PORTS.get(port, "unknown"), "state": "open"}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return {"port": port, "service": COMMON_PORTS.get(port, "unknown"), "state": "closed"}


def scan_ports(host: str, ports: list = None, max_workers: int = 50) -> list:
    """
    Scan common ports on a host concurrently.
    """
    print(hdr(f"Port Scanner - {host}"))
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    # Resolve hostname to IP first
    try:
        ip = socket.gethostbyname(host)
        if ip != host:
            print(info(f"Resolved {host} -> {ip}\n"))
    except socket.gaierror:
        print(err(f"Cannot resolve {host}"))
        return []

    print(info(f"Scanning {len(ports)} ports…\n"))
    print(f"  {'Port':<8} {'Service':<14} {'State'}")
    print(f"  {'─'*8} {'─'*14} {'─'*10}")

    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(scan_port, ip, p): p for p in ports}
        for future in as_completed(futures):
            r = future.result()
            results.append(r)
            if r["state"] == "open":
                print(ok(f"  {r['port']:<8} {r['service']:<14} OPEN"))

    results.sort(key=lambda x: x["port"])
    open_ports = [r for r in results if r["state"] == "open"]
    print(f"\n  Open ports: {C.GREEN}{len(open_ports)}{C.RESET} / {len(ports)} scanned\n")
    return results


# ─────────────────────────────────────────────
# 6. REPORT EXPORT
# ─────────────────────────────────────────────
def export_report(data: dict, filename: str = None) -> str:
    """
    Save results as both JSON and a human-readable TXT report.
    """
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    if not filename:
        filename = f"netdiag_report_{ts}"

    os.makedirs("reports", exist_ok=True)

    # ── JSON ──
    json_path = f"reports/{filename}.json"
    data["generated_at"] = datetime.now().isoformat()
    with open(json_path, "w") as f:
        json.dump(data, f, indent=2)

    # ── TXT ──
    txt_path = f"reports/{filename}.txt"
    with open(txt_path, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("        NetDiag - Network Diagnostics Report\n")
        f.write("=" * 60 + "\n")
        f.write(f"  Generated : {data['generated_at']}\n\n")

        if "scan" in data:
            s = data["scan"]
            alive = [h for h in s["hosts"] if h["alive"]]
            f.write(f"HOST SCAN - {s['subnet']}\n")
            f.write("-" * 40 + "\n")
            f.write(f"  Hosts scanned : {len(s['hosts'])}\n")
            f.write(f"  Alive         : {len(alive)}\n")
            f.write(f"  Dead/filtered : {len(s['hosts']) - len(alive)}\n\n")
            for h in alive:
                f.write(f"  {h['ip']:<18}  {h['latency_ms']} ms\n")
            f.write("\n")

        if "latency" in data:
            lat = data["latency"]
            f.write(f"LATENCY MONITOR - {lat['host']}\n")
            f.write("-" * 40 + "\n")
            f.write(f"  Pings sent  : {lat['count']}\n")
            f.write(f"  Packet loss : {lat['loss_pct']}%\n")
            if lat.get("avg_ms"):
                f.write(f"  Min / Avg / Max : {lat['min_ms']} / {lat['avg_ms']} / {lat['max_ms']} ms\n")
                f.write(f"  Jitter      : {lat['jitter_ms']} ms\n")
            f.write("\n")

        if "traceroute" in data:
            tr = data["traceroute"]
            f.write(f"TRACEROUTE - {tr['host']}\n")
            f.write("-" * 40 + "\n")
            for hop in tr["hops"]:
                f.write(f"  {hop['hop']:<4}  {hop['ip']:<20}  {hop['latency']}\n")
            f.write("\n")

        if "dns" in data:
            dns = data["dns"]
            f.write(f"DNS LOOKUP - {dns['query']}\n")
            f.write("-" * 40 + "\n")
            for ip in dns["forward"]:
                f.write(f"  Forward : {dns['query']} -> {ip}\n")
            for ip, name in dns["reverse"].items():
                f.write(f"  Reverse : {ip} -> {name}\n")
            f.write("\n")

        if "ports" in data:
            pt = data["ports"]
            open_p = [p for p in pt["results"] if p["state"] == "open"]
            f.write(f"PORT SCAN - {pt['host']}\n")
            f.write("-" * 40 + "\n")
            f.write(f"  Open ports : {len(open_p)}\n")
            for p in open_p:
                f.write(f"  {p['port']:<8}  {p['service']}\n")
            f.write("\n")

        f.write("=" * 60 + "\n")
        f.write("  End of report\n")
        f.write("=" * 60 + "\n")

    print(hdr("Report Saved"))
    print(ok(f"JSON -> {json_path}"))
    print(ok(f"TXT  -> {txt_path}\n"))
    return txt_path


# ─────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="netdiag",
        description="NetDiag - Network Diagnostics Tool",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python netdiag.py --scan 192.168.1.0/24
  python netdiag.py --ping google.com --count 20 --interval 0.5
  python netdiag.py --traceroute 8.8.8.8
  python netdiag.py --dns github.com
  python netdiag.py --ports 192.168.1.1
  python netdiag.py --full google.com --report
        """
    )
    p.add_argument("--scan",       metavar="SUBNET",  help="Scan all hosts in a subnet, e.g. 192.168.1.0/24")
    p.add_argument("--ping",       metavar="HOST",    help="Monitor latency to a host")
    p.add_argument("--count",      type=int,   default=10,  help="Number of pings (default: 10)")
    p.add_argument("--interval",   type=float, default=1.0, help="Seconds between pings (default: 1.0)")
    p.add_argument("--alert",      type=float, default=200, help="Latency alert threshold in ms (default: 200)")
    p.add_argument("--traceroute", metavar="HOST",    help="Trace route to a host")
    p.add_argument("--dns",        metavar="HOST",    help="DNS lookup for a hostname or IP")
    p.add_argument("--ports",      metavar="HOST",    help="Scan common ports on a host")
    p.add_argument("--full",       metavar="HOST",    help="Run ping + traceroute + dns + ports on a host")
    p.add_argument("--report",     action="store_true", help="Export results to reports/ folder")
    p.add_argument("--workers",    type=int, default=100,   help="Max concurrent threads (default: 100)")
    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)

    print(f"\n{C.BOLD}{C.CYAN}  NetDiag - Network Diagnostics Tool{C.RESET}")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    report_data = {}

    # ── Subnet scan ──
    if args.scan:
        hosts = scan_subnet(args.scan, max_workers=args.workers)
        report_data["scan"] = {"subnet": args.scan, "hosts": hosts}

    # ── Latency monitor ──
    target_ping = args.ping or args.full
    if target_ping:
        lat = monitor_latency(target_ping, count=args.count,
                              interval=args.interval, alert_ms=args.alert)
        report_data["latency"] = lat

    # ── Traceroute ──
    target_tr = args.traceroute or args.full
    if target_tr:
        hops = traceroute(target_tr)
        report_data["traceroute"] = {"host": target_tr, "hops": hops}

    # ── DNS lookup ──
    target_dns = args.dns or args.full
    if target_dns:
        dns = dns_lookup(target_dns)
        report_data["dns"] = dns

    # ── Port scan ──
    target_ports = args.ports or args.full
    if target_ports:
        port_results = scan_ports(target_ports, max_workers=args.workers)
        report_data["ports"] = {"host": target_ports, "results": port_results}

    # ── Export report ──
    if args.report and report_data:
        export_report(report_data)
    elif not report_data:
        print(warn("No action specified. Run with --help to see options."))


if __name__ == "__main__":
    main()