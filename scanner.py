import socket
import requests
import subprocess
import threading
import time
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.rule import Rule
from rich.text import Text
from rich.align import Align
from scapy.all import ARP, Ether, srp

console = Console()
results  = []
lock     = threading.Lock()

PORTS_TO_CHECK = {
    21:   ("FTP",       "RISKY",  "Anonymous login possible, file theft risk"),
    22:   ("SSH",       "RISKY",  "Brute force attacks can give full system access"),
    23:   ("Telnet",    "DANGER", "Unencrypted protocol — all traffic visible in plaintext"),
    25:   ("SMTP",      "RISKY",  "Device can be used as spam machine, IP may get blacklisted"),
    80:   ("HTTP",      "NORMAL", "Web server — generally safe"),
    443:  ("HTTPS",     "NORMAL", "Secure web server — safe"),
    445:  ("SMB",       "DANGER", "WannaCry ransomware vector — update Windows immediately"),
    554:  ("RTSP",      "RISKY",  "Camera live feed may be exposed to attackers"),
    1433: ("MSSQL",     "DANGER", "Database directly exposed — data theft possible"),
    3306: ("MySQL",     "DANGER", "Database directly exposed — data theft possible"),
    3389: ("RDP",       "DANGER", "Attacker can take full remote control of desktop"),
    8080: ("HTTP-Alt",  "RISKY",  "Router/camera admin panel — default password risk"),
    8443: ("HTTPS-Alt", "RISKY",  "Router/camera admin panel — default password risk"),
}

RISK_COLOR = {
    "DANGER": "red",
    "RISKY":  "yellow",
    "NORMAL": "green",
}

PORT_CVE_KEYWORDS = {
    21:   "ftp server",
    22:   "openssh",
    23:   "telnet server",
    25:   "smtp server",
    80:   "apache http server",
    443:  "openssl",
    445:  "windows smb",
    554:  "rtsp server",
    1433: "microsoft sql server",
    3306: "mysql server",
    3389: "windows remote desktop",
    8080: "apache tomcat",
    8443: "apache tomcat ssl",
}

BANNER = """
███╗   ██╗███████╗████████╗███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
██╔██╗ ██║█████╗     ██║   ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
██║╚██╗██║██╔══╝     ██║   ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
██║ ╚████║███████╗   ██║   ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝"""

def get_vendor(mac):
    try:
        mac_prefix = mac[:8].replace("-", ":")
        response   = requests.get(f"https://api.macvendors.com/{mac_prefix}", timeout=2)
        if response.status_code == 200:
            return response.text.strip()
    except:
        pass
    return "Unknown"

def get_latency(ip):
    try:
        output = subprocess.check_output(
            ["ping", "-n", "4", "-w", "1000", ip],
            stderr=subprocess.DEVNULL
        ).decode()
        for line in output.split("\n"):
            if "Average" in line or "average" in line:
                parts = line.split("=")
                avg   = parts[-1].strip().replace("ms", "").strip()
                return int(avg)
    except:
        pass
    return None

def scan_ports(ip):
    open_ports = []
    for port, (service, risk, warning) in PORTS_TO_CHECK.items():
        try:
            sock   = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                open_ports.append((port, service, risk, warning))
        except:
            pass
    return open_ports

def get_cves(port):
    try:
        keyword  = PORT_CVE_KEYWORDS.get(port, "")
        if not keyword:
            return []
        url      = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword.replace(' ', '+')}&resultsPerPage=5"
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            return []

        data  = response.json()
        cves  = []
        items = data.get("vulnerabilities", [])

        for item in items:
            cve_id  = item["cve"]["id"]
            desc    = item["cve"]["descriptions"][0]["value"][:120] + "..."
            metrics = item["cve"].get("metrics", {})

            score    = "N/A"
            severity = "UNKNOWN"
            if "cvssMetricV31" in metrics:
                score    = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
                severity = metrics["cvssMetricV31"][0]["cvssData"]["baseSeverity"]
            elif "cvssMetricV30" in metrics:
                score    = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
                severity = metrics["cvssMetricV30"][0]["cvssData"]["baseSeverity"]
            elif "cvssMetricV2" in metrics:
                score    = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]
                severity = metrics["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")

            cves.append({
                "id":       cve_id,
                "desc":     desc,
                "score":    score,
                "severity": severity
            })

        cves.sort(key=lambda x: float(x["score"]) if x["score"] != "N/A" else 0, reverse=True)
        return cves[:3]

    except:
        return []

def arp_scan(prefix):
    console.print(f"\n  [dim]Sending ARP broadcast to {prefix}.0/24 ...[/dim]\n")
    arp        = ARP(pdst=f"{prefix}.0/24")
    ether      = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet     = ether / arp
    ans, unans = srp(packet, timeout=3, verbose=False)

    discovered = []
    for sent, received in ans:
        discovered.append({
            "ip":  received.psrc,
            "mac": received.hwsrc.upper().replace(":", "-")
        })
    return discovered

def process_device(device):
    ip  = device["ip"]
    mac = device["mac"]

    try:
        name = socket.gethostbyaddr(ip)[0]
    except:
        name = "Unknown"

    vendor     = get_vendor(mac)
    open_ports = scan_ports(ip)
    latency    = get_latency(ip)

    ports_with_cves = []
    for port, service, risk, warning in open_ports:
        time.sleep(0.6)
        cves = get_cves(port)
        ports_with_cves.append((port, service, risk, warning, cves))

    ports_display = []
    for port, service, risk, _, _ in ports_with_cves:
        color = RISK_COLOR[risk]
        ports_display.append(f"[{color}]{port}/{service}[/{color}]")

    ports_str = ", ".join(ports_display) if ports_display else "[dim]none[/dim]"

    if latency is None:
        latency_str = "[dim]N/A[/dim]"
    elif latency < 10:
        latency_str = f"[green]{latency}ms ▲[/green]"
    elif latency < 50:
        latency_str = f"[yellow]{latency}ms ●[/yellow]"
    else:
        latency_str = f"[red]{latency}ms ▼[/red]"

    with lock:
        results.append((ip, name, mac, vendor, ports_str, ports_with_cves, latency, latency_str))
        port_count = len(ports_with_cves)
        port_info  = f"[yellow]{port_count} port{'s' if port_count != 1 else ''} open[/yellow]" if port_count else "[dim]no open ports[/dim]"
        console.print(f"  [bold green]✔[/bold green]  [cyan]{ip:<18}[/cyan] [magenta]{vendor[:28]:<28}[/magenta]  {latency_str:<18}  {port_info}")

def generate_html_report(scan_results, my_ip, scan_time):
    all_warnings = []
    total_cves   = 0

    for ip, name, mac, vendor, _, ports_with_cves, latency, _ in scan_results:
        for port, service, risk, warning, cves in ports_with_cves:
            total_cves += len(cves)
            if risk in ("RISKY", "DANGER"):
                all_warnings.append((ip, vendor, port, service, risk, warning, cves))

    danger_count = sum(1 for _, _, _, _, risk, _, _ in all_warnings if risk == "DANGER")
    risky_count  = sum(1 for _, _, _, _, risk, _, _ in all_warnings if risk == "RISKY")

    if danger_count > 0:
        overall_risk = ("CRITICAL", "#e74c3c")
    elif risky_count > 2:
        overall_risk = ("POOR",     "#e67e22")
    elif risky_count > 0:
        overall_risk = ("FAIR",     "#f1c40f")
    else:
        overall_risk = ("GOOD",     "#2ecc71")

    devices_html = ""
    for ip, name, mac, vendor, _, ports_with_cves, latency, _ in scan_results:
        is_me  = ip == my_ip
        border = "#9b59b6" if is_me else "#2c3e50"
        label  = "YOUR DEVICE" if is_me else "ONLINE"
        lcolor = "#9b59b6"    if is_me else "#2ecc71"

        ports_html = ""
        if ports_with_cves:
            for port, service, risk, warning, _ in ports_with_cves:
                color = {"DANGER": "#e74c3c", "RISKY": "#f39c12", "NORMAL": "#2ecc71"}[risk]
                ports_html += f'<span style="background:{color}22;border:1px solid {color};color:{color};padding:2px 8px;border-radius:4px;font-size:12px;margin:2px;display:inline-block">{port}/{service}</span>'
        else:
            ports_html = '<span style="color:#666;font-size:13px">None detected</span>'

        lat_color   = "#2ecc71" if latency and latency < 10 else "#f1c40f" if latency and latency < 50 else "#e74c3c"
        lat_display = f"{latency}ms" if latency else "N/A"

        devices_html += f"""
        <div style="background:#1a1a2e;border:1px solid {border};border-radius:10px;padding:20px;margin-bottom:16px;">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
                <div>
                    <span style="font-size:18px;font-weight:600;color:#e0e0e0">{ip}</span>
                    <span style="color:#888;margin-left:12px;font-size:14px">{name}</span>
                </div>
                <div style="display:flex;gap:10px;align-items:center">
                    <span style="color:{lat_color};font-size:14px;font-weight:500">{lat_display}</span>
                    <span style="background:{lcolor}22;border:1px solid {lcolor};color:{lcolor};padding:3px 10px;border-radius:20px;font-size:12px">{label}</span>
                </div>
            </div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px;font-size:13px;color:#aaa">
                <div><span style="color:#666">Manufacturer:</span> {vendor}</div>
                <div><span style="color:#666">MAC Address:</span>  {mac}</div>
            </div>
            <div><span style="color:#666;font-size:13px">Open Ports: </span>{ports_html}</div>
        </div>"""

    warnings_html = ""
    if all_warnings:
        for ip, vendor, port, service, risk, warning, _ in all_warnings:
            color = "#e74c3c" if risk == "DANGER" else "#f39c12"
            warnings_html += f"""
            <tr>
                <td style="color:#74b9ff">{ip}</td>
                <td style="color:#a29bfe">{vendor}</td>
                <td style="color:#fdcb6e">{port}</td>
                <td>{service}</td>
                <td><span style="color:{color};font-weight:600">{risk}</span></td>
                <td style="color:#b2bec3">{warning}</td>
            </tr>"""
    else:
        warnings_html = '<tr><td colspan="6" style="text-align:center;color:#2ecc71;padding:20px">No security risks detected!</td></tr>'

    cve_html = ""
    for ip, vendor, port, service, risk, warning, cves in all_warnings:
        if not cves:
            continue
        cve_html += f"""
        <div style="background:#1a1a2e;border:1px solid #2c3e50;border-radius:10px;padding:20px;margin-bottom:16px;">
            <div style="margin-bottom:12px;">
                <span style="color:#74b9ff;font-weight:600">{ip}</span>
                <span style="color:#888;margin:0 8px">—</span>
                <span style="color:#a29bfe">{vendor}</span>
                <span style="color:#888;margin:0 8px">—</span>
                <span style="color:#fdcb6e">Port {port}/{service}</span>
            </div>"""

        for cve in cves:
            score = float(cve["score"]) if cve["score"] != "N/A" else 0
            if score >= 9.0:
                scolor = "#e74c3c"
            elif score >= 7.0:
                scolor = "#e67e22"
            elif score >= 4.0:
                scolor = "#f1c40f"
            else:
                scolor = "#2ecc71"

            cve_html += f"""
            <div style="background:#16213e;border-left:3px solid {scolor};padding:12px 16px;margin-bottom:8px;border-radius:0 6px 6px 0;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                    <a href="https://nvd.nist.gov/vuln/detail/{cve['id']}" target="_blank"
                       style="color:{scolor};font-weight:600;text-decoration:none">{cve['id']}</a>
                    <span style="background:{scolor}22;border:1px solid {scolor};color:{scolor};
                                 padding:2px 10px;border-radius:20px;font-size:12px">
                        {cve['severity']} — {cve['score']}
                    </span>
                </div>
                <div style="color:#b2bec3;font-size:13px;line-height:1.5">{cve['desc']}</div>
            </div>"""

        cve_html += "</div>"

    if not cve_html:
        cve_html = '<div style="color:#2ecc71;padding:20px;text-align:center">No CVEs found for detected open ports.</div>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetSentinel — Security Report {scan_time}</title>
    <style>
        * {{ margin:0; padding:0; box-sizing:border-box; }}
        body {{ background:#0f0f1a; color:#e0e0e0; font-family:'Segoe UI',sans-serif; padding:40px 20px; }}
        .container {{ max-width:1000px; margin:0 auto; }}
        h1 {{ font-size:28px; font-weight:700; color:#a29bfe; margin-bottom:4px; letter-spacing:2px; }}
        .subtitle {{ color:#555; font-size:13px; margin-bottom:30px; letter-spacing:1px; }}
        h2 {{ font-size:18px; font-weight:600; color:#e0e0e0; margin:30px 0 16px; border-left:3px solid #9b59b6; padding-left:12px; }}
        .meta {{ color:#666; font-size:14px; margin-bottom:30px; }}
        .stats {{ display:grid; grid-template-columns:repeat(5,1fr); gap:16px; margin-bottom:30px; }}
        .stat {{ background:#1a1a2e; border:1px solid #2c3e50; border-radius:10px; padding:20px; text-align:center; }}
        .stat-num {{ font-size:32px; font-weight:700; color:#a29bfe; }}
        .stat-label {{ font-size:13px; color:#888; margin-top:4px; }}
        .risk-badge {{ display:inline-block; padding:6px 20px; border-radius:20px; font-weight:700; font-size:16px; }}
        table {{ width:100%; border-collapse:collapse; background:#1a1a2e; border-radius:10px; overflow:hidden; }}
        th {{ background:#16213e; padding:12px 16px; text-align:left; font-size:13px; color:#888; font-weight:500; }}
        td {{ padding:12px 16px; border-top:1px solid #2c3e50; font-size:14px; }}
        .footer {{ text-align:center; color:#444; font-size:13px; margin-top:40px; padding-top:20px; border-top:1px solid #1a1a2e; }}
    </style>
</head>
<body>
<div class="container">
    <h1>NETSENTINEL</h1>
    <div class="subtitle">NETWORK SECURITY SCANNER</div>
    <div class="meta">
        Scan Time: {scan_time} &nbsp;|&nbsp;
        Host IP: {my_ip} &nbsp;|&nbsp;
        Overall Risk: <span class="risk-badge" style="background:{overall_risk[1]}22;border:1px solid {overall_risk[1]};color:{overall_risk[1]}">{overall_risk[0]}</span>
    </div>
    <div class="stats">
        <div class="stat"><div class="stat-num">{len(scan_results)}</div><div class="stat-label">Devices Found</div></div>
        <div class="stat"><div class="stat-num" style="color:#e74c3c">{danger_count}</div><div class="stat-label">Critical Risks</div></div>
        <div class="stat"><div class="stat-num" style="color:#f39c12">{risky_count}</div><div class="stat-label">Warnings</div></div>
        <div class="stat"><div class="stat-num" style="color:#2ecc71">{len(scan_results) - len(set(w[0] for w in all_warnings))}</div><div class="stat-label">Clean Devices</div></div>
        <div class="stat"><div class="stat-num" style="color:#74b9ff">{total_cves}</div><div class="stat-label">CVEs Found</div></div>
    </div>

    <h2>Devices</h2>
    {devices_html}

    <h2>Risk Summary</h2>
    <table>
        <thead>
            <tr>
                <th>IP Address</th><th>Device</th><th>Port</th>
                <th>Service</th><th>Risk Level</th><th>What Can Happen</th>
            </tr>
        </thead>
        <tbody>{warnings_html}</tbody>
    </table>

    <h2>Vulnerability Report</h2>
    {cve_html}

    <div class="footer">
        Generated by NetSentinel &nbsp;·&nbsp; {scan_time}<br>
        <span style="font-size:11px;color:#333">CVE data sourced from NVD — National Vulnerability Database (nvd.nist.gov)</span>
        <div style="margin-top:16px;display:flex;justify-content:center;gap:24px;">
            <a href="https://github.com/Abdul-dev909" target="_blank"
               style="color:#a29bfe;text-decoration:none;font-size:13px;border:1px solid #2c3e50;padding:6px 18px;border-radius:20px;transition:all 0.2s">
                GitHub
            </a>
            <a href="https://linkedin.com/in/abdul-rehman-425a8632b" target="_blank"
               style="color:#a29bfe;text-decoration:none;font-size:13px;border:1px solid #2c3e50;padding:6px 18px;border-radius:20px;">
                LinkedIn
            </a>
        </div>
    </div>
</div>
</body>
</html>"""

    filename = f"netsentinel_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)
    return filename

# ── MAIN ───────────────────────────────────────────────────────────────────────

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("8.8.8.8", 80))
my_ip = s.getsockname()[0]
s.close()

prefix    = ".".join(my_ip.split(".")[:3])
scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# ── Banner ─────────────────────────────────────────────────────────────────────
console.print(f"[bold purple]{BANNER}[/bold purple]")
console.print(Align.center("[dim]Network Security Scanner[/dim]"))
console.print(Align.center(f"[dim]v1.0  ·  {scan_time}[/dim]"))
console.print()

# ── Session Info ───────────────────────────────────────────────────────────────
info_table = Table(show_header=False, box=None, padding=(0, 2))
info_table.add_column(style="dim")
info_table.add_column(style="bold")
info_table.add_row("Host IP",  f"[cyan]{my_ip}[/cyan]")
info_table.add_row("Network",  f"[cyan]{prefix}.1 — {prefix}.254[/cyan]")
info_table.add_row("Started",  f"[cyan]{scan_time}[/cyan]")
console.print(Align.center(info_table))
console.print()

# ── Phase 1: ARP Scan ──────────────────────────────────────────────────────────
console.print(Rule("[bold purple]  Phase 1 — Discovery  [/bold purple]"))
discovered = arp_scan(prefix)
console.print(f"\n  [bold green]✔[/bold green]  [bold]{len(discovered)} devices discovered[/bold] on {prefix}.0/24\n")

# ── Phase 2: Deep Scan ────────────────────────────────────────────────────────
console.print(Rule("[bold purple]  Phase 2 — Analysis  [/bold purple]"))
console.print(f"\n  {'IP Address':<20} {'Manufacturer':<30} {'Latency':<18} {'Ports'}")
console.print(f"  {'─'*18:<20} {'─'*28:<30} {'─'*10:<18} {'─'*20}")

threads = []
for device in discovered:
    t = threading.Thread(target=process_device, args=(device,))
    threads.append(t)
    t.start()

for t in threads:
    t.join()

results.sort(key=lambda x: int(x[0].split(".")[-1]))

# ── Phase 3: Results ──────────────────────────────────────────────────────────
console.print()
console.print(Rule("[bold purple]  Phase 3 — Results  [/bold purple]"))
console.print()

table = Table(border_style="purple", show_lines=True)
table.add_column("IP Address",   style="cyan",    no_wrap=True)
table.add_column("Hostname",     style="green")
table.add_column("Manufacturer", style="magenta")
table.add_column("MAC Address",  style="yellow")
table.add_column("Latency",      style="bold",    no_wrap=True)
table.add_column("Open Ports",   style="bold")
table.add_column("Status",       style="bold",    no_wrap=True)

for ip, name, mac, vendor, ports_str, _, latency, latency_str in results:
    label = "[bold red]YOUR DEVICE[/bold red]" if ip == my_ip else "[green]ONLINE[/green]"
    table.add_row(ip, name, vendor, mac, latency_str, ports_str, label)

console.print(table)

# ── Phase 4: Warnings ─────────────────────────────────────────────────────────
all_warnings = []
for ip, name, mac, vendor, _, ports_with_cves, latency, _ in results:
    for port, service, risk, warning, cves in ports_with_cves:
        if risk in ("RISKY", "DANGER"):
            all_warnings.append((ip, vendor, port, service, risk, warning, cves))

console.print()
console.print(Rule("[bold purple]  Phase 4 — Threats  [/bold purple]"))
console.print()

if all_warnings:
    wtable = Table(border_style="red", show_lines=True)
    wtable.add_column("IP Address",  style="cyan",    no_wrap=True)
    wtable.add_column("Device",      style="magenta")
    wtable.add_column("Port",        style="yellow",  no_wrap=True)
    wtable.add_column("Service",     style="bold")
    wtable.add_column("Risk",        style="bold",    no_wrap=True)
    wtable.add_column("CVEs",        style="bold",    no_wrap=True)
    wtable.add_column("Impact",      style="white")

    for ip, vendor, port, service, risk, warning, cves in all_warnings:
        color     = RISK_COLOR[risk]
        cve_count = f"[cyan]{len(cves)}[/cyan]" if cves else "[dim]0[/dim]"
        wtable.add_row(ip, vendor, str(port), service, f"[{color}]{risk}[/{color}]", cve_count, warning)

    console.print(wtable)

    # CVE Details
    console.print()
    console.print(Rule("[bold cyan]  CVE Details  [/bold cyan]"))

    for ip, vendor, port, service, risk, warning, cves in all_warnings:
        if not cves:
            continue
        console.print(f"\n  [cyan]{ip}[/cyan]  [dim]·[/dim]  [magenta]{vendor}[/magenta]  [dim]·[/dim]  Port [yellow]{port}/{service}[/yellow]")
        for cve in cves:
            score = cve["score"]
            sev   = cve["severity"]
            try:
                s     = float(score)
                color = "bold red" if s >= 9 else "yellow" if s >= 7 else "green"
            except:
                color = "dim"
            console.print(f"\n    [bold]ID:[/bold]       [{color}]{cve['id']}[/{color}]")
            console.print(f"    [bold]Score:[/bold]    [{color}]{score}  ({sev})[/{color}]")
            console.print(f"    [bold]Details:[/bold]  [dim]{cve['desc']}[/dim]")
else:
    console.print(Panel.fit(
        "[bold green]  No threats detected — your network looks clean  [/bold green]",
        border_style="green"
    ))

# ── Summary ───────────────────────────────────────────────────────────────────
console.print()
console.print(Rule("[bold purple]  Summary  [/bold purple]"))
console.print()

summary = Table(show_header=False, box=None, padding=(0, 4))
summary.add_column(style="dim")
summary.add_column(style="bold")

total_cves_found = sum(len(cves) for _, _, _, _, _, _, cves in all_warnings)
danger_count     = sum(1 for _, _, _, _, risk, _, _ in all_warnings if risk == "DANGER")
risky_count      = sum(1 for _, _, _, _, risk, _, _ in all_warnings if risk == "RISKY")

summary.add_row("Devices found",    f"[cyan]{len(results)}[/cyan]")
summary.add_row("Critical risks",   f"[red]{danger_count}[/red]")
summary.add_row("Warnings",         f"[yellow]{risky_count}[/yellow]")
summary.add_row("CVEs identified",  f"[cyan]{total_cves_found}[/cyan]")

console.print(summary)
console.print()
console.print(f"  [dim]DANGER = fix immediately   ·   RISKY = review recommended   ·   NORMAL = all good[/dim]")
console.print()

# ── HTML Report ───────────────────────────────────────────────────────────────
console.print(Rule("[bold purple]  Report  [/bold purple]"))
filename = generate_html_report(results, my_ip, scan_time)
console.print(f"\n  [green]✔[/green]  Report saved  →  [bold]{filename}[/bold]")
console.print(f"  [dim]Open the file in your browser to view the full report.[/dim]\n")
console.print(Rule("[dim]NetSentinel — scan complete[/dim]"))
console.print()