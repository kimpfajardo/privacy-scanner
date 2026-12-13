"""Privacy checks for Privacy Scanner.

Every check is passive: it reads this computer's own state and never probes other devices.
gather() collects raw facts (slow: run it in a thread); evaluate() turns them into findings.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass

HIGH, MEDIUM, LOW, OK, UNKNOWN = "HIGH", "MEDIUM", "LOW", "OK", "UNKNOWN"
SEVERITY = {UNKNOWN: 0, OK: 1, LOW: 2, MEDIUM: 3, HIGH: 4}
NETWORK, INTERCEPTION = "NETWORK", "SNOOPING"
YOUR_MAC = "YOUR MAC" if sys.platform == "darwin" else "YOUR PC"
GROUPS = (NETWORK, INTERCEPTION, YOUR_MAC)

FIREWALL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
FIREWALL_FIX = "System Settings › Network › Firewall → on"
VPN_FIX = "Leave this network, or use a VPN"
SHARING = "System Settings › General › Sharing › "
AIRPLAY = ("AirPlay Receiver", "System Settings › General › AirDrop & Handoff › AirPlay Receiver → off")
KNOWN_PORTS = {  # port -> (service, level, fix); macOS runs these as root, so lsof can't name them
    5900: ("Screen Sharing", HIGH, SHARING + "Screen Sharing → off"),
    3283: ("Remote Management", HIGH, SHARING + "Remote Management → off"),
    22: ("Remote Login (SSH)", MEDIUM, SHARING + "Remote Login → off"),
    445: ("File Sharing", MEDIUM, SHARING + "File Sharing → off"),
    548: ("File Sharing", MEDIUM, SHARING + "File Sharing → off"),
    5000: (AIRPLAY[0], LOW, AIRPLAY[1]),
    7000: (AIRPLAY[0], LOW, AIRPLAY[1]),
}
KNOWN_APPS = {  # lsof command name (cut to 9 characters) -> (service, fix)
    "ControlCe": AIRPLAY,
    "rapportd": ("Handoff / Continuity", "System Settings › General › AirDrop & Handoff › Allow Handoff → off"),
}
OPEN_WIFI = ("Open Wi-Fi: anyone nearby can snoop on you", "Use a VPN for everything")
STRONG_WIFI = "Wi-Fi {}: strong, guests can't read each other"
WIFI_RULES = (  # (word in the security name, level, text, fix); first match wins, so mixed WPA2/WPA3 counts as WPA2
    ("enterprise", OK, STRONG_WIFI, ""),
    ("wpa2", LOW, "Wi-Fi {}: anyone with the password could read your traffic", "Use padlock (HTTPS) sites, or a VPN"),
    ("wpa3", OK, STRONG_WIFI, ""),
    ("wpa", MEDIUM, "Wi-Fi {}: old and crackable", "Use a VPN here"),
    ("wep", HIGH, "Wi-Fi WEP: cracked in minutes", "Use a VPN for everything"),
    ("none", HIGH, *OPEN_WIFI),
    ("open", HIGH, *OPEN_WIFI),
)


@dataclass
class Finding:
    level: str
    group: str
    text: str
    fix: str = ""
    ip: str = ""  # device this finding is about, so the device table can tag it
    tag: str = ""  # badge for that device's row
    kind: str = ""  # "firewall": drawn as a shield instead of a text line


def sh(*cmd: str) -> str:
    if os.name == "nt":
        # Windows otherwise searches the working directory before the system tools.
        system = os.path.join(os.environ["SystemRoot"], "System32")
        tool = {"powershell.exe": r"WindowsPowerShell\v1.0\powershell.exe",
                "netsh": "netsh.exe", "arp.exe": "arp.exe"}.get(cmd[0])
        if tool:
            cmd = (os.path.join(system, tool), *cmd[1:])
    try:
        result = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace",
                                timeout=8, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""



def wifi_security(profiler: str) -> str | None:
    """`Security:` of the network we're joined to, from system_profiler SPAirPortDataType."""
    m = re.search(r"Current Network Information:.*?Security: ([^\n]+)", profiler, re.S)
    return m[1].strip() if m else None


def dns_servers(scutil: str) -> list[str]:
    """Nameservers of the primary resolver, from scutil --dns."""
    return re.findall(r"nameserver\[\d+\] : (\S+)", scutil.split("resolver #2")[0])


LISTEN_LINE = re.compile(r"^tcp\S*\s+\d+\s+\d+\s+(\S+)\s+\S+\s+LISTEN", re.M)


def exposed_ports(netstat: str, my_ip: str) -> set[int]:
    """TCP ports listening on every interface or on our LAN address (loopback ignored)."""
    ports = set()
    for local in LISTEN_LINE.findall(netstat):
        addr, _, port = local.rpartition(".")
        if addr in ("*", my_ip):
            ports.add(int(port))
    return ports


def port_owners(lsof: str) -> dict[int, str]:
    """port -> command name for listeners this user can see, from lsof -nP -iTCP -sTCP:LISTEN."""
    return {int(port): cmd for cmd, port in re.findall(r"^(\S+)\s.*:(\d+) \(LISTEN\)$", lsof, re.M)}


def linux_ports(sockets: str, my_ip: str) -> set[int] | None:
    if not sockets.startswith("State") or "Local Address:Port" not in sockets.partition("\n")[0]:
        return None
    ports = set()
    for line in sockets.splitlines()[1:]:
        columns = line.split()
        if len(columns) < 5 or columns[0] != "LISTEN":
            return None
        host, _, port = columns[3].rpartition(":")
        if not port.isdecimal():
            return None
        if host in ("*", "0.0.0.0", "[::]", my_ip):
            ports.add(int(port))
    return ports


def linux_facts(iface: str, my_ip: str) -> dict:
    device = sh("nmcli", "-t", "-f", "IP4.DNS,DHCP4.OPTION", "device", "show", iface)
    dns = re.findall(r"^IP4\.DNS\[\d+\]:([\d.]+)$", device, re.M)
    dhcp = re.search(r"^DHCP4\.OPTION\[\d+\]:dhcp_server_identifier\s*=\s*([\d.]+)$", device, re.M)
    wifi_list = sh("nmcli", "-t", "-f", "IN-USE,SECURITY", "device", "wifi", "list", "ifname", iface,
                   "--rescan", "no")
    current = re.search(r"^\*:(.*)$", wifi_list, re.M)
    security = current[1].strip() if current else None
    if security in ("", "--"):
        security = "Open"

    firewall = {"Status: active": True, "Status: inactive": False}.get(
        sh("ufw", "status").partition("\n")[0].strip())
    if firewall is None:
        zone = sh("firewall-cmd", "--get-zone-of-interface", iface).strip()
        if zone and sh("firewall-cmd", "--zone", zone, "--get-target").strip() in ("default", "DROP", "REJECT"):
            firewall = True

    return {"wifi": security, "dns": dns, "dhcp": dhcp[1] if dhcp else None,
            "firewall": firewall, "ports": linux_ports(sh("ss", "-lnt"), my_ip)}


# Use one PowerShell process per check. Keep missing values distinct from disabled or empty.
WINDOWS_FACTS = """
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$adapter = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex = $idx"
$category = [string](Get-NetConnectionProfile -InterfaceIndex $idx).NetworkCategory
if ($category -eq 'DomainAuthenticated') { $category = 'Domain' }
$fw = $null
if ($category -in 'Public','Private','Domain') {
    $fw = (Get-NetFirewallProfile -PolicyStore ActiveStore -Name $category).Enabled
}
$listeners = $null
try {
    $listeners = @(Get-NetTCPConnection -ErrorAction Stop |
        Where-Object { $_.State -eq 'Listen' -and $_.LocalAddress -in '0.0.0.0','::',$ip } |
        Select-Object -ExpandProperty LocalPort)
} catch {}
@{ dns=$adapter.DNSServerSearchOrder; dhcp=$adapter.DHCPServer; description=$adapter.Description;
   firewall=[string]$fw; ports=$listeners } | ConvertTo-Json -Compress
"""


def windows_facts(iface: str, my_ip: str) -> dict:
    missing = {"firewall": None, "ports": None}
    if not re.fullmatch(r"[0-9]+", iface):
        return missing
    try:
        args = f"$idx={iface}; $ip='{ipaddress.IPv4Address(my_ip)}';"
    except ipaddress.AddressValueError:
        return missing
    raw = sh("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", args + WINDOWS_FACTS)
    try:
        values = json.loads(raw)
    except ValueError:
        return missing
    if not isinstance(values, dict):
        return missing
    security = None
    # Match the selected interface, never a different Wi-Fi adapter.
    for block in re.split(r"(?m)^\s*Name\s*:", sh("netsh", "wlan", "show", "interfaces")):
        fields = dict(re.findall(r"(?m)^\s*(Description|Authentication)\s*:\s*(.+)$", block))
        if fields.get("Description") and fields["Description"].strip() == values.get("description"):
            security = fields.get("Authentication")
            break
    ports = values.get("ports")
    if not isinstance(ports, list) or not all(type(p) is int and 0 < p <= 65535 for p in ports):
        ports = None
    dns = values.get("dns")
    if not isinstance(dns, list) or not all(isinstance(addr, str) for addr in dns):
        dns = None
    dhcp = values.get("dhcp")
    return {"wifi": security, "dns": dns, "dhcp": dhcp if isinstance(dhcp, str) else None,
            "firewall": {"True": True, "False": False}.get(str(values.get("firewall"))),
            "ports": set(ports) if ports is not None else None}


def gather(iface: str, my_ip: str) -> dict:
    if sys.platform == "win32":
        return windows_facts(iface, my_ip)
    if sys.platform.startswith("linux"):
        return linux_facts(iface, my_ip)
    firewall = sh(FIREWALL, "--getglobalstate").lower()
    sockets = sh("netstat", "-an", "-p", "tcp")
    return {
        "wifi": wifi_security(sh("system_profiler", "SPAirPortDataType")),
        "dns": dns_servers(sh("scutil", "--dns")),
        "dhcp": sh("ipconfig", "getoption", iface, "server_identifier").strip() or None,
        "firewall": True if "enabled" in firewall else False if "disabled" in firewall else None,
        "block_all": "enabled" in sh(FIREWALL, "--getblockall").lower(),
        "ports": exposed_ports(sockets, my_ip) if sockets.strip() else None,
        "owners": port_owners(sh("lsof", "-nP", "-iTCP", "-sTCP:LISTEN")),
    }



def evaluate(facts: dict, gateway: str, router_macs: set[str], arp: dict[str, str], net) -> list[Finding]:
    """facts may be empty (gather timed out); every check then reports UNKNOWN."""
    return [wifi(facts.get("wifi")), *interception(facts, gateway, router_macs, arp, net), *exposure(facts)]


def worst(findings: list[Finding]) -> Finding:
    """Most severe finding; network problems outrank your-Mac ones at the same level."""
    return max(findings, key=lambda f: (SEVERITY[f.level], f.group != YOUR_MAC))


def wifi(security: str | None) -> Finding:
    if security is None:
        return Finding(UNKNOWN, NETWORK, "Couldn't check Wi-Fi security")
    for word, level, text, fix in WIFI_RULES:
        if word in security.lower():
            return Finding(level, NETWORK, text.format(security), fix)
    return Finding(UNKNOWN, NETWORK, f"Unknown Wi-Fi security: {security}")


def in_lan(addr: str, net) -> bool:
    try:
        return ipaddress.ip_address(addr) in net
    except ValueError:
        return False


def interception(facts: dict, gateway: str, router_macs: set[str], arp: dict[str, str], net) -> list[Finding]:
    found = [Finding(HIGH, INTERCEPTION, f"{ip} is posing as the router to read your traffic (ARP spoofing)",
                     VPN_FIX, ip, "FAKE ROUTER")
             for ip, mac in sorted(arp.items()) if mac in router_macs and ip != gateway]
    if len(router_macs) > 1:
        found.append(Finding(HIGH, INTERCEPTION, "Router's ID changed mid-scan: someone may be posing as it", VPN_FIX))
    if not router_macs:
        found.append(Finding(UNKNOWN, INTERCEPTION, "Router didn't answer, so it couldn't be verified"))
    elif not found:
        found.append(Finding(OK, INTERCEPTION, "Router looks genuine"))

    dns = facts.get("dns")
    rogue_dns = [ip for ip in dns or [] if in_lan(ip, net) and ip != gateway]
    found += [Finding(MEDIUM, INTERCEPTION, f"{ip}, not the router, handles your site lookups (DNS): "
                      "it can see which sites you visit (or it's just an ad blocker)",
                      "Check the DNS servers in your network settings",
                      ip, "DNS SERVER") for ip in rogue_dns]
    if not dns:
        found.append(Finding(UNKNOWN, INTERCEPTION, "Couldn't check site lookups (DNS)"))
    elif not rogue_dns:
        found.append(Finding(OK, INTERCEPTION, "Site lookups (DNS) look normal"))

    dhcp = facts.get("dhcp")
    if not dhcp:
        found.append(Finding(UNKNOWN, INTERCEPTION, "Couldn't check who set up your connection (DHCP)"))
    elif dhcp != gateway:
        known = dhcp in arp  # tag its row only if it's a device we can see
        found.append(Finding(MEDIUM, INTERCEPTION, f"{dhcp}, not the router, set up your connection (DHCP): "
                             "it may be steering your traffic",
                             VPN_FIX, dhcp if known else "", "DHCP SERVER" if known else ""))
    else:
        found.append(Finding(OK, INTERCEPTION, "Connection setup (DHCP) came from the router"))
    return found


def exposure(facts: dict) -> list[Finding]:
    firewall, ports = facts.get("firewall"), facts.get("ports")
    mac = sys.platform == "darwin"
    firewall_fix = (FIREWALL_FIX if mac else "Windows Security › Firewall & network protection"
                    if sys.platform == "win32" else "Review your firewall settings")
    if firewall is None:
        found = [Finding(UNKNOWN, YOUR_MAC, "Couldn't check the firewall", kind="firewall")]
    elif firewall:
        found = [Finding(OK, YOUR_MAC, "Firewall is on", kind="firewall")]
    else:
        found = [Finding(MEDIUM, YOUR_MAC, "Firewall is off: others may reach local services", firewall_fix,
                         kind="firewall")]

    if ports is None:
        return found + [Finding(UNKNOWN, YOUR_MAC, "Couldn't check local services")]
    if not ports:
        return found + [Finding(OK, YOUR_MAC, "No TCP services listening on this network")]
    if facts.get("block_all"):
        return found + [Finding(OK, YOUR_MAC, "Firewall blocks incoming connections")]

    services: dict[str, list] = {}  # service -> [level, fix, ports]
    owners = facts.get("owners", {})
    for port in sorted(ports):
        owner = owners.get(port)
        if mac and owner in KNOWN_APPS:  # owner first: a dev server on 5000 is not AirPlay
            (service, fix), level = KNOWN_APPS[owner], LOW
        elif owner:
            service, level, fix = owner, LOW, "Quit it, or turn on the firewall"
        elif mac and port in KNOWN_PORTS:
            service, level, fix = KNOWN_PORTS[port]
        elif port in (22, 445, 3389, 5900):
            service = {22: "Possible SSH", 445: "Possible file sharing", 3389: "Possible Remote Desktop",
                       5900: "Possible screen sharing"}[port]
            level, fix = HIGH if port in (3389, 5900) else MEDIUM, "Review remote access and sharing settings"
        else:
            service, level, fix = "An unknown app", LOW, firewall_fix
        services.setdefault(service, [level, fix, []])[2].append(port)

    for service, (level, fix, plist) in services.items():
        label = f"port{'s' if len(plist) > 1 else ''} {', '.join(map(str, plist))}"
        message = f"{service} is open to others here" if mac else f"{service} is listening"
        found.append(Finding(level, YOUR_MAC, f"{message} ({label})", fix))
    return found
