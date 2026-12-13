"""Read the local IPv4 configuration and neighbor cache."""
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path

from privacy_scanner.checks import sh


ARP_LINE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+) on (\S+)")


def normalize_mac(mac: str) -> str:
    """macOS prints 6c:a4:d1:16:2:a8; vendor lookup wants 6c:a4:d1:16:02:a8."""
    return ":".join(f"{int(part, 16):02x}" for part in mac.split(":"))


def parse_arp(text: str, iface: str, net) -> dict[str, str]:
    """IP -> MAC for real devices on our interface and subnet."""
    found = {}
    for ip, mac, on in ARP_LINE.findall(text):
        mac = normalize_mac(mac)
        # Group bit set = multicast or broadcast, not a device.
        if on == iface and ipaddress.ip_address(ip) in net and not int(mac[:2], 16) & 0x01:
            found[ip] = mac
    return found


def _mac_network_info():
    """(iface, ip, mask, gateway, mac) of the LAN we are on, or None.

    Tries the default route first, then Wi-Fi/Ethernet, so a VPN doesn't hide the LAN.
    """
    default = re.search(r"interface: (\S+)", sh("route", "-n", "get", "default"))
    for iface in dict.fromkeys(([default[1]] if default else []) + ["en0", "en1"]):
        ip = sh("ipconfig", "getifaddr", iface).strip()
        mask = sh("ipconfig", "getoption", iface, "subnet_mask").strip()
        gateway = re.search(r"gateway: (\S+)", sh("route", "-n", "get", "-ifscope", iface, "default"))
        mac = re.search(r"ether ([0-9a-fA-F:]+)", sh("ifconfig", iface))
        if ip and mask and gateway and mac:
            return iface, ip, mask, gateway[1], normalize_mac(mac[1])
    return None


def _mac(value: str) -> str | None:
    mac = value.lower().replace("-", ":")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        return None
    if mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1:
        return mac
    return None


def _windows_adapters():
    # CIM supplies parallel address and mask arrays without localized labels.
    data = sh("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
              "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | "
              "Sort-Object IPConnectionMetric | Select-Object InterfaceIndex,IPAddress,IPSubnet,"
              "DefaultIPGateway,MACAddress | ConvertTo-Json -Compress")
    try:
        adapters = json.loads(data)
    except ValueError:
        return
    for item in adapters if isinstance(adapters, list) else [adapters]:
        if not isinstance(item, dict) or not isinstance(item.get("InterfaceIndex"), int):
            continue
        if not all(isinstance(item.get(key), list) for key in ("DefaultIPGateway", "IPAddress", "IPSubnet")):
            continue
        for gateway in item["DefaultIPGateway"]:
            for ip, mask in zip(item["IPAddress"], item["IPSubnet"]):
                yield str(item["InterfaceIndex"]), ip, mask, gateway, item.get("MACAddress")


def _linux_adapter(iface: str):
    from fcntl import ioctl

    # Linux struct ifreq starts with IFNAMSIZ (16) bytes, then a sockaddr.
    request = iface.encode().ljust(40, b"\0")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        addr = ioctl(sock, 0x8915, request)  # SIOCGIFADDR
        mask = ioctl(sock, 0x891b, request)  # SIOCGIFNETMASK
        hw = ioctl(sock, 0x8927, request)  # SIOCGIFHWADDR
    if int.from_bytes(hw[16:18], sys.byteorder) != 1:  # ARPHRD_ETHER excludes tunnels
        return None
    return socket.inet_ntoa(addr[20:24]), socket.inet_ntoa(mask[20:24]), hw[18:24].hex(":")


def _linux_adapters():
    routes = []
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            if int(fields[3], 16) & 3 == 3:  # route is up and has a gateway
                gateway = socket.inet_ntoa(int(fields[2], 16).to_bytes(4, sys.byteorder))
                routes.append((int(fields[6]), fields[0], gateway))
        except (ValueError, OverflowError):
            continue
    for _, iface, gateway in sorted(routes):
        try:
            adapter = _linux_adapter(iface)
        except OSError:
            continue
        if adapter:
            ip, mask, mac = adapter
            yield iface, ip, mask, gateway, mac


def network_info():
    """Choose a default gateway on the same IPv4 subnet as the adapter."""
    if sys.platform == "darwin":
        return _mac_network_info()
    try:
        adapters = _windows_adapters() if sys.platform == "win32" else _linux_adapters()
        for iface, ip, mask, gateway, address in adapters:
            try:
                local = ipaddress.IPv4Interface(f"{ip}/{mask}")
                router = ipaddress.IPv4Address(str(gateway))
            except ValueError:
                continue
            mac = _mac(str(address))
            if mac and router in local.network and router != local.ip and not router.is_unspecified:
                return iface, str(local.ip), str(local.netmask), str(router), mac
    except (OSError, UnicodeError):
        pass
    return None


def neighbors(iface: str, my_ip: str, net) -> dict[str, str]:
    """Return complete unicast entries from the selected adapter's IPv4 cache."""
    if sys.platform == "darwin":
        return parse_arp(sh("arp", "-an"), iface, net)
    windows = sys.platform == "win32"
    try:
        data = sh("arp.exe", "-a", "-N", my_ip) if windows else Path("/proc/net/arp").read_text()
    except (OSError, UnicodeError):
        return {}
    found = {}
    for line in data.splitlines():
        fields = line.split()
        try:
            if windows and len(fields) >= 2:
                address = fields[1]
            elif not windows and len(fields) == 6 and fields[5] == iface and int(fields[2], 16) & 2:
                address = fields[3]
            else:
                continue
            ip = ipaddress.IPv4Address(fields[0])
        except ValueError:
            continue
        mac = _mac(address)
        if mac and ip in net and str(ip) != my_ip and not ip.is_multicast:
            found[str(ip)] = mac
    return found
