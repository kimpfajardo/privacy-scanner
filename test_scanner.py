#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["rich>=13", "netaddr>=1.2", "bleak>=0.22", "pyobjc-framework-CoreWLAN>=10; sys_platform == 'darwin'", "pillow>=10.1", "zeroconf>=0.154"]
# ///
"""Plain-assert checks for scanner.py helpers. Run: uv run test_scanner.py"""
import ipaddress
import re
import sys
from functools import partial
from io import StringIO
from unittest.mock import patch

from PIL import Image
from privacy_scanner.checks import (
    HIGH, INTERCEPTION, LOW, MEDIUM, OK, UNKNOWN, YOUR_MAC,
    dns_servers, evaluate, exposed_ports, gather, port_owners, wifi_security, worst,
)
from rich.cells import cell_len
from rich.console import Console as RichConsole
from zeroconf import DNSAddress, DNSCache, DNSService, DNSText

from privacy_scanner.hints import UNKNOWN_MAKER, bluetooth_types, bonjour_types
from privacy_scanner.proximity import READINGS, RadarSignal, Smoother, band, drop_stale, estimate_direction, explain, position_readings, summarize
from privacy_scanner.graphics import Display, masthead, meter_png, radar_image
from privacy_scanner.network import normalize_mac, parse_arp
from privacy_scanner.radar import (
    MENU, banner, PRIVATE_MAKER, BackToMenu, Blip, Device, Keys, bluetooth_report, contacts, find, finder_view, fix_target,
    is_randomized, issue_events, live_status, load_memory, locate, locate_view, main, maker, rename,
    menu, menu_view, radar_panel, remember, results, save_memory, scan, scan_targets,
    named, review_line, signal_bar, sweep_status, sync, verdict, watch, who, with_controls,
)

# These captures target modern terminals. Legacy Windows reserves the final column.
Console = partial(RichConsole, legacy_windows=False)
for width in range(50, 82):
    logo = banner(Console(width=width, height=22))
    assert max(map(cell_len, logo.plain.splitlines())) <= width

ARP = """\
? (192.168.1.1) at 6c:a4:d1:16:2:a8 on en0 ifscope [ethernet]
? (192.168.1.11) at 86:d6:49:c9:4a:fc on en0 ifscope [ethernet]
? (192.168.1.12) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (10.0.0.5) at 0:11:22:33:44:55 on en0 ifscope [ethernet]
? (192.168.1.20) at 0:11:22:33:44:56 on en7 ifscope [ethernet]
"""
LAN = ipaddress.ip_network("192.168.1.0/24")

# Only real devices on our interface and subnet survive; MACs get two-digit octets.
assert parse_arp(ARP, "en0", LAN) == {
    "192.168.1.1": "6c:a4:d1:16:02:a8",
    "192.168.1.11": "86:d6:49:c9:4a:fc",
}, parse_arp(ARP, "en0", LAN)
assert normalize_mac("1:0:5e:0:0:fb") == "01:00:5e:00:00:fb"

assert is_randomized("86:d6:49:c9:4a:fc")
assert not is_randomized("6c:a4:d1:16:02:a8")
assert maker("86:d6:49:c9:4a:fc") == PRIVATE_MAKER
assert "Apple" in maker("00:03:93:12:34:56"), maker("00:03:93:12:34:56")  # bundled offline OUI data

# A private address says nothing about type. Use explicit clues and keep nicknames authoritative.
guest = Device("192.168.1.44", "86:d6:49:c9:4a:fc", PRIVATE_MAKER)
assert not guest.label
guest.name = "Guest-iPhone"
assert guest.label == "? Phone · Guest-iPhone"
guest.nick = "Mine"
assert guest.label == "Mine" and guest.maker == PRIVATE_MAKER
guest.nick = guest.name = ""
unknown = Device("192.168.1.9", "00:00:00:00:00:01", UNKNOWN_MAKER)
for name in ("Apple", "android-5fa", "camellia", "tvstand", "iPhone-printer"):
    unknown.name = name
    assert unknown.label == name
unknown.name = "Desk-MacBookPro"
assert unknown.label == "? Laptop · Desk-MacBookPro"
unknown.maker = "Apple"
assert unknown.label == unknown.name

# Unrelated, expired, or IPv6-only records must not label another host.
cache = DNSCache()
cache.async_add_records([
    DNSService("Office._ipps._tcp.local.", 33, 1, 120, 0, 0, 631, "Office.local."),
    DNSService("Old._airplay._tcp.local.", 33, 1, 0, 0, 0, 7000, "office.local."),
    DNSAddress("office.local.", 1, 1, 120, ipaddress.ip_address(guest.ip).packed),
    DNSAddress("office.local.", 1, 1, 0, ipaddress.ip_address("192.168.1.45").packed),
    DNSAddress("office.local.", 28, 1, 120, bytes(16)),
    DNSAddress("other.local.", 1, 1, 120, ipaddress.ip_address("192.168.1.46").packed),
    DNSAddress("Kitchen-iPad.local.", 1, 1, 120, ipaddress.ip_address("192.168.1.47").packed),
])
types = bonjour_types(cache)
assert types == {guest.ip: {"Printer"}, "192.168.1.47": {"Tablet"}}, types
guest.types = frozenset(types[guest.ip])
assert guest.label == "? Printer" and guest.maker == PRIVATE_MAKER
guest.name = "Guest-iPhone"
assert guest.label == guest.name
assert "mixed clues" in who(guest).plain
guest.name = ""
assert "Hidden maker · Bonjour" in who(guest).plain

# Match the exact instance, its host and its live TXT data. Generic capabilities
# can support a specific type, but conflicting types still suppress a guess.
for service, instance, field, ttl, expected in (
    ("_hap", "Porch", b"ci=17", 120, "? Camera"),
    ("_hap", "Entry", b"md=Tapo C210", 120, "? Camera"),
    ("_hap", "Entry", b"md=Tapo P110", 120, ""),
    ("_hap", "Front", b"ci=18", 120, "? Doorbell"),
    ("_hap", "Desk", b"ci=7", 120, "? Smart plug"),
    ("_hap", "Quiet", b"ci=17", 0, ""),
    ("_hap", "Quiet", b"ci=170", 120, ""),
    ("_hap", "Printer", b"ci=17", 120, ""),
    ("_other", "Random", b"ci=17", 120, ""),
    ("_googlecast", "Den", b"md=Nest Mini", 120, "? Smart speaker"),
    ("_airplay", "Den.TV", b"other=x", 120, "? TV"),
    ("_raop", "Studio", b"am=AppleTV6,2", 120, "? Media player"),
    ("_airplay", "Apple TV", b"model=AppleTV6,2", 120, "? Media player"),
    ("_airplay", "Lounge", b"model=MacBookPro18,3", 120, "? Laptop"),
    ("_airplay", "Lounge", b"model=MacBookPro18,3", 0, "? AirPlay receiver"),
):
    cache = DNSCache()
    key = f"{instance}.{service}._tcp.local."
    cache.async_add_records([
        DNSService(key, 33, 1, 120, 0, 0, 1234, "Box.local."),
        DNSAddress("box.local.", 1, 1, 120, ipaddress.ip_address(guest.ip).packed),
        DNSText(key, 16, 1, ttl, bytes([len(field)]) + field),
        DNSText("Other._hap._tcp.local.", 16, 1, 120, b"\x05ci=17"),
    ])
    probe_device = Device(guest.ip, guest.mac, PRIVATE_MAKER, types=frozenset(bonjour_types(cache).get(guest.ip, ())))
    assert probe_device.label == expected, (service, field, probe_device)

for name, kind in (("Entry-NestCam", "Camera"), ("Baby-monitor", "Baby monitor"), ("Porch-SmartPlug", "Smart plug"),
                   ("Living-room-PS5", "Game console"), ("Hue-Light", "Light")):
    candidate = Device(guest.ip, guest.mac, UNKNOWN_MAKER, name=name)
    assert candidate.label == f"? {kind} · {name}" and "name" in who(candidate).plain, candidate
assert "no clues" in who(Device(guest.ip, guest.mac, PRIVATE_MAKER)).plain

# Review uses the advertised clues even when a vendor or nickname is known.
porch = Device(guest.ip, guest.mac, "Example", nick="Porch", types=frozenset({"Camera"}))
assert porch.review == "Camera" and porch.label == "? Camera · Porch" and not porch.watched
assert "REVIEW" in who(porch).plain and "Example · Bonjour" in who(porch).plain
for name, kind in (("Security_Cam01", "Camera"), ("IPCAM", "Camera"), ("Cam-02", "Camera"),
                   ("Doorbell Camera", "Camera"), ("Tapo_C200_34AB", "Camera"), ("RØDE Wireless GO II", "Microphone"),
                   ("Wireless-Mic", "Microphone"), ("Audio_Recorder", "Voice recorder"),
                   ("NVR01", "Video recorder"), ("Hall-Intercom", "Intercom"), ("SmartTag2", "Tracker"),
                   ("Echo Dot", "Smart speaker"), ("Front-Doorbell", "Doorbell"), ("HomePod", "Smart speaker")):
    candidate = Device(guest.ip, guest.mac, "Example", name=name)
    assert candidate.review == kind and "from name" in who(candidate).plain, candidate
for name in ("Microsoft", "Microwave", "Camellia", "Mike", "Phone", "Speaker", "TV", "Printer-camera", "Tapo", "C200", ""):
    assert not Device(guest.ip, guest.mac, PRIVATE_MAKER, name=name, nick="Camera").review
assert not Device(guest.ip, guest.mac, UNKNOWN_MAKER, "you", name="Webcam").review

assert len(scan_targets(LAN, "192.168.1.10")) == 253  # /24 minus network, broadcast, us
assert len(scan_targets(ipaddress.ip_network("10.0.0.0/16"), "10.0.5.9")) == 253  # big net capped to our /24

PROFILER = """\
Wi-Fi:
      Interfaces:
        en0:
          Current Network Information:
            HomeNet:
              PHY Mode: 802.11n
              Security: WPA2 Personal
              Signal / Noise: -39 dBm / -87 dBm
          Other Local Wi-Fi Networks:
            Cafe:
              Security: None
"""
assert wifi_security(PROFILER) == "WPA2 Personal"
assert wifi_security("Wi-Fi:\n  Interfaces:\n") is None

SCUTIL = """\
DNS configuration

resolver #1
  nameserver[0] : 2001:db8::6
  nameserver[1] : 192.168.1.1

resolver #2
  nameserver[0] : 10.0.0.53
"""
assert dns_servers(SCUTIL) == ["2001:db8::6", "192.168.1.1"]

NETSTAT = """\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.5000                 *.*                    LISTEN
tcp6       0      0  *.5000                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.8787         *.*                    LISTEN
tcp4       0      0  192.168.1.10.3000      *.*                    LISTEN
tcp4       0      0  192.168.1.10.52000     17.1.2.3.443           ESTABLISHED
"""
assert exposed_ports(NETSTAT, "192.168.1.10") == {5000, 3000}

LSOF = """\
COMMAND     PID USER   FD   TYPE  DEVICE SIZE/OFF NODE NAME
ControlCe   601 user    9u  IPv4 0x1      0t0  TCP *:5000 (LISTEN)
node       9001 user   20u  IPv4 0x2      0t0  TCP 192.168.1.10:3000 (LISTEN)
"""
assert port_owners(LSOF) == {5000: "ControlCe", 3000: "node"}

ROUTER, ROUTER_MAC = "192.168.1.1", "6c:a4:d1:16:02:a8"
CLEAN = {"wifi": "WPA3 Personal", "dns": ["2001:db8::6", ROUTER], "dhcp": ROUTER,
         "firewall": True, "block_all": False, "ports": set(), "owners": {}}
ARP_OK = {ROUTER: ROUTER_MAC, "192.168.1.11": "86:d6:49:c9:4a:fc"}


def check(router_macs=frozenset({ROUTER_MAC}), arp=ARP_OK, **facts):
    return evaluate({**CLEAN, **facts}, ROUTER, set(router_macs), arp, LAN)


def levels(findings, group=None):
    return {f.level for f in findings if group in (None, f.group)}


assert levels(check()) == {OK}, check()

spoof = check(arp={**ARP_OK, "192.168.1.66": ROUTER_MAC})
assert any(f.level == HIGH and f.ip == "192.168.1.66" and f.tag == "FAKE ROUTER" for f in spoof)
assert HIGH in levels(check(router_macs={ROUTER_MAC, "aa:bb:cc:00:00:01"}))
assert levels(check(router_macs=set()), INTERCEPTION) == {UNKNOWN, OK}

dns = check(dns=["192.168.1.7"])
assert any(f.level == MEDIUM and f.tag == "DNS SERVER" and f.ip == "192.168.1.7" for f in dns)
assert any(f.level == MEDIUM and "DHCP" in f.text for f in check(dhcp="192.168.1.7"))

assert levels(check(wifi="None"), "NETWORK") == {HIGH}
assert levels(check(wifi="WEP"), "NETWORK") == {HIGH}
assert levels(check(wifi="WPA Personal"), "NETWORK") == {MEDIUM}
assert levels(check(wifi="WPA2 Personal"), "NETWORK") == {LOW}
assert levels(check(wifi="WPA2/WPA3 Personal"), "NETWORK") == {LOW}  # still lets WPA2 clients in
assert levels(check(wifi="WPA2 Enterprise"), "NETWORK") == {OK}
assert levels(check(wifi=None), "NETWORK") == {UNKNOWN}

assert levels(check(firewall=False), YOUR_MAC) == {MEDIUM, OK}  # firewall off, but nothing listening
assert levels(check(ports={5900}), YOUR_MAC) == {OK, HIGH}  # firewall on + Screen Sharing open
with patch("sys.platform", "darwin"):
    airplay = check(ports={5000, 7000}, owners={5000: "ControlCe", 7000: "ControlCe"})
assert [f.text for f in airplay if f.level == LOW] == [
    "AirPlay Receiver is open to others here (ports 5000, 7000)"]
assert any("node" in f.text for f in check(ports={5000}, owners={5000: "node"}))  # dev server isn't AirPlay
assert levels(check(ports={5900}, block_all=True), YOUR_MAC) == {OK}

blank = evaluate({}, ROUTER, set(), {}, LAN)  # gather timed out: nothing crashes, all unknown
assert levels(blank) == {UNKNOWN}, levels(blank)

# Network problems outrank your-Mac problems at the same level.
assert worst(check(firewall=False, dns=["192.168.1.7"])).group == INTERCEPTION

assert band(-50, "wifi").label == "very near" and band(-51, "wifi").label == "near"
assert band(-55, "ble").label == "very near" and band(-56, "ble").label == "near"
assert band(-80, "ble").label == "far" and band(-81, "ble").label == "very far"
assert band(-200, "wifi").label == "very far"
assert band(-36, "wifi").radius < band(-90, "wifi").radius  # nearer sits closer to the center
# Within one band a stronger signal still sits closer in; each band stays inside its ring; nothing leaves the radar.
assert 0 < band(-10, "ble").radius < band(-40, "ble").radius < band(-55, "ble").radius <= 0.3 < band(-56, "ble").radius
assert 0.9 < band(-90, "ble").radius < band(-200, "ble").radius <= 0.97

RECORDS = [
    {"id": "a", "name": "", "company": 76, "rssi": -40},
    {"id": "a", "name": "Phone", "company": 76, "rssi": -44},
    {"id": "a", "name": "", "company": None, "rssi": -90},  # one bad reading; median ignores it
    {"id": "b", "name": "", "company": 999, "rssi": -70},
]
near, far = summarize(RECORDS)
assert (near.id, near.rssi, near.name, near.maker) == ("a", -44, "Phone", "Apple"), near
assert (far.id, far.maker, far.band.label) == ("b", "Unknown maker", "far"), far
# One named device on two ids (an Apple Watch does this) is listed once, at its stronger signal; unnamed ones all stay.
twice = [{"id": i, "name": n, "company": 76, "rssi": r} for i, n, r in
         (("w1", "Watch", -50), ("w2", "Watch", -42), ("x", "", -60), ("y", "", -61))]
assert [(d.id, d.name) for d in summarize(twice)] == [("w2", "Watch"), ("x", ""), ("y", "")]

# Hints survive partial adverts, but never serve as Bluetooth names or collapse two devices.
assert not bluetooth_types(["180f", "00001812-1111-1000-8000-00805f9b34fb"])
hid = bluetooth_types(["00001812-0000-1000-8000-00805F9B34FB", "1812"])
assert hid == ["Input device"]
ads = [{"id": i, "rssi": -51, "types": hid} for i in ("one", "two")]
inputs = summarize(ads + [{"id": "one", "rssi": -52}])
assert len(inputs) == 2 and all(not b.name and b.label == "? Input device" for b in inputs)
assert not summarize([ads[0], dict(ads[0], types=["Scale"])])[0].label
assert not summarize([dict(ads[0], company=76)])[0].label
keyboard = summarize([dict(ads[0], name="My Keyboard")])[0]
assert keyboard.label == "? Keyboard · My Keyboard"
assert bluetooth_types(["1850", "1851", "1853", "18501234", "180f"]) == ["Audio device"]
assert bluetooth_types(["0000183b-0000-1000-8000-00805f9b34fb"]) == ["Sensor"]
assert "Unknown maker · Bluetooth" in who(inputs[0]).plain

# Mute control can be advertised by a headset. It doesn't imply recording.
mic = bluetooth_types(["0000184D-0000-1000-8000-00805F9B34FB", "1850"])
assert mic == ["Audio device", "Mic control"]
assert not bluetooth_types(["0000184d-1234-1000-8000-00805f9b34fb"])
ordinary = [{"id": str(i), "rssi": -45, "name": f"Speaker {i}", "types": ["Audio device"]} for i in range(16)]
with_mic = summarize(ordinary + [{"id": "quiet", "rssi": -82, "company": 76, "name": "Speaker 3", "types": mic}])
assert len(with_mic) == 17 and all(not d.review for d in with_mic[:-1])
assert named(with_mic)[0].id == "quiet" and "Mic control" in with_mic[-1].label
assert "Apple · Bluetooth" in who(with_mic[-1]).plain
assert summarize([{"id": "mic", "rssi": -51, "types": mic, "name": "Voice recorder"}])[0].review == "Voice recorder"
assert not review_line({guest.ip: guest}, with_mic[:-1])
assert review_line({porch.ip: porch}, with_mic).plain == "REVIEW 2  ? Camera · ? Mic control"
privacy = Console(width=74, record=True, file=StringIO())
privacy.print(bluetooth_report(with_mic, ""))
privacy.print(results({porch.ip: porch}, LAN, []))
report = privacy.export_text()
assert report.count("REVIEW") == 2 and "? Mic control" in report and "? Camera" in report, report
assert "WATCH" not in report and "recording" not in report
preview = Console(width=74, record=True, file=StringIO())
legend, count = contacts({guest.ip: guest}, inputs, 74, 10)
preview.print(legend)
preview.print(results({guest.ip: guest}, LAN, []))
preview.print(bluetooth_report(inputs, ""))
report = preview.export_text()
assert count == 2 and report.count("? Input device") == 4 and report.count("? Printer") == 2, report
assert PRIVATE_MAKER in report and "PRIVATE" in report and UNKNOWN_MAKER in report, report
narrow = Console(width=26, record=True, file=StringIO())
narrow.print(contacts({guest.ip: guest}, inputs, 26, 10)[0])
assert narrow.export_text().count("? Input") == 2

# Live positions hold through jitter, a spike, and a reversal. Measure from the last accepted reading.
signal = RadarSignal()
readings = [-60, -57, -63, -52, -60, -56, -64, -65, -62, -61, -61]
assert [signal.update(r, t) for t, r in enumerate(readings)] == [-60] * 7 + [-65] * 3 + [-61]

# A redraw cannot confirm a move. Held readings keep nearby devices numbered in the same order.
signals = {}
pair = [{"id": "a", "name": "Watch", "rssi": -54, "t": 1}, {"id": "b", "name": "Phone", "rssi": -55, "t": 1}]
initial = summarize(pair, signals)
swapped = [dict(pair[1], rssi=-53, t=2), dict(pair[0], rssi=-56, t=2)]
assert summarize(swapped, signals) == initial
assert summarize(swapped)[0].id == "b"  # quick scans still use the measured median
shifted = [dict(pair[0], rssi=-60, t=3), pair[1]]
assert summarize(shifted, signals) == summarize(shifted, signals) == initial
shifted[0]["t"] = 4
assert summarize(shifted, signals)[1].band == band(-60, "ble")
assert summarize([], signals) == [] and not signals
assert summarize(pair, signals) == initial
ties = [dict(b, rssi=-60) for b in pair]
assert summarize(ties, {}) == summarize(ties[::-1], {})
assert summarize(ties[::-1])[0].id == "b"

s = Smoother()
s.add(-80)
s.add(-60)
assert s.trend == "steady"  # warming up: no arrows yet
for _ in range(20):
    s.add(-80)
assert s.trend == "steady"
for _ in range(5):
    s.add(-60)
assert s.trend == "warmer"
for _ in range(8):
    s.add(-90)
assert s.trend == "colder"
s.restart()  # new ID: old reading stays until the next sample re-seeds
assert s.fast is not None and s.trend == "steady"
s.add(-50)
assert s.fast == s.slow == -50

assert signal_bar(-120, 5) == 0 and signal_bar(-30, 5) == 5 and signal_bar(-65, 40) == 20

# Live mode forgets Bluetooth records older than the window; newer ones (and the list object) stay.
recs = [{"t": 1.0}, {"t": 2.0}, {"t": 9.0}]
same = recs
drop_stale(recs, now=11.0, window=5.0)
assert recs is same and recs == [{"t": 9.0}]
drop_stale(recs, now=100.0, window=5.0)
assert recs == []

# No samples from before Enter, from another device or from a single burst.
packets = [{"t": t, "id": "a", "rssi": level} for t, level in (
    (8, -40), (10.1, -30), (10.5, -61), (10.6, -10), (11, -59), (12, 127), (26, -33))]
packets.insert(3, {"t": 10.55, "id": "b", "rssi": -42})
assert position_readings(packets, "a", 10) == [-61, -59]
assert position_readings(packets, "missing", 10) == []


def six_stops(ahead=-65, back=-65, left=-65, right=-65, end=-65):
    return [[level] * READINGS for level in (-65, ahead, back, left, right, end)]


for offset, expected in (
    ({"ahead": -52}, "↑ Ahead"), ({"back": -52}, "↓ Back"),
    ({"left": -52}, "← Left"), ({"right": -52}, "→ Right"),
    ({"ahead": -52, "left": -54}, "↖ Ahead left"), ({"ahead": -52, "right": -54}, "↗ Ahead right"),
    ({"back": -52, "left": -54}, "↙ Back left"), ({"back": -52, "right": -54}, "↘ Back right"),
):
    positions = six_stops(**offset)
    positions[1][0] = -95  # one outlier shouldn't swing the estimate
    assert estimate_direction(positions) == (expected, "High")
assert estimate_direction(six_stops(right=-59)) == ("→ Right", "Moderate")
noisy = six_stops(ahead=-54)
noisy[1] = [-80, -70, -54, -48, -47]
for inconclusive in ([], six_stops()[:-1], six_stops(), noisy, six_stops(left=-62), six_stops(left=-45, right=-58),
                     six_stops(ahead=-54, end=-58), six_stops(back=-83), six_stops(left=-50, right=-50)):
    assert estimate_direction(inconclusive) == ("Direction unclear", "Low")

# Same-name devices stay selectable. The guide locks on the chosen ID even when the other is stronger.
pair_ads = [{"id": key, "name": "Office", "rssi": level, "t": 100} for key, level in
            (("louder", -41), ("target", -67))]
assert len(summarize(pair_ads)) == 1 and len(summarize(pair_ads, distinct=True)) == 2
for width, height in ((29, 12), (30, 12), (40, 12), (80, 24)):
    guide = Console(width=width, height=height, record=True, file=StringIO())
    for step in range(7):
        guide.print(locate_view(guide, near, six_stops(ahead=-50)[:step], "Hold still · Enter measure"))
        screen = guide.export_text()
        assert "hinge" in screen and "trackpad" in screen and "q quit" in screen
        assert ("↑ Ahead" in screen) == (step == 6)
        assert len(screen.splitlines()) <= height and max(map(cell_len, screen.splitlines())) <= width, screen


def guide_keys():
    yield "down"
    yield "\r"
    yield "\r"
    clock.return_value += 16  # Lost the chosen signal. A new same-name ID must not replace it.
    scanner.records.extend(dict(pair_ads[0], t=110 + i) for i in range(5))
    yield ""
    for row in six_stops(ahead=-52):
        yield "\r"
        for i, level in enumerate(row, 1):
            scanner.records.append(dict(pair_ads[0], t=clock.return_value + i))
            scanner.records.append(dict(pair_ads[1], t=clock.return_value + i, rssi=level))
        clock.return_value += len(row)
        yield ""
    yield "r"
    yield "d"
    yield "m"


with (patch("sys.stdin", StringIO()), patch("privacy_scanner.radar.time.monotonic", return_value=100) as clock,
      patch("privacy_scanner.radar.Keys.read", side_effect=guide_keys()), patch("privacy_scanner.radar.BleScan") as scanner,
      patch("privacy_scanner.radar.Display.show", side_effect=guide.print)):
    scanner.records, scanner.error = pair_ads.copy(), ""
    try:
        locate(Display(guide), Keys(), scanner, {}, summarize(pair_ads))
        raise AssertionError("m must leave Locate device")
    except BackToMenu:
        pass
    screen = guide.export_text()
    assert "Too few readings" in screen and "↑ Ahead" in screen and "High signal confidence" in screen, screen
    assert screen.count("1/6   CENTER") >= 2 and "Listening for Bluetooth" in screen

for width, height in ((40, 12), (60, 24), (80, 24)):
    out = Console(width=width, height=height, record=True, file=StringIO())
    out.print(menu_view(out, 4))
    screen = out.export_text()
    assert all(label in screen for label, _ in MENU) and "›  4   Find Bluetooth device" in screen, screen
    assert len(screen.splitlines()) + 2 <= height and max(map(cell_len, screen.splitlines())) <= width
    if width == 40:
        assert "PRIVACY SCANNER" in screen, screen

with patch("sys.stdin", StringIO("\n2\n")):
    assert menu(out) == "1" and menu(out) == "2"

out.is_interactive = True
with patch("sys.stdin.isatty", return_value=True), patch("privacy_scanner.radar.Keys") as keys:
    keys.return_value.__enter__.return_value.read_or_quit.side_effect = ["up", "\n", "2", "down", "\r"]
    assert menu(out) == "5" and menu(out) == "3"


def menu_updates(env, width=80, height=24):
    """Capture each key's writes separately, including the final teardown."""
    stream = StringIO()
    frames = []

    def keys():
        for key in ("down", "2", BackToMenu, "4", "up", "\r"):
            frames.append([args[0] for args, _ in write.call_args_list if args[0]])
            write.reset_mock()
            yield key

    with (patch.dict("os.environ", env, clear=True), patch.object(stream, "isatty", return_value=True),
          patch.object(stream, "write", wraps=stream.write) as write, patch("sys.stdin.isatty", return_value=True),
          patch("privacy_scanner.radar.Keys") as keyboard):
        terminal = Console(file=stream, width=width, height=height, force_terminal=True, color_system="truecolor")
        keyboard.return_value.__enter__.return_value.read_or_quit.side_effect = keys()
        assert menu(terminal) == "3"
    initial, down, same, escape, number, up = frames
    assert len(initial) == 1 and "NETWORK" in initial[0] and not same and not escape
    assert "quit" in initial[0]
    for writes, old, new in ((down, 1, 2), (number, 2, 4), (up, 4, 3)):
        assert len(writes) == 1
        update = writes[0]
        assert "NETWORK" not in update and "Enter start" not in update and "iVBORw0KGgo" not in update
        assert "\033[2J" not in update and update.count("›") == 1
        plain = re.sub(r"\033\[[\d;]*m", "", update)
        assert f"›  {new} " in plain
        lines = re.split(r"\033\[\d+;1H", plain)
        assert lines[0] == "" and all(cell_len(line) == width for line in lines[1:])
        for i, (label, hint) in enumerate(MENU, 1):
            assert (label in update) == (i in (old, new))
            if 34 <= width < 66 and height >= 14:
                assert (hint in update) == (i == new)
    assert "\033[?25h" in stream.getvalue()
    return stream.getvalue().count("iVBORw0KGgo")


for flag in ("RADAR_TEXT", "NO_COLOR"):
    assert menu_updates({"TERM_PROGRAM": "WarpTerminal", flag: "1"}) == 0
assert menu_updates({}, 40) == 0
assert menu_updates({}, 30, 12) == 0

# Resize through both layouts, then interrupt after a selection change.
masthead.cache_clear()
stream = StringIO()
with (patch.dict("os.environ", {"TERM": "xterm-kitty", "KITTY_WINDOW_ID": "8"}, clear=True),
      patch.object(stream, "isatty", return_value=True), patch("sys.stdin.isatty", return_value=True),
      patch("privacy_scanner.radar.Keys") as keyboard, patch.object(Image.Image, "save", autospec=True, side_effect=Image.Image.save) as save):
    terminal = Console(file=stream, width=80, height=24, force_terminal=True, color_system="truecolor")

    def resize_keys():
        terminal.width = 40
        yield "4"
        yield "up"
        terminal.width = 80
        yield ""
        yield "down"
        yield KeyboardInterrupt

    keyboard.return_value.__enter__.return_value.read_or_quit.side_effect = resize_keys()
    try:
        menu(terminal)
        raise AssertionError("menu swallowed interrupt")
    except KeyboardInterrupt:
        pass
    output = stream.getvalue()
    assert output.count("NETWORK") == 3 and output.count("iVBORw0KGgo") == 2
    assert save.call_count == 1 and output.count("a=d,d=I,") == 2
    assert "\033[?25h" in output and not terminal.is_alt_screen

with (patch("sys.argv", ["scanner.py"]), patch("privacy_scanner.radar.Console", return_value=out),
      patch.object(out.file, "isatty", return_value=True), patch.object(out, "clear") as clear,
      patch("privacy_scanner.radar.menu", side_effect=["3", "1"]) as choose, patch("privacy_scanner.radar.find", side_effect=BackToMenu),
      patch("privacy_scanner.radar.scan") as run_scan, patch("sys.stdin", StringIO())):
    main()
    clear.assert_called_once_with()
    choose.assert_called_with(out, 3)
    run_scan.assert_called_once_with(out, live=True)

for tty in (True, False):
    with (patch("sys.argv", ["scanner.py", "--find", "router"]),
          patch("privacy_scanner.radar.Console", return_value=out), patch("privacy_scanner.radar.find"),
          patch.object(out.file, "isatty", return_value=tty), patch.object(out, "clear") as clear):
        main()
        assert clear.call_count == int(tty)

with patch("sys.stdin", StringIO()), patch("privacy_scanner.radar.Keys.read", side_effect=["Q", "x", "\x7f", "é", "q", "m", "\r"]):
    keys = Keys()
    keys.fd = 0
    assert keys.ask(out, "Device name") == "Qéqm"
    assert keys.controls("Space resume") == "Space resume · Esc/m menu · q quit"

# Windows console keys include two-character arrow sequences and Unicode input.
with patch("privacy_scanner.radar.msvcrt") as keyboard, patch("sys.stdin") as inp:
    inp.fileno.return_value = 0
    with Keys() as keys:
        keyboard.kbhit.return_value = False
        assert keys.read() == ""
        keyboard.kbhit.return_value = True
        keyboard.getwch.side_effect = ["\xe0", "H", "\0", "P", "é", "\r", "\x1b", "q"]
        assert [keys.read() for _ in range(5)] == ["up", "down", "é", "\r", "\x1b"]
        try:
            keys.read_or_quit()
            raise AssertionError("q must quit on Windows")
        except SystemExit as exc:
            assert exc.code == 0

# Leave a paused direct finder, switch modes after two errors, then quit from the same menu.
with (patch("sys.argv", ["scanner.py", "--find", "router"]),
      patch("privacy_scanner.radar.Console", return_value=out), patch("sys.stdin"), patch.object(Keys, "__enter__", lambda self: self),
      patch("privacy_scanner.radar.Keys.read", side_effect=[" ", "m", "4", "\r", "m", "\r", "m", "1", "\r", "\x1b", "q"]),
      patch("privacy_scanner.radar.wifi_rssi", return_value=-60), patch("privacy_scanner.radar.BleScan") as ble,
      patch("privacy_scanner.radar.network_info", return_value=None), patch("privacy_scanner.radar.menu", wraps=menu) as choose):
    ble.return_value.error = "Bluetooth is turned off"
    try:
        main()
        raise AssertionError("q did not quit")
    except SystemExit as exc:
        assert exc.code == 0
    assert [call.args[1] for call in choose.call_args_list] == [3, 4, 1]
    ble.return_value.stop.assert_called_once()
    screen = out.export_text()
    assert "Bluetooth is turned off" in screen and "Not connected to a network" in screen

with patch("sys.stdin", StringIO()), patch("privacy_scanner.radar.wifi_rssi", return_value=None):
    try:
        find(out, "router")
        raise AssertionError("a failed non-interactive finder should exit")
    except SystemExit as exc:
        assert exc.code == 1

device = Device(ROUTER, ROUTER_MAC, "Netgear", nick="Office")
with (patch("sys.stdin", StringIO()), patch("privacy_scanner.radar.Keys.ask", side_effect=["1", None]),
      patch("privacy_scanner.radar.save_memory") as save):
    assert rename(out, {ROUTER: device}, {ROUTER_MAC: device.nick}) == ""
    assert device.nick == "Office" and not save.called

# Quit every mode without touching hardware or waiting for the sweep to finish.
info = ("en0", "192.168.1.23", "255.255.255.0", ROUTER, "86:00:00:00:00:01")

with (patch("privacy_scanner.radar.network_info", return_value=info),
      patch("privacy_scanner.radar.probe", side_effect=len),
      patch("privacy_scanner.radar.BleScan") as scanner, patch("sys.stdin", StringIO())):
    denied = Console(file=StringIO(), width=90)
    try:
        scan(denied, False)
        raise AssertionError("Blocked scan returned success")
    except SystemExit as exc:
        assert exc.code == 1
    assert "Scan blocked" in denied.file.getvalue() and "local network" in denied.file.getvalue().lower()
    scanner.assert_not_called()

for error, hint in (("Permission denied", "isn't allowed"), ("not authorized", "isn't allowed"),
                    ("Bluetooth powered off", "turned off"), ("no adapter", "scan failed")):
    message = explain(error)
    report = bluetooth_report([], message).plain
    assert "Bluetooth unavailable" in report and hint in report
    with patch("privacy_scanner.radar.BleScan") as scanner, patch("sys.stdin", StringIO()):
        scanner.return_value.error = message
        denied = Console(file=StringIO(), width=100)
        try:
            find(denied, "buds")
            raise AssertionError("Unavailable Bluetooth returned success")
        except SystemExit as exc:
            assert exc.code == 1
        assert hint in denied.file.getvalue()
        scanner.return_value.stop.assert_called_once()

# Enter through option 5 or the live shortcut, select an unnamed device, then leave by menu.
for entry in (["5", "\r", ""], ["\r", "", "l"]):
    stream = StringIO()
    console = Console(width=64, height=20, file=stream, force_terminal=True, color_system=None)
    console.is_interactive = True
    with (patch("sys.argv", ["scanner.py"]), patch("sys.stdin"),
          patch.object(Keys, "__enter__", lambda self: self), patch("privacy_scanner.radar.Console", return_value=console),
          patch("privacy_scanner.radar.network_info", return_value=info), patch("privacy_scanner.radar.probe", return_value=0),
          patch("privacy_scanner.radar.neighbors", return_value={}), patch("privacy_scanner.radar.wifi_rssi", return_value=None),
          patch("privacy_scanner.radar.Zeroconf"), patch("privacy_scanner.radar.threading"), patch("privacy_scanner.radar.load_memory", return_value={}),
          patch("privacy_scanner.radar.BleScan") as ble, patch("privacy_scanner.radar.time.monotonic", return_value=100) as clock):
        ble.return_value.error = ""
        ble.return_value.records = [{"id": "aabbcc", "rssi": -55, "t": 102 if entry[0] == "5" else 100}]

        def locator_keys():
            for key in entry:
                if key == "" and entry[0] == "5":
                    clock.return_value += 4
                yield key
            yield from ("\r", "m", "q")

        with patch("privacy_scanner.radar.Keys.read", side_effect=locator_keys()):
            try:
                main()
                raise AssertionError("q must quit after leaving Locate device")
            except SystemExit as exc:
                assert exc.code == 0
        assert "LOCATE DEVICE" in stream.getvalue() and "…aabbcc" in stream.getvalue(), stream.getvalue()
        ble.assert_called_once_with(0)
        ble.return_value.stop.assert_called_once()

for run, arg, seconds in ((find, "router", 4), (find, "buds", 4), (scan, True, 4), (scan, False, 4),
                          (scan, False, 0)):  # zero skips straight to finishing safety checks
    with (patch("sys.stdin", StringIO()), patch("privacy_scanner.radar.Keys.read", side_effect=["q"]) as read,
          patch("privacy_scanner.radar.wifi_rssi", return_value=-60), patch("privacy_scanner.radar.BleScan") as ble,
          patch("privacy_scanner.radar.network_info", return_value=info), patch("privacy_scanner.radar.probe", return_value=0) as probe,
          patch("privacy_scanner.radar.neighbors", return_value={}), patch("privacy_scanner.radar.save_memory"),
          patch("privacy_scanner.radar.Zeroconf") as bonjour,
          patch("privacy_scanner.radar.threading"), patch("privacy_scanner.radar.load_memory", return_value={}),
          patch("privacy_scanner.radar.SCAN_SECONDS", seconds)):
        ble.return_value.error = ""
        ble.return_value.records = []
        try:
            run(out, arg)
            raise AssertionError("q did not quit")
        except SystemExit as exc:
            assert exc.code == 0
        if arg != "router":
            ble.return_value.stop.assert_called_once()
        if run == scan:
            bonjour.assert_called_once_with(interfaces=[info[1]])
            bonjour.return_value.close.assert_called_once()

        # Pause ignores other commands. Resume accepts a manual rescan in Live radar only.
        read.side_effect = [" ", "r", " ", "r", "\x1b"] if arg else ["m"]
        probe.reset_mock()
        ble.reset_mock()
        bonjour.reset_mock()
        try:
            run(out, arg)
            raise AssertionError("Esc or m did not return to the menu")
        except BackToMenu:
            pass
        if arg != "router":
            assert ble.return_value.stop.call_count == ble.call_count == (2 if arg else 1)
        if run == scan:
            assert probe.call_count == (2 if arg else 1)
            assert bonjour.return_value.close.call_count == bonjour.call_count == ble.call_count

# A Bluetooth child that cannot start must not prevent a network report.
with (patch("sys.stdin", StringIO()), patch("privacy_scanner.radar.network_info", return_value=info),
      patch("privacy_scanner.radar.probe", return_value=0), patch("privacy_scanner.radar.gather", return_value=CLEAN),
      patch("privacy_scanner.radar.SCAN_SECONDS", 0), patch("privacy_scanner.radar.Zeroconf"),
      patch("privacy_scanner.radar.load_memory", return_value={}), patch("socket.gethostname", return_value="Example"),
      patch("privacy_scanner.proximity.subprocess.Popen", side_effect=OSError("unavailable"))):
    report = Console(file=StringIO(), width=90)
    scan(report, False)
    output = report.file.getvalue()
    assert all(word in output for word in ["PRIVACY CHECK", "Example", "Bluetooth unavailable"]), output

# Renders in a narrow (74-column) terminal with the threat verdict and worst issue showing.
devices = {ROUTER: Device(ROUTER, ROUTER_MAC, "Netgear", "router"), "192.168.1.23": Device("192.168.1.23", "", "", "you")}
progress = sweep_status(1, 253, devices, True)
assert with_controls(progress, 74 - 4, "q quit").plain.endswith("\nq quit")
assert with_controls(progress, 80 - 4, "q quit").plain.endswith(" · q quit")
FEED = [("12:01", "old news", ""), ("12:02", "+ joined  Sonos · 192.168.1.9", ""), ("12:03", "b", ""), ("12:04", "c", "")]


def live_export(findings):
    out = Console(width=74, height=30, record=True, file=StringIO())
    status = live_status(out, band(-41, "wifi"), s, findings, devices, [near, far], "", 12.4, FEED)
    out.print(radar_panel(out, 5.0, "LIVE", devices, [], [near, far], status, verdict(findings)))
    return out.export_text()


host = "Mac" if sys.platform == "darwin" else "PC"
screen = live_export(check(firewall=False))
assert "FIREWALL OFF" in screen and "next scan 12 s" in screen, screen
# The answer is the first line inside the panel; the feed shows the last three changes only.
assert f"Network looks fine. Your {host} has 1 thing to fix." in screen.splitlines()[1], screen
assert "12:02  + joined  Sonos" in screen and "old news" not in screen

# Crowded scans keep the controls visible, even with wide names and a wrapped verdict.
crowd = [near._replace(id=str(i), name=f"Phone {i} " + "界" * 30) for i in range(12)]
blips = [Blip(b.id, str(i), "cyan", b.band.radius, 0) for i, b in enumerate(crowd[:9], 1)]
for width, height in ((40, 18), (68, 22), (80, 24), (100, 32)):
    out = Console(width=width, height=height, record=True, file=StringIO())
    findings = check(firewall=False)
    hint = "Space pause · r rescan · n name · w watch · l locate · f fix · Esc/m menu · q quit"
    status = live_status(out, band(-41, "wifi"), s, findings, devices, crowd, "", 12, FEED, hint)
    out.print(radar_panel(out, 5.0, "LIVE", devices, blips, crowd, status, verdict(findings)))
    frame = out.export_text()
    assert len(frame.splitlines()) <= height and max(map(cell_len, frame.splitlines())) <= width, frame
    assert all(label in frame for label in ("FIREWALL OFF", "Phone 0", "more", *hint.split(" · "))), frame
    assert "unnamed" not in frame and ("★" in frame) == (width >= 68), frame
    out.print(radar_panel(out, 5.0, "LIVE", {**devices, porch.ip: porch}, [], with_mic, status, verdict(findings)))
    frame = out.export_text()
    assert "REVIEW 2" in frame and "? Camera" in frame and "w watch" in frame and "FIREWALL OFF" in frame, frame
    assert len(frame.splitlines()) <= height and max(map(cell_len, frame.splitlines())) <= width, frame

# The one-sentence answer: the network half follows the worst network finding, the Mac half counts real fixes.
said = lambda findings: verdict(findings).plain.split(" ", 1)[1]  # noqa: E731  (drop the meter)
assert said(check()) == f"Network looks fine. Your {host} is fine."
assert said(airplay) == f"Network looks fine. Your {host} is fine."  # an "i" note is not a thing to fix
assert said(check(wifi="WPA2 Personal", ports={22})) == f"Network is OK, with care. Your {host} has 1 thing to fix."
assert said(spoof) == f"Don't trust this network. Your {host} is fine."
assert said(blank) == f"Couldn't check the network. Couldn't check your {host}."

assert said([]) == said(blank)
for partial in (check(wifi=None), check(dns=[]), check(dhcp=None), check(router_macs=set())):
    assert said(partial) == f"Network checks incomplete. Your {host} is fine."
    assert "Network checks incomplete." in live_export(partial)
for partial in (check(ports=None), check(firewall=None)):
    assert said(partial) == f"Network looks fine. {host} checks incomplete."
assert f"1 thing to fix. {host} checks incomplete." in said(check(firewall=False, ports=None))
assert "Don't trust this network. Network checks incomplete." in said(check(wifi=None, arp={**ARP_OK, "192.168.1.66": ROUTER_MAC}))
with patch("privacy_scanner.checks.sh", return_value=""):
    missing = gather("en0", info[1])
    assert missing["ports"] is None and missing["firewall"] is None

# Change feed: the first look is not news unless it is HIGH (alarm); later looks report what appeared and cleared.
assert issue_events(None, {"Firewall is off: x": MEDIUM}) == []
assert issue_events(None, {"fake router": HIGH}) == [("✖ fake router", "bold red", True)]
assert issue_events({"Firewall is off: x": MEDIUM}, {"Firewall is off: x": MEDIUM}) == []
assert issue_events({}, {"dns": MEDIUM}) == [("! dns", "bold yellow", False)]
assert issue_events({"Firewall is off: x": MEDIUM}, {}) == [("✔ cleared: Firewall is off", "green", False)]

# Devices follow the ARP table: newcomers join; in live mode the absent ones leave, but never you or the router.
home = {"192.168.1.23": Device("192.168.1.23", "", "", "you")}
joined, left = sync(home, {ROUTER: ROUTER_MAC, "192.168.1.11": "86:d6:49:c9:4a:fc"}, ROUTER, 1.0, forget=True)
assert [d.ip for d in joined] == [ROUTER, "192.168.1.11"] and not left and home[ROUTER].role == "router"
joined, left = sync(home, {}, ROUTER, 2.0)  # quick scan never forgets
assert not joined and not left and len(home) == 3
joined, left = sync(home, {}, ROUTER, 3.0, forget=True)
assert [d.ip for d in left] == ["192.168.1.11"] and sorted(home) == [ROUTER, "192.168.1.23"]
prior = Device(guest.ip, guest.mac, PRIVATE_MAKER, nick="My phone", watched=True)
joined, left = sync({guest.ip: prior}, {guest.ip: "02:00:00:00:00:02"}, ROUTER, 4.0, forget=True)
assert left == [prior] and len(joined) == 1 and not joined[0].nick and not joined[0].watched
assert "Phone" in screen and max(map(len, screen.splitlines())) <= 74
assert re.search(r" 1 +Phone\b", screen) and "1 more, unnamed" in screen, screen  # named device is numbered, the other counted
assert "FIREWALL ON" in live_export(check()) and "FIREWALL ?" in live_export(evaluate({}, ROUTER, set(), {}, LAN))
airplay_live = live_export(airplay)
assert "i  AirPlay Receiver is open" in airplay_live and "→" not in airplay_live  # banner; live view shows no fixes

# The device table keeps names, full IPs and tags in that same 74 columns (it used to squeeze them to nothing).
lan = {ROUTER: Device(ROUTER, ROUTER_MAC, "Fiberhome Telecommunication Technologies Co.,LTD", "router"),
       "192.168.1.23": Device("192.168.1.23", "26:f2:b6:c2:00:01", PRIVATE_MAKER, "you", 0.0, "Demo-MacBook-Pro"),
       "192.168.1.100": Device("192.168.1.100", "9c:6b:00:b8:00:01", "ASRock Incorporation")}
out = Console(width=74, record=True, file=StringIO())
out.print(results(lan, LAN, check(arp={**ARP_OK, "192.168.1.100": ROUTER_MAC})))
screen = out.export_text()
for word in ("Demo-MacBook-Pro", "192.168.1.100", "ROUTER", "YOU", "PRIVATE", "FAKE ROUTER", "ASRock"):
    assert word in screen, (word, screen)
assert max(map(len, screen.splitlines())) <= 74, screen


# A network's first sweep is remembered quietly; after that an unseen device is NEW; saved names come back.
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

tv, phone = Device("192.168.1.5", "aa:aa:aa:00:00:01", "Sony"), Device("192.168.1.6", "aa:aa:aa:00:00:02", "Apple")
me = Device("192.168.1.23", "aa:aa:aa:00:00:09", "Apple", "you")
known: dict[str, str] = {}
assert remember(known, {"a": tv, "me": me}, quiet=True) == [tv] and not tv.new and known == {tv.mac: ""}
assert remember(known, {"a": tv, "b": phone}, quiet=False) == [phone] and phone.new and not tv.new
known[tv.mac] = "Living room TV"
again = Device("192.168.1.5", tv.mac, "Sony")
assert remember(known, {"a": again}, quiet=False) == [] and again.label == "Living room TV" and not again.new
store = Path(tempfile.mkdtemp()) / "sub" / "devices.json"
assert load_memory(store) == {}
save_memory(known, store)
assert load_memory(store) == known
shown = Console(width=74, record=True, file=StringIO())
shown.print(results({"a": again, "b": phone}, LAN, []))
assert "Living room TV" in (text := shown.export_text()) and "NEW" in text, text

# Watch marks are opt-in, separate from names, and keyed by the selected address.
with tempfile.TemporaryDirectory() as tmp, patch("sys.stdin", StringIO()):
    path = Path(tmp) / "watch.json"
    watched = {}
    local = {me.ip: me, guest.ip: guest}
    quiet = [{"id": "silent", "rssi": -43}, {"id": "buds", "rssi": -50, "name": "Earbuds"}]
    with patch("privacy_scanner.radar.WATCHES", path), patch("privacy_scanner.radar.Keys.ask", side_effect=["2", "2"]):
        assert "Watching" in watch(shown, {porch.ip: porch}, summarize(quiet), watched)
        assert porch.watched and watched == {porch.mac: "Network"}
        assert "Unwatched" in watch(shown, {porch.ip: porch}, summarize(quiet), watched)
        assert not watched and not porch.watched
        path.unlink()
        shown.export_text()
    with patch("privacy_scanner.radar.WATCHES", path), patch("privacy_scanner.radar.Keys.ask", side_effect=[None, "3", "2", "1", "1"]):
        assert not watch(shown, local, summarize(quiet), watched)
        assert not path.exists() and "1  ? Headphones" in shown.export_text()
        assert "Watching" in watch(shown, local, summarize(quiet), watched)
        assert guest.watched and not me.watched and load_memory(path) == {guest.mac: "Network"}
        assert "Watching" in watch(shown, local, summarize(quiet), watched)
        assert load_memory(path) == {guest.mac: "Network", "silent": "Bluetooth"}
        nearby = summarize(quiet, watched=load_memory(path))
        assert nearby[0].watched and not nearby[0].label and not nearby[1].watched
        shown.export_text()
        shown.print(contacts(local, nearby, 74, 10)[0])
        shown.print(results(local, LAN, []))
        shown.print(bluetooth_report(nearby, ""))
        assert shown.export_text().count("WATCH") == 4
        compact = Console(width=36, record=True, file=StringIO())
        assert "Unwatched" in watch(compact, local, nearby, watched)
        frame = compact.export_text()
        assert "Type unknown" in frame and guest.ip in frame and max(map(cell_len, frame.splitlines())) <= 36
        assert not summarize(quiet, watched=load_memory(path))[0].watched
        assert "Unwatched" in watch(shown, {}, [], watched)  # Remove a device even while it is away.
        assert not load_memory(path)

# An unrelated, stronger device with the same name must never take the flag.
twins = summarize([dict(quiet[1], id="other", rssi=-35), quiet[1]], watched={"buds"})
assert [(d.id, d.watched) for d in twins] == [("other", False), ("buds", True)]

# f opens the pane for the top issue: the firewall first, then by severity; nothing to open when all is well.
assert fix_target(check()) is None
with patch("sys.platform", "darwin"):
    assert fix_target(check(firewall=False))[1] == "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall"
    assert fix_target(airplay)[0] == "AirDrop & Handoff"
for platform in ("win32", "linux"):
    with patch("sys.platform", platform):
        assert fix_target(check(firewall=False)) is None
foot = Console(width=74, record=True, file=StringIO())
foot.print(live_status(foot, None, s, None, {}, [], "", 5, hint="f fix · n name · q quit"))
assert "next scan 5 s · f fix · n name · q quit" in foot.export_text()

narrow = Console(width=40, height=18, record=True, file=StringIO())
narrow.print(results(lan, LAN, check(arp={**ARP_OK, "192.168.1.100": ROUTER_MAC}), narrow.width))
narrow.print(bluetooth_report([near, far], "", narrow.width))
frame = narrow.export_text()
for word in ("Demo-MacBook-Pro", "192.168.1.100", "PRIVATE", "FAKE ROUTER", "Phone", "-44 dBm", "very near"):
    assert word in frame, (word, frame)

for kind in ("wifi", "ble"):
    level = Smoother()
    display = Display(narrow)
    for delay, expected in ((0, "Listening"), (0, "-52 dBm"), (6, "Signal lost")):
        narrow.print(finder_view(display, "[/red] Headphones", kind, level, delay, "q quit"))
        frame = narrow.export_text()
        assert expected in frame and "[/red] Headphones" in frame and "q quit" in frame, frame
        assert len(frame.splitlines()) <= 12 and max(map(cell_len, frame.splitlines())) <= 40
        level.add(-52)

wide = Console(width=140, height=48, record=True, file=StringIO())
wide.print(radar_panel(wide, 1, "SWEEPING", devices, [], [near], progress))
frame = wide.export_text()
assert 30 < len(frame.splitlines()) <= 48 and max(map(cell_len, frame.splitlines())) == 140
assert any(0x2800 < ord(ch) <= 0x28ff for ch in frame)

# Two beam angles entirely in the right half must leave the left half pixel-identical.
still, moving = (radar_image(17, angle, 1.3, []) for angle in (0, .3))
assert still.mode == "P" and still.getpalette() == moving.getpalette()
left = (0, 0, still.width // 2 - 2, still.height)
assert still.crop(left).tobytes() == moving.crop(left).tobytes() and still.tobytes() != moving.tobytes()

# Capture complete Rich frames. A control clipped during layout would leave a blank rectangle.
for protocol, env in (("kitty", {"TERM": "xterm-kitty", "KITTY_WINDOW_ID": "8"}),
                      ("iterm", {"TERM_PROGRAM": "WarpTerminal"}),
                      ("iterm", {"TERM_PROGRAM": "iTerm.app", "ITERM_SESSION_ID": "test"})):
    assert menu_updates(env) == 1
    with patch.dict("os.environ", env, clear=True):
        stream = StringIO()
        tty = Console(width=80, height=28, file=stream, force_terminal=True, color_system="truecolor")
        tty.is_interactive = True
        assert Display(tty).protocol is None  # forced color is not proof of a TTY
        with patch.object(stream, "isatty", return_value=True):
            for flag in ("TMUX", "NO_COLOR", "RADAR_TEXT", "SSH_TTY"):
                with patch.dict("os.environ", {flag: "1"}):
                    assert Display(tty).protocol is None
            small = Console(width=32, height=13, file=stream, force_terminal=True, color_system="truecolor")
            small.is_interactive = True
            panel = finder_view(Display(small), "Earbuds", "ble", level, 0, "Space pause · Esc/m menu · q quit")
            assert len(small.render_lines(panel)) <= small.height
            with Display(tty) as view:
                assert view.protocol == protocol
                view.show(menu_view(tty, 1, view))
                view.show(radar_panel(tty, 1, "SWEEPING", devices, [], [near], progress, display=view))
                view.show(radar_panel(tty, 1, "LIVE", devices, [], [near], progress, verdict(check()), view))
                for kind in ("wifi", "ble"):
                    view.show(finder_view(view, "Headphones", kind, level, 0, "q quit"))
                output = stream.getvalue()
                assert output.count("iVBORw0KGgo") == 5 and "Stronger" in output
                view.show(finder_view(view, "Headphones", "ble", level, 8, "q quit"))
            if protocol == "kitty":
                assert output.count("\033_Ga=T") == 5 and "q=2,C=1" in output
                assert f"a=d,d=I,i={view.image_id}," in stream.getvalue()
            else:
                assert output.count("\033]1337;File=inline=1;") == 5

            # The sweep moves independently of the text. A steady meter needs no terminal writes.
            with Display(tty, screen=True) as view:
                def paint(frame):
                    before = stream.tell()
                    with patch.object(stream, "write", wraps=stream.write) as write:
                        view.show(frame)
                    update = stream.getvalue()[before:]
                    assert write.call_count == int(bool(update))
                    if update:
                        assert update.count("\033[?2026h") == update.count("\033[?2026l") == 1
                        assert update.index("\033[?2026h") < update.index("\033[?2026l")
                        assert "\033[2J" not in update and "\033[2K" not in update
                        if "\033]1337;" in update:
                            # Warp keeps earlier images unless text overwrites their top-left cell.
                            frame_data = update.split("\033[?2026h")[1].split("\033[?2026l")[0]
                            replaced = " \033[1D\033]1337;" in frame_data
                            assert replaced == (env["TERM_PROGRAM"] == "WarpTerminal")
                    # Keep PNG headers, omit base64 that could coincidentally spell a label like LIVE.
                    return re.sub(r"([:;][A-Za-z0-9+/]{12})[A-Za-z0-9+/=]{100,}", r"\1", update)

                for title, head in (("SWEEPING", None), ("LIVE", verdict(check()))):
                    first = paint(radar_panel(tty, 1, title, devices, [], [near], progress, head, view))
                    assert title in first and "BLUETOOTH" in first
                    moved = paint(radar_panel(tty, 1.05, title, devices, [], [near], progress, head, view))
                    assert moved.count("iVBORw0KGgo") == 1
                    assert all(word not in moved for word in (title, "NETWORK", "checked", "│", "   "))
                for kind in ("wifi", "ble"):
                    signal = Smoother()
                    signal.add(-52)
                    first = paint(finder_view(view, "Device", kind, signal, 0, "pause"))
                    assert "FINDER" in first and "iVBORw0KGgo" in first
                    signal.add(-53)  # Smoothed reading still displays as -52 dBm.
                    assert not paint(finder_view(view, "Device", kind, signal, 1, "pause"))
                    paused = paint(finder_view(view, "Device", kind, signal, 1, "resume", paused=True))
                    assert "PAUSED" in paused and "iVBORw0KGgo" not in paused
                    signal.add(-72)
                    changed = paint(finder_view(view, "Device", kind, signal, 0, "pause"))
                    assert "-58 dBm" in changed and changed.count("iVBORw0KGgo") == 1
                    assert "Device" not in changed and "Stronger" not in changed
                    lost = paint(finder_view(view, "Device", kind, signal, 6, "pause"))
                    assert "Signal lost" in lost and "iVBORw0KGgo" not in lost
                    if protocol == "kitty":
                        assert f"a=d,d=I,i={view.image_id}," in lost
                    assert "iVBORw0KGgo" in paint(finder_view(view, "Device", kind, signal, 0, "pause"))
                    tty.width = 100
                    assert "Device" in paint(finder_view(view, "Device", kind, signal, 0, "pause"))
                    tty.width = 80
                    assert "Device" in paint(finder_view(view, "Device", kind, signal, 0, "pause"))
                view.stop()
                view.start()
                assert "Device" in paint(finder_view(view, "Device", kind, signal, 0, "pause"))
            assert not tty.is_alt_screen and "\033[?25h" in stream.getvalue()

            meter_png.cache_clear()
            before = stream.tell()
            with patch("privacy_scanner.radar.Keys") as keyboard, patch("privacy_scanner.radar.wifi_rssi", return_value=-52):
                keyboard.return_value.__enter__.return_value.read_or_quit.side_effect = ["", "", BackToMenu]
                try:
                    find(tty, "router")
                except BackToMenu:
                    pass
            assert meter_png.cache_info().misses == 1
            assert stream.getvalue()[before:].count("iVBORw0KGgo") == 1 and not tty.is_alt_screen

print("ok")
