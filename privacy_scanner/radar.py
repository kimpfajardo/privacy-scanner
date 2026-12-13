"""Interactive network and Bluetooth views for macOS, Windows and Linux."""
import argparse
import codecs
import ipaddress
import json
import math
import os
import select
import socket
import statistics
import sys
import threading
import time
import zlib
from collections import namedtuple
from contextlib import ExitStack
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

if sys.platform == "win32":
    import msvcrt
else:
    import termios
    import tty
    msvcrt = None

from netaddr import EUI, NotRegisteredError
from rich import box
from rich.console import Console, Group
from rich.padding import Padding
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text
from zeroconf import Zeroconf

from privacy_scanner.checks import GROUPS, HIGH, LOW, MEDIUM, OK, SEVERITY, UNKNOWN, YOUR_MAC, Finding, evaluate, gather, sh, worst
from privacy_scanner.graphics import BEAM, ICE, NEON, PEACH, PINK, RIM, Display, masthead, meter_png, radar_image
from privacy_scanner.hints import PRIVATE_MAKER, UNKNOWN_MAKER, bonjour_types, hinted_label, review_hint, type_clues
from privacy_scanner.network import neighbors, network_info
from privacy_scanner.proximity import (
    READINGS, SAMPLE_TIMEOUT, STOPS, Band, BleDevice, BleScan, RadarSignal, Smoother,
    band, drop_stale, estimate_direction, position_readings, summarize, wifi_rssi,
)

SCAN_SECONDS = 4.0
REKNOCK = 30.0  # live: knock on every address again this often, to catch newcomers
RECHECK = 60.0  # live: rerun the privacy checks this often
BLE_WINDOW = 10.0  # live: a Bluetooth device drops off after this long unheard
BLE_GONE = 60.0  # live: a named Bluetooth device is reported gone after this long unheard
FPS = 20
MAX_HOSTS = 1024


@dataclass
class Device:
    ip: str
    mac: str
    maker: str
    role: str = ""  # "you", "router" or ""
    found_at: float = 0.0
    name: str = ""  # from the network (reverse DNS)
    nick: str = ""  # the name you gave it; wins over name
    new: bool = False  # never seen before this run
    types: frozenset[str] = frozenset()
    watched: bool = False

    @property
    def review(self) -> str:
        return "" if self.role else review_hint(self.name, self.types)

    @property
    def label(self) -> str:
        if review := self.review:
            return hinted_label(self.nick or self.name, self.types, review)
        if self.nick or self.role or self.maker not in (PRIVATE_MAKER, UNKNOWN_MAKER):
            return self.nick or self.name
        return hinted_label(self.name, self.types)



def is_randomized(mac: str) -> bool:
    """A locally administered address alone can't tell us the device type or maker."""
    return bool(int(mac.split(":")[0], 16) & 0x02)


def scan_targets(net, my_ip: str) -> list[str]:
    if net.num_addresses > MAX_HOSTS:
        # Limit discovery to the local /24 on larger networks.
        net = ipaddress.ip_network(f"{my_ip}/24", strict=False)
    return [str(host) for host in net.hosts() if str(host) != my_ip]


def probe(targets: list[str]) -> int:
    """Poke every address once so the kernel ARPs it. Returns how many sends failed."""
    failed = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for ip in targets:
            try:
                sock.sendto(b"", (ip, 9))  # port 9 = discard
            except OSError:
                failed += 1
    return failed


def maker(mac: str) -> str:
    if is_randomized(mac):
        return PRIVATE_MAKER
    try:
        return EUI(mac).oui.registration().org.strip()
    except NotRegisteredError:
        return UNKNOWN_MAKER


def lookup_name(d: Device) -> threading.Thread:
    """Reverse-DNS in the background; daemon so a slow lookup never blocks exit."""

    def run():
        try:
            host = socket.gethostbyaddr(d.ip)[0]
        except OSError:
            return
        if host != d.ip:
            d.name = host.split(".")[0]

    (thread := threading.Thread(target=run, daemon=True)).start()
    return thread



TAU = 2 * math.pi
TITLE = "PRIVACY SCANNER"
SUN = (
    ("  ▄█████▄  ", "#ffe18b"),
    (" ▟███████▙ ", PEACH),
    ("▀▀▀▀▀▀▀▀▀▀▀", "#ff778d"),
    (" ▀▀▀▀▀▀▀▀▀ ", PINK),
    ("   ▀▀▀▀▀   ", "#c168fa"),
)
GLYPHS = {  # 3x5 pixel font, rows top to bottom, drawn two pixel-rows per line with half blocks
    "P": "### #.# ### #.. #..", "R": "### #.# ##. #.# #.#", "I": "### .#. .#. .#. ###",
    "V": "#.# #.# #.# #.# .#.", "A": ".#. #.# ### #.# #.#", "C": ".## #.. #.. #.. .##",
    "Y": "#.# #.# .#. .#. .#.", "S": ".## #.. .#. ..# ##.",
    "N": "#..# ##.# #.## #..# #..#", "E": "### #.. ##. #.. ###", " ": ".. .. .. .. ..",
}
HALF = {("#", "#"): "█", ("#", "."): "▀", (".", "#"): "▄", (".", "."): " "}

BEAM_SPEED = TAU / 2.4  # one turn every 2.4 s
TRAIL = 1.3  # radians of fading wake behind the beam
DOT = "•"  # an unnamed Bluetooth device: shown small, not numbered
MAX_NAMED = 9  # named Bluetooth devices get a number on the radar and a legend line
BAND_COLORS = {"very near": PEACH, "near": PINK, "far": RIM, "very far": ICE}  # hot -> cold
Blip = namedtuple("Blip", "key symbol color radius found_at")  # key picks the (decorative) angle; radius 0 = you, 1 = rim


def neon(line: str) -> Text:
    """Keep the cyan -> magenta fade aligned across every row of the pixel wordmark."""
    out = Text()
    for x, char in enumerate(line):
        out.append(char, NEON[x * len(NEON) // len(line)])
    return out


def banner(console: Console) -> Text:
    if console.width < 63 or console.height < 16:
        return Text.assemble(("  ◉  ", PEACH), neon(TITLE), style="bold")
    px = ["".join(GLYPHS[c].split()[row] + "." for c in TITLE) for row in range(5)]
    px.append("." * len(px[0]))
    art = Text(style="bold")
    logo = console.width >= 78
    if logo:
        art.append("  ").append(*SUN[0]).append("\n")
    for i, (top, bottom) in enumerate(zip(px[0::2], px[1::2]), 1):
        art.append("  ")
        if logo:
            art.append(*SUN[i]).append("  ")
        art.append(neon("".join(HALF[pair] for pair in zip(top, bottom))))
        if i < 3 or logo:
            art.append("\n")
    if logo:
        art.append("  ").append(*SUN[-1])
    return art


def mark(d: Device) -> tuple[str, str]:
    if d.role:
        return ("⌂", PEACH) if d.role == "router" else ("★", ICE)
    return ("◆", PINK) if is_randomized(d.mac) else ("●", RIM)


@lru_cache(maxsize=2)
def rings(ry: int) -> dict:
    # Braille packs a 2×4 grid into each cell, keeping small circles round.
    field = {}
    radius = 4 * ry - 2
    for y in range(-radius, radius):
        for x in range(-radius, radius):
            distance = math.hypot(x + .5, y + .5)
            if distance > radius:
                continue
            col, row = x + radius + 3, y + radius + 4
            mask = ((1, 2, 4, 64), (8, 16, 32, 128))[col % 2][row % 4]
            # Band boundaries: very near | near | far | very far (see proximity.EDGES)
            ring = next((color for r, color in ((.3, PEACH), (.6, PINK), (.9, RIM))
                         if abs(distance - r * radius) < .52), None)
            field.setdefault((row // 4, col // 2), []).append(
                (mask, math.atan2(y + .5, x + .5), ring, (x + 2*y) % 3 == 0))
    return field


def radar(t: float, blips: list[Blip], ry: int, display: Display | None = None):
    rx = 2 * ry  # At full size, 41x21 cells; terminal cells are ~2:1, so this reads as a circle
    beam = (t * BEAM_SPEED) % TAU
    points = []
    cells = {}
    if ry >= 9:  # band names, written in the gap below the center
        for offset, word in ((.45, "near"), (.75, "far")):
            for i, ch in enumerate(word):
                cells[ry + round(offset * (ry - .5)), rx - len(word) // 2 + i] = (ch, RIM)
    for b in sorted(blips, key=lambda b: (b.symbol != DOT, -b.radius)):  # dots first, then nearer ones on top
        a = zlib.crc32(b.key.encode()) % 360 * TAU / 360
        cell = (round(ry + b.radius * (ry - 0.5) * math.sin(a)), round(rx + b.radius * (rx - 1) * math.cos(a)))
        lit = (beam - a) % TAU < 1.6
        points.append((b.radius, a, b.symbol, b.color, lit or t - b.found_at < .6))
        # A fresh contact flashes; then it glows as the beam passes and dims behind it.
        if t - b.found_at < 0.6:
            cells[cell] = ("✸", "bold")
        elif b.symbol == DOT:
            cells[cell] = (DOT, f"dim {b.color}")
        else:  # a solid badge while the beam passes, plain bold after
            cells[cell] = (b.symbol, f"bold black on {b.color}" if lit else f"bold {b.color}")
    cells[(ry, rx)] = ("★", f"bold {ICE}")
    if display and display.protocol:
        return display.picture(radar_image(2 * ry - 1, beam, TRAIL, points), 2 * rx + 1, 2 * ry - 1)

    field = rings(ry)
    out = Text(no_wrap=True, overflow="crop")
    for row in range(1, 2 * ry):  # the top and bottom rows hold only the rim's tip: skipped to save two lines
        for col in range(2 * rx + 1):
            cell = row, col
            if cell in cells:
                out.append(*cells[cell])
                continue
            mask, style, phase = 0, "", 0
            for bit, angle, color, stipple in field.get(cell, ()):
                lag = (beam - angle) % TAU
                if color:
                    mask |= bit
                    style = color
                if lag < TRAIL and (lag < .55 or stipple):
                    mask |= bit
                    phase = max(phase, 1 - lag / TRAIL)
            if phase:
                style = BEAM[round(phase * (len(BEAM) - 1))]
            out.append(chr(0x2800 + mask) if mask else " ", style)
        if row < 2 * ry - 1:
            out.append("\n")
    return out


def priority(d: Device | BleDevice) -> tuple[bool, bool]:
    return not d.watched, not d.review


def named(nearby: list[BleDevice]) -> list[BleDevice]:
    """Keep watches and privacy clues visible when the radar is crowded."""
    return sorted((b for b in nearby if b.watched or b.label), key=priority)[:MAX_NAMED]


def review_line(devices: dict[str, Device], nearby: list[BleDevice]) -> Text:
    """Count visible signals, without treating them as confirmed threats or unique physical devices."""
    hints = [hint for d in (*devices.values(), *nearby) if (hint := d.review)]
    if not hints:
        return Text()
    kinds = " · ".join(f"? {kind}" for kind in dict.fromkeys(hints))
    return Text.assemble((f"REVIEW {len(hints)}  ", f"bold {PEACH}"), kinds, no_wrap=True, overflow="ellipsis")


def contacts(devices: dict[str, Device], nearby: list[BleDevice], width: int, rows: int) -> tuple[Group, int]:
    """Legend beside the radar: numbered Bluetooth devices, then who is on the network."""
    others = sorted((d for d in devices.values() if d.role != "you"),
                    key=lambda d: (priority(d), d.role != "router", d.found_at))
    fresh = sum(d.new for d in others)
    bluetooth = Text.assemble(("BLUETOOTH", f"bold {ICE}"), (f"  {len(nearby)}", "bold"))
    network = Text.assemble(("NETWORK", f"bold {PEACH}"), (f"  {plural(len(others), 'other')}", "bold"),
                            (f"  +{fresh} new" if fresh else "", f"bold {PINK}"), no_wrap=True, overflow="ellipsis")
    if rows < 5:
        return Group(bluetooth, network), 0

    # Share the available rows, giving either list space left over by the other.
    names = named(nearby)
    budget = rows - 3
    ble_rows = max(1, len(names) + (len(names) < len(nearby)))
    net_rows = min(8, max(1, len(others)), max(budget // 2, budget - ble_rows))
    ble_rows = budget - net_rows
    ble = Table.grid(padding=(0, 1), expand=True)
    ble.add_column(width=3)
    ble.add_column(ratio=1)  # the only column that gives way when space is tight; its text cuts off with …
    if width >= 34:
        ble.add_column(width=5)
    ble.add_column(width=9, justify="right")
    for i, b in enumerate(names[:ble_rows - (len(nearby) > ble_rows)], 1):
        row = [tag(str(i), ICE), Text.assemble(("WATCH " if b.watched else "", f"bold {PEACH}"),
               (" ".join((b.label or b.maker).split()), "bold"), no_wrap=True, overflow="ellipsis")]
        if width >= 34:
            bars = signal_bar(b.rssi, 5)
            row.append(Text("▮" * bars, ICE) + Text("▯" * (5 - bars), RIM))
        ble.add_row(*row, Text(b.band.label))
    parts = [bluetooth, ble]
    rest = len(nearby) - ble.row_count
    if rest or not nearby:
        more = f" {DOT}  {rest} more" + (", unnamed" if rest == sum(not (b.watched or b.label) for b in nearby) else "")
        parts.append(Text(more if nearby else "    Listening…", "dim", no_wrap=True, overflow="ellipsis"))

    net = Table.grid(padding=(0, 1), expand=True)
    net.add_column(width=3)
    net.add_column(ratio=1)
    if width >= 34:
        net.add_column(justify="right", no_wrap=True)
    for d in others[:net_rows - (len(others) > net_rows)]:
        symbol, _ = mark(d)
        name = " ".join((d.label or d.maker).split())
        row = [Text(f" {symbol} ", f"bold {PEACH}"), Text.assemble(("WATCH " if d.watched else "", f"bold {PEACH}"),
               ("NEW " if d.new else "", f"bold {PINK}"),
               (name, "bold" if d.label else ""), no_wrap=True, overflow="ellipsis")]
        if width >= 34:
            row.append(Text(d.ip, "dim"))
        net.add_row(*row)
    parts += [Text(""), network, net if others else Text("    Listening…", "dim")]
    if len(others) > net.row_count:
        parts.append(Text(f"    +{len(others) - net.row_count} more", "dim"))
    return Group(*parts), ble.row_count


def radar_panel(console: Console, t: float, title: str, devices: dict[str, Device], blips: list[Blip],
                nearby: list[BleDevice], status, head=None, display: Display | None = None) -> Panel:
    """head (live): the one-line answer, shown first. Without it, a caption explains the rings instead."""
    width = max(1, console.width - 4)
    caption = Text("★ You at center · Estimated range only · Angles are decorative", "dim")
    # Reserve the actual wrapped height of the verdict, alerts and keys before sizing the sweep.
    review = review_line(devices, nearby)
    if head and review:
        head = Group(head, review)
    fixed = console.render_lines(Group(head or caption, status), console.options.update_width(width))
    room = console.height - len(fixed) - 2
    parts = [head] if head else []
    subtitle = None
    if room >= 2:
        rows = room - 2 if room >= 12 else room
        ry = min(32, (rows + 1) // 2, (width - 28) // 4)
        if room >= 12:
            parts.append(Text(""))
        legend, count = contacts(devices, nearby, width - 4 * ry - 3 if ry >= 5 else width, rows)
        if ry >= 5:
            if head:
                subtitle = Text("★ You · Range only · No direction", ICE)
            visible = [b for b in blips if not b.symbol.isdigit() or int(b.symbol) <= count]
            grid = Table.grid(padding=(0, 2), expand=True)
            grid.add_column(width=4 * ry + 1)
            grid.add_column(ratio=1)
            grid.add_row(radar(t, visible, ry, display), legend)
            parts.append(grid)
        else:
            parts.append(legend)
        if room >= 12:
            parts.append(neon("─" * width))
    if not head:
        parts.append(caption)
    return Panel(Group(*parts, status), title=title, title_align="left", subtitle=subtitle,
                 subtitle_align="right", border_style=RIM, width=width + 4)


def sweep_status(t: float, pinged: int, devices: dict[str, Device], checking: bool) -> Text:
    filled = int(24 * min(1.0, t / SCAN_SECONDS))
    return Text.assemble(
        neon("▰" * 24)[:filled], ("▱" * (24 - filled), "dim"), f"  {pinged} checked · ",
        (f"{max(0, len(devices) - 1)} found", f"bold {ICE}"),
        (" · safety check…", "dim") if checking else (" · safety check ✔", ICE),
    )


def with_controls(line: Text, width: int, hint: str) -> Text:
    if len(hint) > width:
        rows = [""]
        for action in hint.split(" · "):
            if rows[-1] and len(rows[-1]) + 3 + len(action) > width:
                rows.append("")
            rows[-1] += (" · " if rows[-1] else "") + action
        hint = "\n".join(rows)
    sep = " · " if len(line.plain) + 3 + len(hint) <= width else "\n"
    return Text.assemble(line, sep, (hint, f"bold {ICE}"))


def live_status(console: Console, router: Band | None, smoother: Smoother, findings: list[Finding] | None,
                devices: dict[str, Device], nearby: list[BleDevice], ble_error: str, rescan_in: float | None, feed: list = (),
                hint: str = "Ctrl-C to stop") -> Group:
    """Under the live radar: router signal, firewall shield, worst issues, what changed lately, what's next.
    room = lines to share between the shield, issues (up to 2) and the change feed (1 to 3), so short terminals fit."""
    width = console.width - 4
    # With a smaller sweep, reserve 20 instead of 24 = borders, answer, radar, router, footer.
    room = max(3, console.height - 20)
    shown = min(2, room - 2)  # issues give way first; the shield and one feed line always stay
    lines = [Text.assemble(("⌂ Router  ", f"bold {PEACH}"), (f"{smoother.fast:.0f} dBm", "bold"),
                           f"  {router.label} · {router.range_text}", no_wrap=True, overflow="ellipsis")
             if router else Text("⌂ Router · Wi-Fi signal unavailable", "dim")]
    if router and width >= 48:
        lines[0].append("  ").append(*TRENDS[smoother.trend])
    if findings is not None:
        lines += [finding_view(f, compact=True) for f in findings if f.kind == "firewall"]
        issues = sorted((f for f in findings if f.level not in (OK, UNKNOWN) and f.kind != "firewall"),
                        key=lambda f: -SEVERITY[f.level])
        lines += [finding_view(f, compact=True) for f in issues[:shown]]
        shown = min(shown, len(issues))
    else:
        shown = 0
    if ble_error:
        lines.append(Text(f"◈ {ble_error}", "yellow", no_wrap=True, overflow="ellipsis"))
    lines += [Text.assemble((f"{clock}  ", "dim"), (" ".join(text.splitlines()), style), no_wrap=True, overflow="ellipsis")
              for clock, text, style in feed[-max(1, min(3, room - 1 - shown)):]]
    if not feed:
        lines.append(Text("No device or privacy changes yet", "dim"))
    counts = f"{plural(len(devices), 'device')} · {len(nearby)} Bluetooth · "
    next_scan = "Paused" if rescan_in is None else f"next scan {max(0, rescan_in):.0f} s"
    if len(counts + next_scan) > width:
        counts = ""
    lines.append(with_controls(Text.assemble((counts, "dim"), next_scan), width, hint))
    return Group(*lines)


def note(feed: list, text: str, style: str = "") -> None:
    """Add a timestamped line to the live change feed."""
    feed.append((time.strftime("%H:%M"), text, style))
    del feed[:-50]


def issue_events(old: dict[str, str] | None, new: dict[str, str]) -> list[tuple[str, str, bool]]:
    """Feed lines for issues (text -> level) that appeared or cleared: (text, style, sound the alarm).
    old None = first look: nothing is news yet, except a HIGH issue, which always is."""
    out = []
    for text, level in new.items():
        if text not in (old or {}) and (old is not None or level == HIGH):
            out.append((f"{ICONS[level][0]} {text}", ICONS[level][1], level == HIGH))
    out += [(f"✔ cleared: {text.partition(':')[0]}", "green", False) for text in old or {} if text not in new]
    return out


def sync(devices: dict[str, Device], arp: dict[str, str], gateway: str, t: float, forget: bool = False):
    """Bring devices in line with the ARP table. Returns (joined, left); forget drops the ones that left."""
    # "left" = fell out of the Mac's ARP table, so a sleeping phone leaves and rejoins.
    # A new occupant of an IP must never inherit the previous name or watch flag.
    left = [d for d in devices.values() if d.role != "you" and
            (arp[d.ip] != d.mac if d.ip in arp else forget and not d.role)]
    for d in left:
        del devices[d.ip]
    joined = [Device(ip, mac, maker(mac), "router" if ip == gateway else "", t)
              for ip, mac in arp.items() if ip not in devices]
    devices.update({d.ip: d for d in joined})
    return joined, left


MEMORY = Path.home() / ".privacy-scanner" / "devices.json"  # MAC -> the name you gave it ("" = seen, unnamed)
WATCHES = MEMORY.with_name("watch.json")  # Only explicitly watched MACs and Bluetooth IDs.


def load_memory(path: Path = MEMORY) -> dict[str, str]:
    try:
        data = json.loads(path.read_text())
        if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
            return data
    except (OSError, ValueError):
        pass
    return {}


def save_memory(known: dict[str, str], path: Path = MEMORY) -> bool:
    try:
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(known, indent=1))
        return True
    except OSError:
        return False  # a read-only home just means nothing is remembered


def remember(known: dict[str, str], devices: dict[str, Device], quiet: bool) -> list[Device]:
    """Give remembered devices their saved name and add the rest to memory. Returns the ones added,
    marked new unless quiet (a network's first sweep is its starting picture, not news)."""
    # Rotating private addresses appear as new devices.
    added = []
    for d in devices.values():
        if not d.mac or d.role == "you":
            continue
        if d.mac in known:
            d.nick = known[d.mac]
        else:
            known[d.mac], d.new = "", not quiet
            added.append(d)
    return added


def rename(console: Console, devices: dict[str, Device], known: dict[str, str]) -> str:
    """Ask which device to name and what to call it, then save that. Returns a line for the feed, or ""."""
    others = [d for d in devices.values() if d.role != "you" and d.mac]
    if not others:
        return ""
    console.print("\n  ◉  Name a device\n", style=f"bold {ICE}")
    for i, d in enumerate(others, 1):
        console.print(Text.assemble((f"  {i:>2}  ", f"bold {ICE}"), " ".join((d.label or d.maker).split()),
                                    (f"  {d.ip}", "dim")))
    with Keys() as keys:
        pick = keys.ask(console, "Which one?", len(others))
        d = next((device for i, device in enumerate(others, 1) if str(i) == pick), None)
        if d is None:
            return ""
        name = keys.ask(console, "Call it" + (" (leave blank to remove)" if d.nick else ""))
        if name is None or not (name or d.nick):
            return ""
    d.nick = name[:40]
    known[d.mac] = d.nick
    save_memory(known)
    return f"✎ named   {d.nick} · {d.ip}" if d.nick else f"✎ unnamed {d.ip}"


def watch(console: Console, devices: dict[str, Device], nearby: list[BleDevice], watched: dict[str, str]) -> str:
    """Review the current snapshot and toggle one flag by address, never by display name."""
    # Preserve radar numbers, then bring network review clues ahead of unnumbered devices.
    bluetooth = {b.id: ("Bluetooth", f"{b.band.label} · {b.rssi:.0f} dBm", b) for b in nearby}
    network = {d.mac: ("Network", d.ip, d) for d in devices.values() if d.mac and d.role != "you"}
    choices = {b.id: bluetooth[b.id] for b in named(nearby)}
    choices.update({key: row for key, row in network.items() if row[2].review})
    choices.update(bluetooth)
    choices.update(network)
    for key, group in watched.items():
        choices.setdefault(key, (group, "away", None))
    if not choices:
        return ""
    console.print("\n  Watch a device · Select again to remove", style=f"bold {ICE}")
    console.print("  ? marks a guess. WATCH is your flag.", style="dim")
    console.print("  Privacy Scanner can't tell if a device is recording.\n", style="dim")
    rows = Table.grid(padding=(0, 2), expand=True)
    rows.add_column(width=3, justify="right", style=f"bold {ICE}")
    rows.add_column(ratio=1)
    if console.width >= 56:
        rows.add_column(justify="right")
    for i, (key, (group, detail, device)) in enumerate(choices.items(), 1):
        cell = who(device) if device else tag("WATCH", PEACH)
        info = Text(f"{group} · …{key.replace(':', '')[-6:]}\n{detail}", "dim")
        if console.width >= 56:
            rows.add_row(str(i), cell, info)
        else:
            rows.add_row(str(i), Text.assemble(cell, "\n", info, "\n"))
    console.print(rows)
    with Keys() as keys:
        pick = keys.ask(console, "Which one?", len(choices))
    key = next((key for i, key in enumerate(choices, 1) if str(i) == pick), None)
    if key is None:
        return ""
    group, detail, device = choices[key]
    adding = key not in watched
    if adding:
        watched[key] = group
    else:
        del watched[key]
    for d in devices.values():
        d.watched = d.mac in watched
    label = (device.label or device.maker) if device else f"{group} …{key[-6:]}"
    saved = save_memory(watched, WATCHES)
    return f"{'Watching' if adding else 'Unwatched'} {label} · {detail}" + ("" if saved else " · couldn't save")


class BackToMenu(Exception):
    """Leave the current mode, unwinding its display and scanners."""

    def __init__(self, error: Panel | None = None):
        self.error = error


class Keys:
    """Single-key commands and cancellable text prompts."""

    def __init__(self):
        self.fd = sys.stdin.fileno() if sys.stdin.isatty() else None
        self.saved = None
        self.decoder = codecs.getincrementaldecoder("utf-8")("ignore")

    def __enter__(self):
        if self.fd is not None and msvcrt is None:
            self.saved = termios.tcgetattr(self.fd)
            tty.setcbreak(self.fd)  # keys arrive at once and unechoed; Ctrl-C still works
        return self

    def __exit__(self, *_):
        if self.saved:
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.saved)

    def controls(self, *actions: str) -> str:
        return " · ".join((*actions, "Esc/m menu", "q quit")) if self.fd is not None else "Ctrl-C to stop"

    def read(self, timeout: float = 0) -> str:
        if self.fd is None:
            if timeout:
                time.sleep(timeout)
            return ""
        if msvcrt is not None:
            deadline = time.monotonic() + timeout
            while not msvcrt.kbhit():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return ""
                time.sleep(min(0.01, remaining))
            key = msvcrt.getwch()
            if key in ("\x00", "\xe0"):
                return {"H": "up", "P": "down"}.get(msvcrt.getwch(), "")
            return key
        if self.saved and select.select([self.fd], [], [], timeout)[0]:
            key = os.read(self.fd, 1)
            if key == b"\x1b" and select.select([self.fd], [], [], 0.03)[0]:
                return {b"[A": "up", b"[B": "down"}.get(os.read(self.fd, 2), "")
            return self.decoder.decode(key) if key else "\x04"
        return ""

    def read_or_quit(self, timeout: float = 0) -> str:
        key = self.read(timeout).lower()
        if key in ("q", "\x04"):
            sys.exit(0)
        if key in ("\x1b", "m"):
            raise BackToMenu
        return key

    def wait_for_resume(self) -> float:
        start = time.monotonic()
        while self.read_or_quit(0.2) != " ":
            pass
        return time.monotonic() - start

    def ask(self, console: Console, label: str, count: int = 0) -> str | None:
        if self.fd is None:
            return Prompt.ask("  " + label, default="", show_default=False, console=console).strip()
        value = ""
        hint = ("↑↓ move · " if count else "") + "Enter confirm · Esc cancel"
        with Display(console) as view:
            while True:
                view.show(Group(Text.assemble(f"  {label}  ", (value, "bold"), ("▏", ICE)), Text("  " + hint, "dim")))
                key = self.read(0.25)
                if key == "\x1b":
                    return None
                if key == "\x04" or (count and key.lower() == "q"):
                    sys.exit(0)
                if key in ("\n", "\r"):
                    return value.strip()
                if key in ("\x7f", "\b"):
                    value = value[:-1]
                elif count and key in ("up", "down"):
                    current = int(value) if value and len(value) <= len(str(count)) else int(key == "up")
                    value = str((current - 1 + (1 if key == "down" else -1)) % count + 1)
                elif len(key) == 1 and (key.isdecimal() if count else key.isprintable()):
                    value += key


PANES = (  # words in a finding's fix -> the System Settings pane that holds that switch
    ("Firewall", "com.apple.Network-Settings.extension?Firewall"),
    ("AirDrop & Handoff", "com.apple.AirDrop-Handoff-Settings.extension"),
    ("Sharing", "com.apple.Sharing-Settings.extension"),
    ("DNS", "com.apple.Network-Settings.extension"),
)


def fix_target(findings: list[Finding]) -> tuple[str, str] | None:
    """(name, URL) of the Settings pane for the top issue that has one: what the f key opens."""
    if sys.platform != "darwin":
        return None
    for f in sorted(findings, key=lambda f: (f.kind != "firewall", -SEVERITY[f.level])):  # same order as on screen
        if f.level not in (OK, UNKNOWN):
            for words, pane in PANES:
                if words in f.fix:
                    return words, f"x-apple.systempreferences:{pane}"
    return None


def tag(label: str, color: str) -> Text:
    return Text(f" {label} ", f"bold black on {color}")


def band_text(b: Band) -> Text:
    return Text(f"{b.label} · {b.range_text}", BAND_COLORS[b.label])


def who(d: Device | BleDevice) -> Text:
    """Show why a type is tentative or why no type could be inferred."""
    label, detail, review = d.label, d.maker, d.review
    named_device = isinstance(d, Device) and (d.nick or d.role)
    if review or (d.maker in (UNKNOWN_MAKER, PRIVATE_MAKER) and not named_device):
        clues = type_clues(d.name, d.types)
        if review or len(clues) == 1:
            source = "Bonjour" if isinstance(d, Device) else "Bluetooth"
            detail += " · " + (source if (review or next(iter(clues))) in d.types else "from name")
        else:
            label = label or "Type unknown"
            detail += " · mixed clues" if clues else " · no clues"
    cell = Text.assemble((" ".join(label.split()), "bold"), "\n", (detail, "dim")) if label else Text(detail)
    if d.watched or review:
        return Text.assemble(tag("WATCH" if d.watched else "REVIEW", PEACH), " ", cell)
    return cell


def table(title: str, *headers: str, compact: bool, **kw) -> Table:
    out = Table(box=box.ROUNDED, border_style=RIM, header_style=f"bold {ICE}", title=title,
                title_justify="left", expand=True, show_header=not compact, show_lines=compact, **kw)
    if compact:
        out.add_column(overflow="fold")
        return out
    for h in headers:  # Device and Tags wrap when the terminal is narrow; the rest never break
        out.add_column(h, no_wrap=h not in ("Device", "Tags"), justify="right" if h == "dBm" else "left",
                       max_width=28 if h == "Device" else None)
    return out


def results(devices: dict[str, Device], net, findings: list[Finding], width: int = 80) -> Table:
    risk_tags: dict[str, list[Text]] = {}
    for f in findings:
        if f.tag:
            risk_tags.setdefault(f.ip, []).append(tag(f.tag, "red" if f.level == HIGH else "yellow"))
    out = table(f"[bold {PEACH}]⌂ NETWORK[/]  {plural(len(devices), 'device')} · {net}",
                "", "Device", "IP", "Tags", compact=width < 64)
    for d in sorted(devices.values(), key=lambda d: (priority(d), d.role != "router", d.role != "you",
                                                     ipaddress.ip_address(d.ip))):
        symbol, color = mark(d)
        tags = [tag(label, c) for label, c, on in (
            ("YOU", ICE, d.role == "you"),
            ("ROUTER", PEACH, d.role == "router"),
            ("PRIVATE", RIM, is_randomized(d.mac)),
            ("NEW", PINK, d.new),
        ) if on]
        icon, device, ip = Text(symbol, f"bold {color}"), who(d), Text(d.ip, "bold")
        labels = Text(" ").join(tags + risk_tags.get(d.ip, []))
        if out.show_header:
            out.add_row(icon, device, ip, labels)
        else:
            out.add_row(Text.assemble(icon, "  ", device, "\n", ip, "  ", labels))
    return out


def signal_bar(rssi: float, width: int) -> int:
    """How many of `width` cells a signal fills, -100 dBm (none) to -30 dBm (all)."""
    return round((min(max(rssi, -100), -30) + 100) / 70 * width)


def bluetooth_report(found: list[BleDevice], error: str, width: int = 80):
    if error:
        return Text(f"  ◈ Bluetooth unavailable: {error}\n", "yellow")
    if not found:
        return Text("  ◈ No Bluetooth nearby.\n", "dim")
    order = "flagged first" if any(d.watched or d.review for d in found) else "closest first"
    out = table(f"[bold {ICE}]◈ BLUETOOTH[/]  {len(found)} nearby · {order}",
                "Signal", "Device", "Range", "dBm", compact=width < 64,
                caption=f"+{len(found) - 15} more" if len(found) > 15 else None)
    for d in sorted(found, key=priority)[:15]:
        bars, device, distance = heat_bar(d.rssi, 5), who(d), band_text(d.band)
        if out.show_header:
            out.add_row(bars, device, distance, f"{d.rssi:.0f}")
        else:
            out.add_row(Text.assemble(device, "\n", bars, f"  {d.rssi:.0f} dBm  ", distance))
    return out


def plural(n: int, word: str, suffix: str = "s") -> str:
    return f"{n} {word}{suffix if n != 1 else ''}"


def summary(devices: dict[str, Device]) -> Group:
    others = [d for d in devices.values() if d.role != "you"]
    private = sum(is_randomized(d.mac) for d in others)
    unknown = sum(d.maker == UNKNOWN_MAKER for d in others)
    parts = [
        Text.assemble(("  ● ", ICE), plural(len(others), "other device"), " · ",
                      (f"{private} private", RIM), " · ", (plural(unknown, "unknown maker"), "dim"),
                      (f" · {fresh} never seen before" if (fresh := sum(d.new for d in others)) else "", f"bold {PINK}")),
        Text("  Sleeping phones may be missing. Run again to catch them.\n", "dim italic"),
    ]
    if not any(d.role == "" for d in devices.values()):
        parts.append(Panel("This network hides guests from each other.\nThat protects you too.",
                           title="[bold]Only you and the router", border_style="yellow", expand=False))
    return Group(*parts)


ICONS = {HIGH: ("✖", "bold red"), MEDIUM: ("!", "bold yellow"), LOW: ("i", "bold bright_blue"),
         OK: ("✔", "bold green"), UNKNOWN: ("?", "dim")}
VERDICTS = {  # level -> (meter, color)
    HIGH: ("▰▰▰▰▰", "red"), MEDIUM: ("▰▰▰▱▱", "yellow"), LOW: ("▰▰▱▱▱", "bright_blue"),
    OK: ("▰▱▱▱▱", "green"), UNKNOWN: ("▱▱▱▱▱", "bright_black"),
}
NETWORK_SAYS = {HIGH: "Don't trust this network.", MEDIUM: "Use a VPN on this network.",
                LOW: "Network is OK, with care.", OK: "Network looks fine.", UNKNOWN: "Couldn't check the network."}


SHIELDS = {OK: ("ON", "bold black on green"), UNKNOWN: ("?", "bold black on bright_black")}
SHIELD_OFF = ("OFF", "bold white on red")
INFO_STYLE = "white on rgb(20,60,110)"


def finding_view(f: Finding, compact: bool = False):
    """One finding: the firewall as a colored shield, an "i" note as a banner, the rest as an icon line.
    compact (live view) keeps it to one line with no fix."""
    fit = {"no_wrap": True, "overflow": "ellipsis"} if compact else {}
    fix = f.fix if f.level not in (OK, UNKNOWN) else ""
    if f.kind == "firewall":
        state, style = SHIELDS.get(f.level, SHIELD_OFF)
        detail = f.text.partition(": ")[2]  # why it matters, when it's off
        head = Text.assemble((f" ⛨ FIREWALL {state} ", style), (f"  {detail}" if detail else ""), **fit)
    elif f.level == LOW and compact:
        head = Text.assemble(("i  ", f"bold {ICE}"), f.text, **fit)
    elif f.level == LOW:
        head = Padding(Text.assemble(("i  ", "bold"), f.text, **fit), (0, 1), style=INFO_STYLE, expand=True)
    else:
        head = Table.grid(padding=(0, 1))  # icon column keeps wrapped text indented
        head.add_column(width=1)
        head.add_column()
        head.add_row(Text(*ICONS[f.level]), Text(f.text, "dim" if f.level == UNKNOWN else "", **fit))
    if compact or not fix:
        return head
    return Group(head, Padding(Text(f"→ {fix}", "dim"), (0, 0, 0, 3)))


def privacy_report(findings: list[Finding]) -> Panel:
    parts = [verdict(findings), Text("")]  # the answer first, the evidence under it
    for group in GROUPS:
        rows = [finding_view(f) for f in findings if f.group == group]
        parts += [Text(group, f"bold {ICE}"), Padding(Group(*rows), (0, 0, 0, 2)), Text("")]

    parts.append(Text("Checks this computer and its local network.", "dim italic"))
    return Panel(Group(*parts), title=Text("◉ PRIVACY CHECK", f"bold {PINK}"), title_align="left",
                 border_style=RIM, padding=(1, 2))


def verdict(findings: list[Finding]) -> Text:
    """The answer in one plain sentence: how far to trust the network, and whether your computer needs fixing."""
    level = worst(findings).level if findings else UNKNOWN
    missing = {f.group for f in findings if f.level == UNKNOWN}
    if missing and level in (OK, LOW):
        level = UNKNOWN
    meter, color = VERDICTS[level]

    def top(mine: bool) -> int:
        return max((SEVERITY[f.level] for f in findings if (f.group == YOUR_MAC) == mine), default=0)

    network = next(text for level, text in NETWORK_SAYS.items() if SEVERITY[level] == top(False))
    fixes = sum(f.group == YOUR_MAC and f.level in (HIGH, MEDIUM) for f in findings)
    host = "Mac" if sys.platform == "darwin" else "PC"
    local = (f"Your {host} has {plural(fixes, 'thing')} to fix." if fixes else
             f"Your {host} is fine." if top(True) else f"Couldn't check your {host}.")
    if missing - {YOUR_MAC} and top(False):
        network = ("Network checks incomplete." if top(False) == SEVERITY[OK]
                   else network + " Network checks incomplete.")
    if YOUR_MAC in missing and top(True):
        local = (local + " " if fixes else "") + f"{host} checks incomplete."
    return Text.assemble((f"{meter} ", color), (f"{network} {local}", f"bold {color}"))



TRENDS = {"warmer": ("▲  WARMER", "bold red"), "colder": ("▼  COLDER", "bold bright_blue"), "steady": ("•  steady", "dim")}


def heat_bar(rssi: float, width: int) -> Text:
    filled = signal_bar(rssi, width)
    # Signal rises from left to right, with cold blue on the left, hot red on the right.
    return neon("▮" * width)[:filled] + Text("▯" * (width - filled), "dim")


def finder_view(display: Display, target: str, kind: str, smoother: Smoother, silent_for: float, hint: str,
                paused: bool = False) -> Panel:
    console = display.console
    width = min(100, console.width)
    inside = max(1, width - 6)
    tall = console.height >= 13
    title = "WI-FI FINDER" if kind == "wifi" else "BLUETOOTH FINDER"
    parts = [Text(" ".join(target.split()), "bold", justify="center", no_wrap=True, overflow="ellipsis")]
    if smoother.fast is None:
        parts.append(Text("Listening…", ICE, justify="center"))
    elif silent_for > 5:
        parts.append(Text("Signal lost · Keep moving", "bold yellow", justify="center"))
    else:
        rssi = smoother.fast
        b = band(rssi, kind)
        if tall:
            parts.append(Text(""))
        parts.append(Text(b.label.upper(), f"bold {PEACH}", justify="center"))
        if tall and display.protocol:
            # Match the displayed dBm so sub-decibel noise doesn't repaint the meter.
            fraction = signal_bar(round(rssi), 1000) / 1000
            parts.append(display.place_png(meter_png(inside, fraction), inside, 3))
        else:
            parts.append(heat_bar(rssi, inside))
        if inside >= 20:
            parts.append(Text("Weaker" + " " * (inside - 14) + "Stronger", "dim"))
        parts.append(Text.assemble(TRENDS[smoother.trend], (f"  {rssi:.0f} dBm", "bold"),
                                   (f"  {b.range_text}", ICE), justify="center"))
    if paused:
        title += " · PAUSED"
    elif len("Walk slowly · " + hint) <= inside:
        hint = "Walk slowly · " + hint
    if len(hint) > inside:
        parts.append(Text(hint.replace(" · Esc", "\nEsc"), ICE, justify="center"))
        hint = ""
    return Panel(Group(*parts), title=Text("◎ " + title, f"bold {PINK}"), title_align="left",
                 subtitle=Text(hint, ICE) if hint else None,
                 border_style=RIM, width=width, padding=(1 if console.height >= 15 else 0, 2))


def find(console: Console, query: str) -> None:
    """AirTag-style finder: a live warmer/colder meter for the router or one Bluetooth device."""
    q = query.lower()
    scan = None if q == "router" else BleScan(0)
    if scan is None and wifi_rssi() is None:
        fail(console, "Wi-Fi signal unavailable", "Connect to Wi-Fi and check that your adapter allows signal readings.")
    target = "ROUTER" if scan is None else f"'{query}'"
    target_id = first_match = None
    matches: dict[str, tuple[float, float, str]] = {}  # Bluetooth id -> (rssi, when heard, name)
    smoother, read = Smoother(), 0
    start, last_heard = time.monotonic(), 0.0
    try:
        with Keys() as keys, Display(console, screen=console.is_interactive) as live:
            while True:
                now = time.monotonic() - start
                if scan is None:
                    if (rssi := wifi_rssi()) is not None:
                        smoother.add(rssi)
                        last_heard = now
                else:
                    if scan.error:
                        fail(console, "Bluetooth unavailable", scan.error)
                    fresh = scan.records[read:]
                    read += len(fresh)
                    for r in fresh:
                        if q in (r.get("name") or "").lower():
                            matches[r["id"]] = (r["rssi"], now, r["name"])
                            first_match = first_match or now
                        if r["id"] == target_id:
                            smoother.add(r["rssi"])
                            last_heard = now
                    # Follow one ID: a device can advertise from several. Listen 2 s, lock onto the strongest
                    # match, and re-lock when it goes quiet, because Apple devices rotate their Bluetooth ID.
                    live_matches = {i: m for i, m in matches.items() if now - m[1] < 3}
                    first_lock = target_id is None and first_match and now - first_match > 2
                    if live_matches and (first_lock or target_id and now - last_heard > 3):
                        target_id = max(live_matches, key=lambda i: live_matches[i][0])
                        target = live_matches[target_id][2]
                        smoother.restart()
                        last_heard = now
                    if target_id is None and now > 10:
                        heard = sorted({r["name"] for r in scan.records if r.get("name")})
                        fail(console, f"Nothing named '{query}' nearby",
                             "Heard: " + (", ".join(heard) or "no named Bluetooth devices")
                             + "\nTry part of one of these names, or 'router'.")
                kind = "wifi" if scan is None else "ble"
                live.show(finder_view(live, target, kind, smoother, now - last_heard, keys.controls("Space pause")))
                if keys.read_or_quit(0.33 if scan is None else 0.1) == " ":
                    if scan:
                        scan.stop()
                        scan = None
                    live.show(finder_view(live, target, kind, smoother, now - last_heard,
                                          keys.controls("Space resume"), paused=True))
                    start += keys.wait_for_resume()
                    if kind == "ble":
                        scan, read = BleScan(0), 0
    except KeyboardInterrupt:
        console.print("[dim]finder off.[/]")
    finally:
        if scan:
            scan.stop()



def locate_view(console: Console, target: BleDevice, stops: list[list[int]], status: str) -> Panel:
    width = min(76, console.width)
    step = len(stops)
    done = step == len(STOPS)
    parts = [Text(f"…{target.id[-6:]} · " + " ".join((target.label or target.maker).split()), "bold",
                  justify="center", no_wrap=True, overflow="ellipsis"),
             Text("12 ↑ hinge · 6 ↓ trackpad", ICE, justify="center")]
    if width >= 46 and console.height >= 17:
        directions = []
        for i in range(1, 5):
            value = f"{statistics.median(stops[i]):.0f} dBm" if i < step else "·"
            directions.append(Text(f"{STOPS[i]} {value}", f"bold {PEACH}" if i == step else "dim", justify="center"))
        ahead, back, left, right = directions
        parts.extend([ahead, Text.assemble(left, ("   ★   ", ICE), right, justify="center"), back])
    if done:
        direction, confidence = estimate_direction(stops)
        parts.append(Text(direction, f"bold {PEACH}", justify="center"))
        parts.append(Text(f"{confidence} signal confidence", justify="center"))
        status = "Try again from a new spot." if confidence == "Low" else "Estimate from your starting spot."
    else:
        move = ("Pick a clear starting spot." if not step else "Return to your starting spot." if step == len(STOPS) - 1
                else f"Two steps {STOPS[step].lower()} from center.")
        parts.append(Text(f"{step + 1}/{len(STOPS)}   {STOPS[step].upper()}", f"bold {PEACH}", justify="center"))
        parts.append(Text(move + "\nKeep facing forward.", justify="center"))
    parts.append(Text(status, "bold", justify="center"))
    parts.append(Text("r restart · d devices\nEsc/m menu · q quit", ICE, justify="center"))
    return Panel(Group(*parts), title=Text("◎ LOCATE DEVICE", f"bold {PINK}"), width=width,
                 border_style=RIM, padding=(int(console.height >= 17), 1))


def locate(view: Display, keys: Keys, ble: BleScan, watched: dict[str, str],
           nearby: list[BleDevice] | None = None) -> None:
    """Use the caller's scanner. Freeze the picker, then follow exactly one advertisement ID."""
    console = view.console
    while True:
        if nearby is None:
            start = time.monotonic()
            view.show(Text("Listening for Bluetooth devices…  Esc/m menu · q quit", ICE))
            while not ble.error and time.monotonic() - start < SCAN_SECONDS:
                keys.read_or_quit(0.1)
            drop_stale(ble.records, time.monotonic(), SCAN_SECONDS)
        if ble.error:
            fail(console, "Bluetooth unavailable", ble.error)
        devices = summarize(list(ble.records), watched=watched, distinct=True)
        # Keep the numbers from Live radar. Include unnamed devices and same-name siblings.
        choices = {d.id: d for d in named(nearby if nearby is not None else devices)}
        choices.update({d.id: d for d in sorted(devices, key=priority)})
        options = list(choices.values())
        if not options:
            fail(console, "No Bluetooth devices nearby", "Move closer and try again.")
        selected = 0
        while True:
            if ble.error:
                fail(console, "Bluetooth unavailable", ble.error)
            drop_stale(ble.records, time.monotonic(), BLE_WINDOW)
            width = min(76, console.width)
            rows = max(1, console.height - 6)
            top = selected // rows * rows
            grid = Table.grid(padding=(0, 1), expand=True)
            grid.add_column(width=5)
            grid.add_column(ratio=1)
            grid.add_column(justify="right")
            for i, b in enumerate(options[top:top + rows], top):
                active = i == selected
                style = f"bold {PINK}" if active else ""
                label = ("WATCH " if b.watched else "") + " ".join((b.label or b.maker).split())
                signal = f" {b.rssi:.0f} dBm" if width >= 42 else ""
                grid.add_row(Text(f"{'›' if active else ' '} {i + 1:>3}", style),
                             Text(label, style, no_wrap=True, overflow="ellipsis"),
                             Text(f"…{b.id[-6:]}{signal}", "dim"))
            controls = Text("↑↓ choose · Enter start · r rescan\nEsc/m menu · q quit", ICE)
            view.show(Panel(Group(grid, controls), title=Text(f"Bluetooth · {selected + 1}/{len(options)}", "bold"),
                            width=width, border_style=RIM))
            key = keys.read_or_quit(0.2)
            if key in ("up", "down"):
                selected = (selected + (1 if key == "down" else -1)) % len(options)
            elif key in ("\r", "\n", "r"):
                break
            elif key and key in "123456789" and int(key) <= len(options):
                selected = int(key) - 1
        nearby = None
        if key == "r":
            continue
        target = options[selected]
        stops = []
        start = None
        status = "Hold still · Enter measure"
        while True:
            if ble.error:
                fail(console, "Bluetooth unavailable", ble.error)
            now = time.monotonic()
            drop_stale(ble.records, now, SAMPLE_TIMEOUT + 1)
            if start is not None:
                readings = position_readings(ble.records, target.id, start)
                status = f"Hold still · {len(readings)}/{READINGS} readings"
                if len(readings) == READINGS:
                    stops.append(readings)
                    start = None
                    status = "Hold still · Enter measure"
                elif now - start >= SAMPLE_TIMEOUT:
                    start = None
                    status = "Too few readings · Enter" if console.width < 34 else "Too few readings · Enter retry"
            view.show(locate_view(console, target, stops, status))
            key = keys.read_or_quit(0.15)
            if key == "d":
                break
            if key == "r":
                stops.clear()
                start = None
                status = "Hold still · Enter measure"
            elif key in ("\n", "\r") and start is None and len(stops) < len(STOPS):
                start = time.monotonic()



def fail(console: Console, title: str, message: str, *, fatal: bool = False) -> None:
    panel = Panel(Text(message), title=Text("✖ " + " ".join(title.split()), "bold red"),
                  border_style="red", expand=False)
    if not fatal and console.is_interactive and sys.stdin.isatty():
        raise BackToMenu(panel)
    console.print(panel)
    sys.exit(1)


MENU = (("Live radar", "Watch devices and privacy alerts"),
        ("Quick scan", "Run a 4-second scan and report"),
        ("Find router", "Follow the Wi-Fi signal"),
        ("Find Bluetooth device", "Track a nearby device by name"),
        ("Locate device", "Estimate Bluetooth direction"))


def menu_options(console: Console, selected: int) -> Group:
    width = console.width
    rows = []
    for i, (label, hint) in enumerate(MENU, 1):
        if i in (1, 3):
            section = "Network" if i == 1 else "Find nearby"
            rows.append(Text.assemble(("\n  " + section.upper() + "  ", f"bold {ICE}"),
                                      neon("─" * (min(width, 68) - len(section) - 6))))
        active = i == selected
        row = Text.assemble(("  › " if active else "    ", f"bold {PINK}"),
                            (f" {i} ", f"bold black on {PINK}" if active else "dim"),
                            ("  " + label, f"bold {PINK}" if active else "bold"))
        if width >= 66:
            row.append(" " * (23 - len(label)) + hint, "" if active else "dim")
        rows.append(row)
    if 34 <= width < 66 and console.height >= 14:
        rows.append(Text("\n  " + MENU[selected - 1][1], "dim"))
    return Group(*rows)


def menu_view(console: Console, selected: int, display: Display | None = None) -> Group:
    heading: Padding | Text
    if display and display.protocol and console.width >= 68 and console.height >= 16:
        heading = Padding(display.place_png(masthead(), 64, 5), (0, 2))
    else:
        heading = banner(console)
    return Group(heading, menu_options(console, selected))


def menu(console: Console, selected: int = 1) -> str:
    choices = [str(i) for i in range(1, len(MENU) + 1)]
    if not (console.is_interactive and sys.stdin.isatty()):
        console.print(menu_view(console, 1))
        choice = Prompt.ask("\n  Choose [dim](Enter = 1 · q quit)[/]", choices=choices + ["q"], default="1",
                            show_choices=False, show_default=False, console=console)
        if choice == "q":
            sys.exit(0)
        return choice
    size = None
    with Keys() as keys, ExitStack() as screen:
        view = Display(console, screen=True)
        while True:
            if size != console.size:
                size = console.size
                frame = menu_view(console, selected, view)
                heading, options = frame.renderables
                rows = {selected: console.render_lines(options)}
                top = len(console.render_lines(heading))
                hint = "↑↓ move    1–5 select    Enter start    q quit" if size.width >= 48 else "↑↓ 1–5  Enter start  q quit"
                controls = Text("\n  " + hint, "dim")
                if top + len(rows[selected]) + len(console.render_lines(controls)) < size.height:
                    frame = Group(Text(), frame)
                    top += 1
                # Enter the alternate screen in the same write as its first frame.
                with console:
                    if not view.is_started:
                        screen.enter_context(view)
                    view.show(Group(frame, controls))
                previous = selected
            elif previous != selected and console.is_alt_screen:
                # Compare padded physical lines so wrapped labels and shorter hints leave no stale cells.
                if selected not in rows:
                    rows[selected] = console.render_lines(menu_options(console, selected))
                with console:
                    for y, (old, new) in enumerate(zip(rows[previous], rows[selected]), top):
                        if old != new and y < size.height:
                            console.update_screen_lines([new], y=y)
                previous = selected
            try:
                key = keys.read_or_quit(0.2)
            except BackToMenu:
                continue  # Already at the menu. Keep the current selection.
            if key in ("\n", "\r"):
                return str(selected)
            if key in choices:
                selected = int(key)
            elif key in ("up", "down"):
                selected = (selected - 1 + (1 if key == "down" else -1)) % len(MENU) + 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Review visible network devices and nearby Bluetooth signals.")
    parser.add_argument("--find", metavar="NAME",
                        help="skip the menu: warmer/colder finder for 'router', or part of a Bluetooth device's name")
    args = parser.parse_args()
    console = Console()
    if sys.platform not in ("darwin", "linux", "win32"):
        fail(console, "Unsupported platform", "Use macOS, Windows or Linux.", fatal=True)
    if console.is_interactive and console.file.isatty():
        console.clear()
    console.print()
    selected = 1
    while True:
        try:
            if args.find:
                selected = 3 if args.find.lower() == "router" else 4
                console.print(banner(console))
                return find(console, args.find)
            selected = int(menu(console, selected))
            if selected == 3:
                return find(console, "router")
            if selected == 4:
                with Keys() as keys:
                    name = keys.ask(console, "Device name (e.g. airpods)")
                if not name:
                    continue
                return find(console, name)
            if selected == 5:
                if not sys.stdin.isatty():
                    fail(console, "Keyboard needed", "Open Locate device in an interactive terminal.")
                with ExitStack() as cleanup, Keys() as keys, Display(console, screen=console.is_interactive) as view:
                    ble = BleScan(0)
                    cleanup.callback(ble.stop)
                    return locate(view, keys, ble, load_memory(WATCHES))
            scan(console, live=selected == 1)
            if not (console.is_interactive and sys.stdin.isatty()):
                return
        except BackToMenu as back:
            args.find = None
            if back.error is None:
                continue
            console.print(back.error)

        # Keep reports and errors readable until the user leaves.
        with Keys() as keys, Display(console) as view:
            view.show(Text(keys.controls(), f"bold {ICE}"))
            try:
                while True:
                    keys.read_or_quit(0.25)
            except BackToMenu:
                continue


def scan(console: Console, live: bool) -> None:
    """One 4-second sweep then the full report; live keeps sweeping, rescanning and rechecking until quit."""
    info = network_info()
    if info is None:
        fail(console, "Not connected to a network", "Connect to Wi-Fi or Ethernet with an IPv4 gateway, then retry.")
    iface, my_ip, mask, gateway, my_mac = info
    net = ipaddress.ip_network(f"{my_ip}/{mask}", strict=False)
    targets = scan_targets(net, my_ip)

    console.print("  who else is on this network?", style="italic bright_black")
    console.print(f"  {net} · router {gateway}\n", style="dim")
    if net.num_addresses > MAX_HOSTS:
        console.print(f"  Big network: scanning the {len(targets) + 1} nearest addresses.\n", style="yellow")

    devices = {my_ip: Device(my_ip, my_mac, maker(my_mac), "you", 0.0, socket.gethostname().split(".")[0])}
    lookups = []
    if targets and probe(targets) == len(targets):
        hint = ("Allow your terminal app in System Settings › Privacy & Security › Local Network."
                if sys.platform == "darwin" else "Check your connection and local network permissions.")
        fail(console, "Scan blocked", hint)

    facts: dict = {}

    def check() -> threading.Thread:
        (thread := threading.Thread(target=lambda: facts.update(gather(iface, my_ip)), daemon=True)).start()
        return thread

    checker = check()
    ble_seen: dict[str, float] = {}  # Bluetooth id -> when it first showed up
    ble_signals = {} if live else None
    router_signal = RadarSignal()
    smoother, router_band = Smoother(), None

    next_knock, next_check, next_poll, next_wifi = SCAN_SECONDS / 2, RECHECK, 0.0, 0.0
    router_macs: set[str] = set()  # every MAC the router's IP had; more than one = impostor
    feed: list = []  # live: what changed, newest last
    issues: dict[str, str] | None = None  # live: issue text -> level at the last look
    ble_heard: dict[str, float] = {}  # live: named Bluetooth device -> when last heard
    known = load_memory()
    watched = load_memory(WATCHES)
    nearby = []
    baseline = None  # True = a network never seen before: its first sweep is not news
    target, fast_until = None, 0.0  # live: what the f key opens; recheck often until then, to see the fix land
    # The network is fixed for this session.
    with (ExitStack() as cleanup, Keys() as keys,
          Display(console, screen=console.is_interactive) as view):
        def listen() -> tuple[BleScan, Zeroconf | None]:
            try:
                listener = Zeroconf(interfaces=[my_ip])
                cleanup.callback(listener.close)
            except (OSError, RuntimeError):
                listener = None  # Names still work when multicast is unavailable.
            scanner = BleScan(0 if live else SCAN_SECONDS)
            cleanup.callback(scanner.stop)
            return scanner, listener

        def refresh_types() -> None:
            types = bonjour_types(bonjour.cache) if bonjour else {}
            for device in devices.values():
                device.types = frozenset(types.get(device.ip, ()))

        ble, bonjour = listen()
        start = time.monotonic()
        while (t := time.monotonic() - start) < SCAN_SECONDS or live:
            key = keys.read_or_quit()
            paused = live and key == " "
            if live and key == "r":
                next_knock = next_check = next_poll = next_wifi = t
                note(feed, "Rescanning", ICE)
            if t >= next_knock:
                probe(targets)  # knock again for devices that were dozing or just arrived
                next_knock = t + REKNOCK if live else math.inf
            if key == "f" and target:
                sh("open", target[1])
                note(feed, f"→ opened {target[0]} in System Settings", "cyan")
                fast_until, next_check = t + 90, min(next_check, t + 5)
            if live and key == "l" and nearby:
                return locate(view, keys, ble, watched, nearby)
            if live and key in ("n", "w"):
                keys.__exit__()  # back to normal typing for the questions
                view.stop()
                line = rename(console, devices, known) if key == "n" else watch(console, devices, nearby, watched)
                view.start()
                keys.__enter__()
                if line:
                    note(feed, line, "cyan")
            if live and t >= next_check and not checker.is_alive():
                checker, next_check = check(), t + (5 if t < fast_until else RECHECK)
            if t >= next_wifi:
                if (rssi := wifi_rssi()) is not None:
                    smoother.add(rssi)
                    router_band = band(router_signal.update(smoother.fast, t) if live else smoother.fast, "wifi")
                next_wifi = t + 0.33
            if t >= next_poll:
                arp = neighbors(iface, my_ip, net)
                if gateway in arp:
                    router_macs.add(arp[gateway])
                joined, left = sync(devices, arp, gateway, t, forget=live)
                for d in joined:
                    d.watched = d.mac in watched
                lookups += [lookup_name(d) for d in joined]
                refresh_types()
                if baseline is None and (gateway in arp or t > 2):
                    baseline = arp.get(gateway) not in known
                if baseline is not None and remember(known, devices, baseline and t <= SCAN_SECONDS):
                    save_memory(known)
                for d in joined if live else []:
                    if d.new:
                        note(feed, f"+ NEW     {d.label or d.maker} · {d.ip}", f"bold {PINK}")
                    elif t > SCAN_SECONDS:  # the first sweep is the starting picture, not news
                        note(feed, f"+ joined  {d.label or d.maker} · {d.ip}")
                for d in left:
                    note(feed, f"- left    {d.label or d.maker} · {d.ip}", "dim")
                next_poll = t + 0.5
            if live:
                drop_stale(ble.records, time.monotonic(), BLE_WINDOW)
            nearby = summarize(list(ble.records), ble_signals, watched)
            for b in nearby:
                ble_seen.setdefault(b.id, t)
            blips = [Blip(d.mac, "⌂", PEACH, router_band.radius, d.found_at)
                     for d in devices.values() if d.role == "router" and router_band]
            numbers = {b.id: str(i) for i, b in enumerate(named(nearby), 1)}
            blips += [Blip(b.id, numbers.get(b.id, DOT), ICE, b.band.radius, ble_seen[b.id])
                      for b in nearby if b.id in numbers or not b.label]
            head = None
            if live:
                for b in nearby:
                    if b.name:
                        if b.name not in ble_heard and t > BLE_WINDOW:
                            note(feed, f"+ nearby  {b.name}", ICE)
                        ble_heard[b.name] = t
                for name in [n for n, heard in ble_heard.items() if t - heard > BLE_GONE]:
                    del ble_heard[name]
                    note(feed, f"- gone    {name}", "dim")
                findings = (evaluate(dict(facts), gateway, router_macs, {ip: d.mac for ip, d in devices.items()}, net)
                            if facts else None)
                if findings is not None:
                    now = {f.text: f.level for f in findings if f.level not in (OK, UNKNOWN)}
                    if any(f.level == UNKNOWN for f in findings):
                        now = {**(issues or {}), **now}
                    for text, style, alarm in issue_events(issues, now):
                        note(feed, text, style)
                        if alarm:
                            console.bell()
                    issues = now
                head = verdict(findings) if findings is not None else Text("checking safety…", "dim")
                target = fix_target(findings or [])
                actions = ["Space resume"] if paused else ["Space pause", "r rescan"]
                if not paused and any(d.mac and d.role != "you" for d in devices.values()):
                    actions.append("n name")
                if not paused and (len(devices) > 1 or nearby or watched):
                    actions.append("w watch")
                if not paused and nearby:
                    actions.append("l locate")
                if not paused and target:
                    actions.append("f fix")
                status = live_status(console, router_band, smoother, findings, devices, nearby, ble.error,
                                     None if paused else next_knock - t, feed, keys.controls(*actions))
            else:
                progress = sweep_status(t, len(targets), devices, checker.is_alive())
                status = with_controls(progress, console.width - 4, keys.controls())
            title = f"[bold {PINK}]◉ {'LIVE' if live else 'SWEEPING'}[/]  [bold]{net}[/]"
            view.show(radar_panel(console, t, title, devices, blips, nearby, status, head, view))
            if paused:
                cleanup.close()
                start += keys.wait_for_resume()
                ble, bonjour = listen()  # Resume replaces the Bluetooth scanner.
                next_poll = t
            else:
                time.sleep(max(0, start + t + 1 / FPS - time.monotonic()))

        view.stop()

        def wait_for(thread: threading.Thread, deadline: float) -> None:
            while thread.is_alive() and (left := deadline - time.monotonic()) > 0:
                thread.join(min(left, 0.1))
                keys.read_or_quit()

        with console.status(f"[{ICE}]finishing safety checks… · {keys.controls()}", spinner="dots"):
            deadline = time.monotonic() + 1.5
            for thread in lookups:
                wait_for(thread, deadline)
            wait_for(checker, time.monotonic() + 10)
            if ble.reader is not None:
                wait_for(ble.reader, time.monotonic() + 2)  # the child started late (Bluetooth power-up), so give it a moment to finish
            refresh_types()
    findings = evaluate(dict(facts), gateway, router_macs, {ip: d.mac for ip, d in devices.items()}, net)

    nearby = summarize(list(ble.records), watched=watched)
    console.print(privacy_report(findings))
    if review := review_line(devices, nearby):
        console.print(review)
        console.print("Privacy Scanner can't tell if a device is recording.", style="dim")
    console.print()
    console.print(results(devices, net, findings, console.width))
    console.print(summary(devices))
    if router_band:
        console.print(Text.assemble(("  ⌂ router ", PEACH), band_text(router_band),
                                    ("  (to your Wi-Fi point, may be an extender)\n", "dim italic")))
    console.print(bluetooth_report(nearby, ble.error, console.width))




def cli() -> None:
    if sys.platform == "win32" and not sys.stdout.isatty():
        # Windows pipes can default to a code page that cannot encode the radar.
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        main()
    except KeyboardInterrupt:
        Console().print("\n[dim]scanner off.[/]")
        sys.exit(130)
