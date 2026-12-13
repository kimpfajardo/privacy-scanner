"""Proximity for Privacy Scanner: how far things are, judged from signal strength.

Distance is a rough band (very near / near / far / very far), never meters.
Wi-Fi strength comes from the connected radio. Bluetooth runs in a child process, because macOS
kills (SIGABRT) any process that touches Bluetooth from an app without permission.
Run as `python -m privacy_scanner.proximity --ble SECONDS` this file is that child: one JSON line per
advertisement, or {"error": ...}. SECONDS = 0 scans until stopped.
"""
import asyncio
import ctypes as ct
import json
import re
import statistics
import subprocess
import sys
import threading
import time
from collections import namedtuple
from contextlib import ExitStack
from pathlib import Path
from typing import NamedTuple

from privacy_scanner.hints import UNKNOWN_MAKER, bluetooth_types, hinted_label, review_hint

# Walls and transmitter power affect these range estimates.
FLOOR = float("-inf")
BANDS = {  # kind -> [(weakest dBm still in band, label, rough range)], strongest first
    "wifi": [(-50, "very near", "< 2 m"), (-62, "near", "2–6 m"), (-72, "far", "6–15 m"), (FLOOR, "very far", "15 m+")],
    "ble": [(-55, "very near", "< 1 m"), (-67, "near", "1–3 m"), (-80, "far", "3–10 m"), (FLOOR, "very far", "10 m+")],
}
EDGES = (0.3, 0.6, 0.9, 0.93)  # outer radar radius of each band; the rings sit at the first three
STRONGEST, WEAKEST = -30, -100  # dBm that map to the center and to the rim
MOVE_DB = 4  # live radar: minimum change from the last displayed signal
COMPANIES = {  # Bluetooth SIG company IDs seen most in homes
    0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google",
    0x038F: "Xiaomi", 0x0171: "Amazon", 0x009E: "Bose", 0x0087: "Garmin",
}
BLE_HINT = {
    "darwin": "allow your terminal app in System Settings › Privacy & Security › Bluetooth",
    "win32": "check Bluetooth permissions in Windows Settings",
    "linux": "check that BlueZ is running and your user has Bluetooth access",
}.get(sys.platform, "check Bluetooth permissions")


Band = namedtuple("Band", "label range_text radius")  # radius: where the blip sits on the radar, 0 = you, 1 = rim


class BleDevice(NamedTuple):
    id: str
    name: str
    maker: str
    rssi: float  # rssi: median over the scan
    band: Band
    types: frozenset[str] = frozenset()
    watched: bool = False

    @property
    def review(self) -> str:
        return review_hint(self.name, self.types)

    @property
    def label(self) -> str:
        review = self.review
        return hinted_label(self.name, self.types, review) if review or self.maker == UNKNOWN_MAKER else self.name


def band(rssi: float, kind: str) -> Band:
    """Band for a signal. The radius slides within the band, so a stronger signal sits closer to the center."""
    hi, inner = STRONGEST, 0.1
    for (weakest, label, text), outer in zip(BANDS[kind], EDGES):
        lo = max(weakest, WEAKEST)
        if rssi >= weakest:
            k = min(1.0, max(0.0, (hi - rssi) / (hi - lo)))  # 0 = strongest in this band, 1 = weakest
            return Band(label, text, inner + k * (outer - inner))
        hi, inner = lo, outer


class RadarSignal:
    """Move only after two fresh readings clear the threshold in the same direction."""

    def __init__(self):
        self.shown = self.sampled_at = None
        self.pending = 0

    def update(self, rssi: float, sampled_at: float) -> float:
        if self.shown is None:
            self.shown = rssi
        if sampled_at == self.sampled_at:  # redrawing the sweep isn't another reading
            return self.shown
        self.sampled_at = sampled_at
        delta = rssi - self.shown
        direction = 1 if delta >= MOVE_DB else -1 if delta <= -MOVE_DB else 0
        if direction and direction == self.pending:
            self.shown = rssi
            self.pending = 0
        else:
            self.pending = direction
        return self.shown


def summarize(records: list[dict], signals: dict[str, RadarSignal] | None = None, watched=(),
              *, distinct: bool = False) -> list[BleDevice]:
    """Advertisement records -> one device per id, median signal, closest first. Latest name and maker win.
    A repeated name is listed once at its strongest, except for watched IDs and devices with review clues."""
    grouped: dict[str, dict] = {}
    for r in records:
        g = grouped.setdefault(r["id"], {"rssi": [], "name": "", "company": None, "types": set()})
        g["rssi"].append(r["rssi"])
        if signals is not None:
            g["t"] = r["t"]
        g["name"] = r.get("name") or g["name"]
        g["types"].update(r.get("types", ()))
        g["company"] = g["company"] if r.get("company") is None else r["company"]
    if signals is not None:
        for i in signals.keys() - grouped.keys():
            del signals[i]
    devices = []
    for i, g in grouped.items():
        rssi = statistics.median(g["rssi"])
        if signals is not None:
            if i not in signals:
                signals[i] = RadarSignal()
            rssi = signals[i].update(rssi, g["t"])
        devices.append(BleDevice(i, g["name"], COMPANIES.get(g["company"], UNKNOWN_MAKER),
                                 rssi, band(rssi, "ble"), frozenset(g["types"]), i in watched))
    names: set[str] = set()
    # Tied live readings keep their numbers as older advertisements expire.
    return [d for d in sorted(devices, key=lambda d: (-d.rssi, d.id if signals else ""))
            if distinct or d.watched or d.review or not d.name or d.name not in names and not names.add(d.name)]


def drop_stale(records: list[dict], now: float, window: float) -> None:
    """Forget records older than `window` seconds. They arrive in time order, so the stale ones are a prefix;
    deleting it in place is safe while BleScan's reader thread keeps appending."""
    del records[:next((i for i, r in enumerate(records) if now - r["t"] < window), len(records))]


STOPS = ("Center", "Ahead", "Back", "Left", "Right", "Center")
READINGS = 5
SAMPLE_TIMEOUT = 15


def position_readings(records: list[dict], target: str, start: float) -> list[int]:
    """Give the receiver time to settle and count bursts as a single reading."""
    levels = []
    earliest = start + 0.4
    for r in records:
        if r["id"] == target and earliest <= r["t"] <= start + SAMPLE_TIMEOUT and -120 < r["rssi"] < 0:
            levels.append(r["rssi"])
            earliest = r["t"] + 0.4
            if len(levels) == READINGS:
                break
    return levels


def estimate_direction(stops: list[list[int]]) -> tuple[str, str]:
    """Compare opposite spots relative to the initial hinge direction. Confidence describes signal contrast."""
    unclear = ("Direction unclear", "Low")
    if len(stops) != len(STOPS) or any(len(row) != READINGS for row in stops):
        return unclear
    medians = [statistics.median(row) for row in stops]
    center, ahead, back, left, right, end = medians
    drift = abs(center - end)
    noise = max(statistics.median(abs(x - m) for x in row) for row, m in zip(stops, medians))
    # A changed baseline or a noisy stop makes the comparison unreliable.
    if drift > 4 or noise > 3:
        return unclear
    threshold = max(5, 2 * drift, 2 * noise + 2)
    x, y = right - left, ahead - back
    peak = max(abs(x), abs(y))
    # A weak opposite side alone can be a wall. Require a gain over both center readings too.
    floor = max(center, end) + 3
    if min(left, right) >= floor or min(ahead, back) >= floor:
        return unclear  # Both sides strengthened. The starting spot may be in a signal dip.
    if abs(x) < max(threshold, peak / 2) or max(left, right) < floor:
        x = 0
    if abs(y) < max(threshold, peak / 2) or max(ahead, back) < floor:
        y = 0
    if not (x or y):
        return unclear
    arrow = ("↖↑↗", "←·→", "↙↓↘")[1 + (y < 0) - (y > 0)][1 + (x > 0) - (x < 0)]
    vertical = "Ahead" if y > 0 else "Back" if y else ""
    horizontal = "right" if x > 0 else "left" if x else ""
    label = f"{vertical} {horizontal}".strip().capitalize()
    contrast = min(abs(v) for v in (x, y) if v)
    confidence = "High" if contrast >= 10 and drift <= 2 and noise <= 1 else "Moderate"
    return f"{arrow} {label}", confidence


class Smoother:
    """Fast vs slow moving average of signal: fast pulling ahead means you're getting closer."""

    def __init__(self):
        self.fast = self.slow = None
        self.count = 0

    def restart(self) -> None:
        """Following a new ID: keep showing the last reading, re-seed on the next one."""
        self.count = 0

    def add(self, rssi: float) -> None:
        if self.count == 0:
            self.fast = self.slow = float(rssi)
        self.fast += 0.3 * (rssi - self.fast)
        self.slow += 0.08 * (rssi - self.slow)  # per-sample, so Bluetooth (~1-2/s) lags more than Wi-Fi (3/s)
        self.count += 1

    @property
    def trend(self) -> str:
        if self.count < 8:  # the slow average needs a few samples to settle before arrows mean anything
            return "steady"
        gap = self.fast - self.slow
        return "warmer" if gap > 2 else "colder" if gap < -2 else "steady"  # ±2 dB dead zone


class _WlanInterface(ct.Structure):
    _fields_ = [("guid", ct.c_ubyte * 16), ("description", ct.c_uint16 * 256), ("state", ct.c_uint32)]


class _WlanInterfaces(ct.Structure):
    _fields_ = [("count", ct.c_uint32), ("index", ct.c_uint32), ("items", _WlanInterface * 1)]


def _windows_rssi() -> int | None:
    """Read dBm with the Native Wifi API, independent of Windows display language."""
    wlan = ct.windll.wlanapi
    opcode_rssi = 0x10000102  # wlan_intf_opcode_rssi, returns a LONG
    handle, version = ct.c_void_p(), ct.c_uint32()
    interfaces = ct.POINTER(_WlanInterfaces)()
    with ExitStack() as cleanup:
        if wlan.WlanOpenHandle(2, None, ct.byref(version), ct.byref(handle)):
            return None
        cleanup.callback(wlan.WlanCloseHandle, handle, None)
        if wlan.WlanEnumInterfaces(handle, None, ct.byref(interfaces)):
            return None
        cleanup.callback(wlan.WlanFreeMemory, interfaces)
        info = interfaces.contents
        for iface in (_WlanInterface * info.count).from_address(ct.addressof(info.items)):
            if iface.state != 1:  # wlan_interface_state_connected
                continue
            size, signal = ct.c_uint32(), ct.POINTER(ct.c_int32)()
            if not wlan.WlanQueryInterface(handle, ct.byref(iface.guid), opcode_rssi, None,
                                           ct.byref(size), ct.byref(signal), None):
                cleanup.callback(wlan.WlanFreeMemory, signal)
                if signal and size.value == ct.sizeof(ct.c_int32):
                    return signal.contents.value
    return None


def _linux_rssi() -> int | None:
    # The kernel's wireless statistics avoid launching a process for every frame.
    try:
        stats = Path("/proc/net/wireless").read_text(errors="replace")
    except OSError:
        stats = ""
    match = re.search(r"^\s*\S+:\s+\w+\s+[\d.]+\s+(-\d+)", stats, re.M)
    if match:
        return int(match[1])

    # Some modern drivers only expose signal through nl80211.
    for radio in Path("/sys/class/net").glob("*/phy80211"):
        result = subprocess.run(["iw", "dev", radio.parent.name, "link"], capture_output=True,
                                timeout=0.2, text=True, errors="replace")
        match = re.search(r"^\s*signal:\s+(-\d+)\s+dBm", result.stdout, re.M)
        if not result.returncode and match:
            return int(match[1])
    return None


def wifi_rssi() -> int | None:
    """Signal of the Wi-Fi access point we're joined to, if the driver provides it."""
    try:
        if sys.platform == "win32":
            level = _windows_rssi()
        elif sys.platform == "linux":
            level = _linux_rssi()
        elif sys.platform == "darwin":
            from CoreWLAN import CWWiFiClient
            iface = CWWiFiClient.sharedWiFiClient().interface()
            level = iface.rssiValue() if iface else None
        else:
            return None
    except (OSError, ImportError, subprocess.TimeoutExpired):
        return None
    return level if level is not None and -120 < level < 0 else None


def explain(error: str) -> str:
    low = error.lower()
    if "turned off" in low or "powered off" in low or "powered down" in low:
        return "Bluetooth is turned off"
    if any(word in low for word in ("authoriz", "authoris", "denied", "not allowed")):
        return f"Bluetooth isn't allowed: {BLE_HINT}"
    return f"Bluetooth scan failed: {error}"


class BleScan:
    """Streams advertisements from the child process. Never raises; check .error."""

    def __init__(self, seconds: float = 0):
        self.records: list[dict] = []
        self.error = ""
        self.stopped = False
        self.proc = self.reader = None
        try:
            self.proc = subprocess.Popen(
                [sys.executable, "-X", "utf8", "-m", "privacy_scanner.proximity", "--ble", str(seconds)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8",
            )
        except OSError as exc:
            self.error = explain(str(exc))
            return
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "error" in msg:
                self.error = explain(msg["error"])
            else:
                msg["t"] = time.monotonic()
                self.records.append(msg)
        code = self.proc.wait()
        if self.stopped or self.error or code in (0, -2, -15):  # done, Ctrl-C, or stopped by us
            return
        if sys.platform == "darwin" and code in (-6, 134):
            self.error = f"macOS blocked Bluetooth for this app: {BLE_HINT}"
        else:
            self.error = f"Bluetooth scan failed (exit {code})"

    def wait(self, timeout: float) -> None:
        if self.reader:
            self.reader.join(timeout)

    def stop(self) -> None:
        self.stopped = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


async def advertise(seconds: float) -> None:
    from bleak import BleakScanner  # child only: the parent never touches Bluetooth

    def seen(device, adv):
        if -120 < adv.rssi < 0:  # macOS reports 127 when it has no reading
            company = next(iter(adv.manufacturer_data), None)
            name = adv.local_name or device.name or ""
            types = bluetooth_types(adv.service_data.keys() | set(adv.service_uuids))
            print(json.dumps({"id": device.address, "name": name, "company": company, "rssi": adv.rssi,
                              "types": types}), flush=True)

    async with BleakScanner(seen):
        await asyncio.sleep(seconds or 10**9)


if __name__ == "__main__" and sys.argv[1:2] == ["--ble"]:
    try:
        asyncio.run(advertise(float(sys.argv[2])))
    except KeyboardInterrupt:
        pass
    except Exception as e:  # bleak raises plain errors for "off" / "not authorized"
        print(json.dumps({"error": str(e)}), flush=True)
        sys.exit(1)
