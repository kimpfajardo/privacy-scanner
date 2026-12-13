"""Tentative device types from names and locally advertised services."""
import re
import socket
from functools import lru_cache

from zeroconf import BadTypeInNameException, DNSAddress, DNSCache, DNSText, ServiceInfo, current_time_millis

UNKNOWN_MAKER = "Unknown maker"
PRIVATE_MAKER = "Hidden maker"

NAME_TYPES = {
    "Phone": r"iphone\d*(?:pro|max|mini)?|galaxy[ -]?[sa]\d+(?:ultra)?|pixel[ -]?\d+a?",
    "Tablet": r"ipad\d*|galaxy[ -]?tab|pixel[ -]?tablet",
    "Laptop": r"laptop|macbook(?:[ -]?(?:air|pro))?\d*|thinkpad|chromebook",
    "Computer": r"desktop|imac\d*|mac[ -]?(?:mini|studio|pro)\d*",
    "Watch": r"(?:apple|galaxy|pixel)[ -]?watch\d*",
    "Printer": r"printer|laserjet|deskjet|officejet|pixma",
    "TV": r"(?<!apple[ -])(?:smart[ -]?)?tv|bravia|androidtv",
    "Media player": r"apple[ -]?tv\d*|chromecast|fire[ -]?stick",
    "Speaker": r"speaker|soundbar",
    "Smart speaker": r"homepod\d*|nest[ _-]?(?:mini|audio)|echo[ _-]?(?:dot|studio)|smart[ _-]?speaker",
    "Smart display": r"nest[ _-]?hub|echo[ _-]?show",
    "Headphones": r"headphones|headset|airpods|earbuds|galaxy[ -]?buds",
    "Camera": (r"camera\d*|cam[ _-]?\d+|cctv|tapo[ _-]?c(?:110|200|210|220|225|310|320ws)|"
               r"(?:ip|web|dash|nest|wyze|eufy|nanny|wi[ -]?fi|"
               r"security|indoor|outdoor|trail|spy)[ _-]?cam\d*"),
    "Video recorder": r"[nd]vr\d*|video[ _-]?recorder",
    "Doorbell": r"(?:video[ _-]?)?doorbell",
    "Baby monitor": r"baby[ _-]?monitor",
    "Intercom": r"intercom",
    "Microphone": r"microphone\d*|mic\d*|r[oø]de[ _-]?wireless[ _-]?go[ _-]?ii",
    "Voice recorder": r"(?:voice|audio|sound)[ _-]?recorder|dictaphone",
    "Tracker": r"airtag|smarttag\d*|(?:gps|location|tile)[ _-]?tracker",
    "Smart plug": r"smart[ -]?(?:plug|outlet)",
    "Light": r"(?:smart|hue)[ -]?(?:bulb|light)",
    "Game console": r"xbox|playstation|ps[45]|nintendo[ -]?switch",
    "Keyboard": r"keyboard",
    "Mouse": r"mouse",
}
NAME_PATTERNS = [(kind, re.compile(rf"(?<![a-z0-9])(?:{pattern})(?![a-z0-9])", re.I))
                 for kind, pattern in NAME_TYPES.items()]
BONJOUR_TYPES = {
    "_ipp": "Printer", "_ipps": "Printer", "_printer": "Printer",
    "_airplay": "AirPlay receiver", "_raop": "AirPlay receiver", "_googlecast": "Cast receiver",
}
# HomeKit accessory category (ci) in the advertised _hap._tcp TXT record.
HOMEKIT_TYPES = {
    "2": "Bridge", "3": "Fan", "4": "Garage opener", "5": "Light", "6": "Lock", "7": "Smart plug",
    "8": "Switch", "9": "Thermostat", "10": "Sensor", "11": "Security system", "17": "Camera",
    "18": "Doorbell", "19": "Air purifier", "20": "Heater", "21": "Air conditioner",
    "26": "Speaker", "31": "TV",
}
MODEL_KEYS = {"_airplay": "model", "_raop": "am", "_googlecast": "md", "_device-info": "model", "_hap": "md"}
DEVICE_SERVICES = BONJOUR_TYPES.keys() | MODEL_KEYS.keys()
BLE_TYPES = {
    "180d": "Fitness sensor", "1814": "Fitness sensor", "1816": "Fitness sensor",
    "1818": "Fitness sensor", "1826": "Fitness machine", "1812": "Input device",
    "1809": "Thermometer", "181a": "Sensor", "181d": "Scale", "183b": "Sensor", "183e": "Fitness sensor",
    "184d": "Mic control", "184e": "Audio device", "1850": "Audio device", "1851": "Audio device",
    "1853": "Audio device",
    "feaa": "Beacon",
}
REVIEW_TYPES = {"Camera", "Video recorder", "Doorbell", "Baby monitor", "Intercom", "Microphone",
                "Voice recorder", "Smart speaker", "Smart display", "Tracker"}
RECEIVERS = {"Speaker", "Smart speaker", "Smart display", "TV", "Media player", "Laptop", "Computer"}
COMPATIBLE = {
    "AirPlay receiver": RECEIVERS, "Cast receiver": RECEIVERS,
    "Speaker": {"Smart speaker", "Smart display"},
    "Doorbell": {"Camera"}, "Baby monitor": {"Camera"}, "Microphone": {"Voice recorder"},
    "Audio device": {"Speaker", "Smart speaker", "Smart display", "Headphones", "Microphone", "Voice recorder"},
    "Input device": {"Keyboard", "Mouse"},
}


def name_types(name: str) -> set[str]:
    return {kind for kind, pattern in NAME_PATTERNS if pattern.search(name)} if name else set()


@lru_cache(maxsize=512)
def type_clues(name: str, types: frozenset[str]) -> frozenset[str]:
    """A TV can advertise AirPlay. Keep the specific clue when both agree."""
    clues = (types | name_types(name)) - {"Mic control"}  # A control is a capability, not a device type.
    return frozenset(kind for kind in clues if not clues.intersection(COMPATIBLE.get(kind, ())))


def review_hint(name: str, types: frozenset[str]) -> str:
    """Mic control describes a service that even ordinary headsets can offer."""
    clues = type_clues(name, types)
    if len(clues) == 1 and clues <= REVIEW_TYPES:
        return next(iter(clues))
    return "Mic control" if "Mic control" in types else ""


def hinted_label(name: str, types: frozenset[str], review: str = "") -> str:
    """Keep the real name visible. Conflicting clues are no basis for a guess."""
    if not review:
        clues = type_clues(name, types)
        if len(clues) != 1:
            return name
        review = next(iter(clues))
    hint = "? " + review  # Keep the question mark visible when the legend truncates a label.
    return f"{hint} · {name}" if name else hint


def bluetooth_types(uuids) -> list[str]:
    """Match assigned 16-bit services, never a vendor UUID with a similar prefix."""
    kinds = set()
    for uuid in uuids:
        short = re.sub(r"^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$", r"\1", uuid.lower())
        if short in BLE_TYPES:
            kinds.add(BLE_TYPES[short])
    return sorted(kinds)


def service_types(cache: DNSCache, key: str, now: float) -> set[str]:
    """Only read metadata for the exact service instance on this host."""
    instance, sep, service = key.removesuffix("._tcp.local.").rpartition(".")
    if not sep or service not in DEVICE_SERVICES:
        return set()
    kinds = name_types(instance)
    if service in BONJOUR_TYPES:
        kinds.add(BONJOUR_TYPES[service])
    if service not in MODEL_KEYS:
        return kinds
    for record in cache.entries_with_name(key):
        if not isinstance(record, DNSText) or record.is_expired(now):
            continue
        try:
            info = ServiceInfo(f"{service}._tcp.local.", key, properties=record.text)
        except BadTypeInNameException:
            continue
        props = info.decoded_properties
        kinds.update(name_types(props.get(MODEL_KEYS[service]) or ""))
        if service == "_hap" and (kind := HOMEKIT_TYPES.get(props.get("ci"))):
            kinds.add(kind)
    return kinds


def bonjour_types(cache: DNSCache) -> dict[str, set[str]]:
    """Match unexpired Bonjour services to the IPv4 address of their advertised host."""
    now = current_time_millis()
    found = {}
    for host in cache.names():
        if not host.endswith(".local.") or host.count(".") != 2:
            continue
        kinds = name_types(host)
        for service in cache.entries_with_server(host):
            if not service.is_expired(now) and service.key.endswith("._tcp.local."):
                kinds.update(service_types(cache, service.key, now))
        if kinds:
            for record in cache.entries_with_name(host):
                if isinstance(record, DNSAddress) and len(record.address) == 4 and not record.is_expired(now):
                    found.setdefault(socket.inet_ntoa(record.address), set()).update(kinds)
    return found
