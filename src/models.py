# arp fields and alert data
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address
import math
import re

MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
MODES = {"simulated", "pcap"}


def mac_address(value: str, *, sender: bool = False) -> str:
    value = str(value).lower()
    if not MAC_RE.fullmatch(value):
        raise ValueError("Invalid MAC address")
    if sender and (value == "00:00:00:00:00:00" or int(value[:2], 16) & 1):
        raise ValueError("ARP sender must have a nonzero unicast MAC")
    return value


@dataclass(frozen=True)
class ARPObservation:
    timestamp: float
    operation: int
    sender_ip: str
    sender_mac: str
    target_ip: str
    target_mac: str | None = None
    source_mode: str = "simulated"
    ethernet_source: str | None = None

    def __post_init__(self):
        if not isinstance(self.timestamp, (int, float)) or not math.isfinite(self.timestamp) or self.timestamp < 0:
            raise ValueError("Timestamp must be finite and nonnegative")
        if self.operation not in (1, 2) or self.source_mode not in MODES:
            raise ValueError("Unsupported operation or source mode")
        for field in ("sender_ip", "target_ip"):
            address = IPv4Address(getattr(self, field))
            if address.is_multicast or int(address) == 0xFFFFFFFF:
                raise ValueError("Unsupported ARP protocol address")
            object.__setattr__(self, field, str(address))
        object.__setattr__(self, "sender_mac", mac_address(self.sender_mac, sender=True))
        if self.target_mac:
            object.__setattr__(self, "target_mac", mac_address(self.target_mac))
        if self.ethernet_source:
            object.__setattr__(self, "ethernet_source", mac_address(self.ethernet_source))

    @property
    def gratuitous(self) -> bool:
        return self.sender_ip != "0.0.0.0" and self.sender_ip == self.target_ip

    @property
    def learnable(self) -> bool:
        return self.sender_ip != "0.0.0.0"

    def to_dict(self):
        return {**asdict(self), "operation": "Request" if self.operation == 1 else "Reply",
                "gratuitous": self.gratuitous}


@dataclass(frozen=True)
class Alert:
    timestamp: float
    severity: str
    category: str
    ip_address: str
    previous_mac: str | None
    new_mac: str
    explanation: str
    detection_rule: str
    source_mode: str

    def to_dict(self):
        return asdict(self)
