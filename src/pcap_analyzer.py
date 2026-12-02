# read arp packets from capture files
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader
from .models import ARPObservation
from .packet_parser import parse_packet

MAX_BYTES = 20 * 1024 * 1024
MAX_PACKETS = 50000
MAX_ARP = 10000


@dataclass
class CaptureResult:
    observations: list[ARPObservation] = field(default_factory=list)
    scanned: int = 0
    non_arp: int = 0
    malformed: int = 0
    warning: str | None = None
    error: str | None = None


def analyze_bytes(data: bytes, *, max_bytes=MAX_BYTES, max_packets=MAX_PACKETS, max_arp=MAX_ARP):
    result = CaptureResult()
    if not data:
        result.error = "The capture is empty. Choose a .pcap or .pcapng file."
        return result
    if len(data) > max_bytes:
        result.error = f"Capture exceeds the {max_bytes // (1024 * 1024)} MiB limit."
        return result
    try:
        with PcapReader(BytesIO(data)) as reader:
            for packet in reader:
                result.scanned += 1
                if not packet.haslayer(ARP):
                    result.non_arp += 1
                else:
                    obs = parse_packet(packet, "pcap")
                    if obs is None:
                        result.malformed += 1
                    else:
                        result.observations.append(obs)
                if result.scanned >= max_packets or len(result.observations) >= max_arp:
                    result.warning = f"Analysis stopped at the safety limit ({max_packets:,} packets / {max_arp:,} ARP observations)."
                    break
    except Exception as exc:
        # handle unreadable capture files
        result.error = f"Unsupported or malformed capture ({type(exc).__name__}). Try an Ethernet PCAP/PCAPNG export."
        result.observations.clear()  # discard incomplete results
    if not result.error:
        # sort packets before checking time windows
        result.observations.sort(key=lambda o: o.timestamp)
        if not result.observations:
            result.warning = "No supported Ethernet/IPv4 ARP requests or replies were found."
    return result


def analyze_file(path):
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        return CaptureResult(error="Capture exceeds the 20 MiB limit.")
    return analyze_bytes(path.read_bytes())
