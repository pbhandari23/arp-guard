# keep the original packets before the first arp conflict
from hashlib import sha256
from pathlib import Path
import struct

from scapy.layers.l2 import Ether

from src.detector import ARPDetector
from src.packet_parser import parse_packet

DATA = Path(__file__).resolve().parents[1] / "data"
EXPECTED_SHA256 = "0ce605556689edec01ef50703df7cc88c97a0d1731c4938d54cabcb28a71837a"


def main():
    original = (DATA / "public_arpspoof.pcap").read_bytes()
    if sha256(original).hexdigest() != EXPECTED_SHA256:
        raise ValueError("Unexpected source capture; verify its provenance first")
    # read the original file format
    if original[:4] != b"\xd4\xc3\xb2\xa1":
        raise ValueError("Unexpected PCAP format")
    detector = ARPDetector()
    offset = 24
    count = 0
    while offset < len(original):
        seconds, micros, captured, _ = struct.unpack_from("<IIII", original, offset)
        end = offset + 16 + captured
        # keep short frames but skip parsing them
        observation = None
        if captured >= 14:
            packet = Ether(original[offset + 16:end])
            packet.time = seconds + micros / 1_000_000
            observation = parse_packet(packet, "pcap")
        if observation:
            alerts = detector.process(observation)
            if any(a.category == "ip_mac_conflict" for a in alerts):
                break
        count += 1
        offset = end
    else:
        raise ValueError("No conflicting claim found; no baseline extracted")
    output = DATA / "public_before_spoofing.pcap"
    output.write_bytes(original[:offset])
    print(f"Saved {count:,} original records before the first conflict to {output.name}")


if __name__ == "__main__":
    main()
