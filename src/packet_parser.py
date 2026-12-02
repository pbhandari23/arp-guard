# read sender claims from the arp fields
from scapy.layers.l2 import ARP, Ether
from .models import ARPObservation


def parse_packet(packet, source_mode: str = "pcap") -> ARPObservation | None:
    try:
        if not packet.haslayer(ARP):
            return None
        arp = packet[ARP]
        if arp.hwlen is None or arp.plen is None:
            arp = ARP(bytes(arp))  # fill in missing packet lengths
        # accept ethernet and ipv4 arp only
        if (int(arp.hwtype), int(arp.ptype), int(arp.hwlen), int(arp.plen)) != (1, 0x0800, 6, 4):
            return None
        return ARPObservation(
            timestamp=float(packet.time), operation=int(arp.op),
            sender_ip=str(arp.psrc), sender_mac=str(arp.hwsrc),
            target_ip=str(arp.pdst), target_mac=str(arp.hwdst) if arp.hwdst else None,
            source_mode=source_mode,
            ethernet_source=str(packet[Ether].src) if packet.haslayer(Ether) else None,
        )
    except (AttributeError, TypeError, ValueError, OverflowError, IndexError):
        return None
