# make local demo packets without sending them
from scapy.layers.l2 import ARP, Ether
from .packet_parser import parse_packet

GATEWAY_IP, GATEWAY_MAC = "192.168.56.254", "02:aa:aa:aa:aa:aa"
VICTIM_IP, VICTIM_MAC = "192.168.56.10", "02:bb:bb:bb:bb:bb"
ATTACKER_IP, ATTACKER_MAC = "192.168.56.50", "02:cc:cc:cc:cc:cc"
SCENARIOS = ("Normal Traffic", "ARP Spoofing", "Mixed Traffic")
BASE_TIME = 1_730_000_000.0


def packet(timestamp, operation, sender_ip, sender_mac, target_ip, target_mac=None):
    target_mac = target_mac or "00:00:00:00:00:00"
    dst = "ff:ff:ff:ff:ff:ff" if operation == 1 or target_ip == sender_ip else target_mac
    p = Ether(src=sender_mac, dst=dst) / ARP(op=operation, psrc=sender_ip, hwsrc=sender_mac,
                                          pdst=target_ip, hwdst=target_mac)
    p.time = timestamp
    return p


def normal_packets(start=BASE_TIME, cycles=8):
    packets = []
    for i in range(cycles):
        ip, mac = (VICTIM_IP, VICTIM_MAC) if i % 2 == 0 else ("192.168.56.20", "02:dd:dd:dd:dd:dd")
        t = start + i * 4
        packets.extend([
            packet(t, 1, ip, mac, GATEWAY_IP),
            packet(t + .15, 2, GATEWAY_IP, GATEWAY_MAC, ip, mac),
        ])
    return packets


def attack_packets(start):
    return [packet(start + i * .15, 2, GATEWAY_IP, ATTACKER_MAC,
                   VICTIM_IP if i < 3 else GATEWAY_IP,
                   VICTIM_MAC if i < 3 else "ff:ff:ff:ff:ff:ff") for i in range(20)]


def scenario_packets(scenario):
    if scenario not in SCENARIOS:
        raise ValueError("Unknown scenario")
    packets = normal_packets()
    if scenario != "Normal Traffic":
        packets += attack_packets(BASE_TIME + 33)
    if scenario == "Mixed Traffic":
        # a device change can also cause a conflict
        packets += normal_packets(BASE_TIME + 45, 4)
        packets += [packet(BASE_TIME + 63, 2, "192.168.56.20", "02:ee:ee:ee:ee:ee",
                           "192.168.56.20", "ff:ff:ff:ff:ff:ff")]
        packets += normal_packets(BASE_TIME + 65, 2)
    return packets


class Simulator:
    def __init__(self, scenario="Normal Traffic"):
        self.scenario = scenario
        self._packets = scenario_packets(scenario)
        self.cursor = 0
        self.last_timestamp = BASE_TIME - 1

    @property
    def total(self):
        return len(self._packets)

    @property
    def finished(self):
        return self.cursor >= self.total

    @property
    def phase(self):
        if self.finished:
            return "Scenario complete — reset to replay or use a manual traffic button"
        if self.cursor < 16:
            return "Normal discovery — clients ask, gateway replies"
        if self.scenario == "Mixed Traffic" and self.cursor >= 36:
            return "Mixed context — recovery and a legitimate device change"
        return "Simulated conflicting gateway claims — inspect alerts"

    def next_batch(self, count=1):
        packets = self._packets[self.cursor:self.cursor + max(0, count)]
        self.cursor += len(packets)
        observations = []
        for p in packets:
            # keep packet times in order
            if float(p.time) <= self.last_timestamp:
                p = p.copy()
                p.time = self.last_timestamp + .15
            obs = parse_packet(p, "simulated")
            if obs is not None:
                observations.append(obs)
                self.last_timestamp = obs.timestamp
        return observations

    def manual_normal(self):
        return self._manual(normal_packets(self.last_timestamp + 4, 1))

    def manual_attack(self):
        # add just one forged reply for the demo
        return self._manual([packet(self.last_timestamp + 1, 2, GATEWAY_IP,
                                    ATTACKER_MAC, VICTIM_IP, VICTIM_MAC)])

    def _manual(self, packets):
        observations = [parse_packet(p, "simulated") for p in packets]
        self.last_timestamp = observations[-1].timestamp
        return observations
