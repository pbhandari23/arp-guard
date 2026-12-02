# run python -m scripts.generate_samples to make small examples
from pathlib import Path
from scapy.utils import wrpcap
from src.simulator import scenario_packets


def main():
    target = Path(__file__).resolve().parents[1] / "data"
    target.mkdir(exist_ok=True)
    for scenario, name in [("Normal Traffic", "normal_traffic.pcap"), ("ARP Spoofing", "spoofing_traffic.pcap")]:
        wrpcap(str(target / name), scenario_packets(scenario))
        print(target / name)


if __name__ == "__main__":
    main()
