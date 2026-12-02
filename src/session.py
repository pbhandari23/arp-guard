# keep the current session and reset it
from dataclasses import replace
from .detector import ARPDetector, DetectorConfig
from .simulator import Simulator, GATEWAY_IP, GATEWAY_MAC


class MonitorSession:
    def __init__(self):
        self.source = "Simulated traffic"
        self.config = DetectorConfig(gateway_ip=GATEWAY_IP, gateway_mac=GATEWAY_MAC)
        self.reset()

    def reset(self):
        self.simulator = Simulator()
        self.detector = ARPDetector(self.config)
        self.pcap_result = None
        self.pcap_name = None

    def switch_source(self, source):
        if source not in ("Simulated traffic", "PCAP analysis"):
            raise ValueError("Choose simulated traffic or PCAP analysis")
        if source == self.source:
            return
        self.source = source
        # clear the demo gateway when switching sources
        self.config = replace(self.config, gateway_ip=None, gateway_mac=None)
        self.reset()

