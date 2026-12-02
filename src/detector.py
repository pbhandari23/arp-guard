# track claims and flag conflicts or bursts
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import math
from .models import ARPObservation, Alert, mac_address


@dataclass(frozen=True)
class DetectorConfig:
    gateway_ip: str | None = None
    gateway_mac: str | None = None
    window_seconds: float = 10.0
    reply_threshold: int = 12
    gratuitous_threshold: int = 5
    cooldown_seconds: float = 30.0
    max_observations: int = 2000
    max_alerts: int = 1000
    max_entities: int = 4096

    def __post_init__(self):
        if bool(self.gateway_ip) != bool(self.gateway_mac):
            raise ValueError("Supply both gateway IP and MAC, or leave both empty")
        if self.gateway_ip:
            ip = IPv4Address(self.gateway_ip)
            if ip.is_unspecified or ip.is_multicast or int(ip) == 0xFFFFFFFF:
                raise ValueError("Gateway must be a unicast IPv4 address")
            object.__setattr__(self, "gateway_ip", str(ip))
            object.__setattr__(self, "gateway_mac", mac_address(self.gateway_mac, sender=True))
        if (not math.isfinite(self.window_seconds) or not math.isfinite(self.cooldown_seconds)
                or self.window_seconds <= 0 or self.cooldown_seconds < 0):
            raise ValueError("Time limits must be positive (cooldown may be zero)")
        for value in (self.reply_threshold, self.gratuitous_threshold, self.max_observations,
                      self.max_alerts, self.max_entities):
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 100000:
                raise ValueError("Thresholds and resource limits must be integers from 1 to 100000")


@dataclass
class Mapping:
    ip: str
    first_mac: str
    last_mac: str
    first_seen: float
    last_seen: float
    macs: list[str] = field(default_factory=list)
    conflict: bool = False


class ARPDetector:
    def __init__(self, config: DetectorConfig | None = None):
        self.config = config or DetectorConfig()
        self.reset()

    def reset(self):
        self.stats = Counter()
        self.mappings: dict[str, Mapping] = {}
        self.macs: set[str] = set()
        self.observations = deque(maxlen=self.config.max_observations)
        self.alerts = deque(maxlen=self.config.max_alerts)
        self._windows: OrderedDict = OrderedDict()
        self._last_alert: OrderedDict = OrderedDict()
        self.watermark = 0.0

    def _emit(self, obs, severity, category, rule, explanation, previous=None, key=None):
        key = key or (category, obs.sender_ip, obs.sender_mac)
        last = self._last_alert.get(key)
        # use packet time to avoid repeated alerts
        if last is not None and obs.timestamp - last < self.config.cooldown_seconds:
            return None
        self._last_alert[key] = obs.timestamp
        self._last_alert.move_to_end(key)
        if len(self._last_alert) > self.config.max_entities:
            self._last_alert.popitem(last=False)
        alert = Alert(obs.timestamp, severity, category, obs.sender_ip, previous,
                      obs.sender_mac, explanation, rule, obs.source_mode)
        self.alerts.append(alert)
        self.stats["alerts_total"] += 1
        return alert

    def _rate(self, obs, kind, threshold):
        key = kind, obs.sender_mac
        if key not in self._windows:
            if len(self._windows) >= self.config.max_entities:
                self._windows.popitem(last=False)
            self._windows[key] = (deque(maxlen=threshold + 1), False)
        times, active = self._windows[key]
        self._windows.move_to_end(key)
        cutoff = obs.timestamp - self.config.window_seconds
        while times and times[0] <= cutoff:
            times.popleft()
        times.append(obs.timestamp)
        if len(times) <= threshold:
            active = False  # allow another alert after the burst ends
        alert = None
        if len(times) > threshold and not active:
            alert = self._emit(
                obs, "warning", kind,
                f"More than {threshold} {kind.replace('_', ' ')} messages from one sender MAC in "
                f"{self.config.window_seconds:g}s",
                f"Sender {obs.sender_mac} exceeded {threshold} messages in the trailing "
                f"{self.config.window_seconds:g}-second window. This is suspicious context; "
                "bursts can also occur during legitimate network changes.",
                key=(kind, obs.sender_mac),
            )
            active = True
        self._windows[key] = times, active
        return alert

    def process(self, obs: ARPObservation) -> list[Alert]:
        if not isinstance(obs, ARPObservation):
            self.stats["ignored"] += 1
            return []
        new_alerts = []
        self.stats["total"] += 1
        self.stats["requests" if obs.operation == 1 else "replies"] += 1
        if len(self.macs) < self.config.max_entities:
            self.macs.add(obs.sender_mac)
        elif obs.sender_mac not in self.macs:
            self.stats["device_capacity_skips"] += 1
        if obs.gratuitous:
            self.stats["gratuitous"] += 1
        late = obs.timestamp < self.watermark
        if late:
            self.stats["late"] += 1
        self.watermark = max(self.watermark, obs.timestamp)
        conflict = False
        if obs.learnable:
            mapping = self.mappings.get(obs.sender_ip)
            if mapping is None and len(self.mappings) < self.config.max_entities:
                self.mappings[obs.sender_ip] = Mapping(
                    obs.sender_ip, obs.sender_mac, obs.sender_mac, obs.timestamp,
                    obs.timestamp, [obs.sender_mac])
            elif mapping:
                conflict = mapping.conflict and obs.sender_mac != mapping.first_mac
                if obs.sender_mac != mapping.last_mac:
                    conflict = mapping.conflict = True
                    alert = self._emit(
                        obs, "warning", "ip_mac_conflict", "ARP sender IP claimed by a different MAC",
                        f"{obs.sender_ip} was claimed by {mapping.last_mac}; now {obs.sender_mac} "
                        "claims it. Possible spoofing, failover, or device replacement. "
                        "Observed claims do not prove a cache was changed or traffic intercepted.",
                        previous=mapping.last_mac)
                    if alert:
                        new_alerts.append(alert)
                if obs.sender_mac not in mapping.macs and len(mapping.macs) < 16:
                    mapping.macs.append(obs.sender_mac)
                mapping.first_seen = min(mapping.first_seen, obs.timestamp)
                if obs.timestamp >= mapping.last_seen:
                    mapping.last_seen = obs.timestamp
                    mapping.last_mac = obs.sender_mac
            else:
                self.stats["mapping_capacity_skips"] += 1
            if obs.sender_ip == self.config.gateway_ip and obs.sender_mac != self.config.gateway_mac:
                conflict = True
                alert = self._emit(
                    obs, "critical", "trusted_gateway_mismatch", "Configured gateway baseline violation",
                    f"Trusted gateway {obs.sender_ip} should use {self.config.gateway_mac}, "
                    f"but {obs.sender_mac} claims it. Verify the claim against your trusted "
                    "configuration; this is stronger evidence than first-observation learning.",
                    previous=self.config.gateway_mac)
                if alert:
                    new_alerts.append(alert)
        else:
            self.stats["probes"] += 1  # log probes without learning a mapping
        if not late:
            if obs.operation == 2:
                alert = self._rate(obs, "reply_burst", self.config.reply_threshold)
                if alert:
                    new_alerts.append(alert)
            if obs.gratuitous:
                alert = self._rate(obs, "gratuitous_burst", self.config.gratuitous_threshold)
                if alert:
                    new_alerts.append(alert)
        # keep suspicious packets flagged during the cooldown
        burst = any(self._windows.get((kind, obs.sender_mac), (None, False))[1]
                    for kind in ("reply_burst", "gratuitous_burst"))
        self.observations.append({**obs.to_dict(), "suspicious": bool(conflict or burst or new_alerts)})
        return new_alerts

    def process_many(self, observations):
        return [alert for obs in observations for alert in self.process(obs)]

    def mapping_rows(self):
        return [{"IP": m.ip, "First observed MAC": m.first_mac,
                 "Latest claimed MAC": m.last_mac, "All observed MACs": ", ".join(m.macs),
                 "First seen": m.first_seen, "Last seen": m.last_seen,
                 "Conflict observed": m.conflict,
                 "Trusted mismatch": bool(m.ip == self.config.gateway_ip and
                                          m.last_mac != self.config.gateway_mac)}
                for m in self.mappings.values()]
