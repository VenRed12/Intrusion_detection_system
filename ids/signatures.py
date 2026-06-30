from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any


SUSPICIOUS_PORTS = {
    4444: "metasploit-default-shell",
    1337: "common-backdoor-port",
    31337: "back-orifice-port",
    5555: "android-debug-bridge-or-shell",
    6667: "irc-botnet-control",
}


@dataclass(frozen=True)
class SignatureFinding:
    rule_id: str
    name: str
    severity: str
    description: str


class SignatureEngine:
    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = window_seconds
        self._ports_by_src: dict[str, deque[tuple[float, str, int]]] = defaultdict(deque)
        self._syn_by_src_dst: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def evaluate(self, event: dict[str, Any]) -> list[SignatureFinding]:
        now = float(event.get("timestamp") or time.time())
        src_ip = str(event.get("src_ip", ""))
        dst_ip = str(event.get("dst_ip", ""))
        dst_port = int(event.get("dst_port") or 0)
        protocol = int(event.get("protocol") or 0)
        features = event.get("features", {})
        findings: list[SignatureFinding] = []

        suspicious_port = SUSPICIOUS_PORTS.get(dst_port)
        if suspicious_port:
            findings.append(
                SignatureFinding(
                    rule_id="SIG-SUSPICIOUS-PORT",
                    name="Suspicious destination port",
                    severity="medium",
                    description=f"Traffic to port {dst_port} ({suspicious_port}).",
                )
            )

        findings.extend(self._port_scan_rules(now, src_ip, dst_ip, dst_port))
        findings.extend(self._syn_rules(now, src_ip, dst_ip, protocol, features))
        findings.extend(self._rate_rules(protocol, features))

        return findings

    def _port_scan_rules(self, now: float, src_ip: str, dst_ip: str, dst_port: int) -> list[SignatureFinding]:
        if not src_ip or not dst_ip or not dst_port:
            return []

        bucket = self._ports_by_src[src_ip]
        bucket.append((now, dst_ip, dst_port))
        self._trim_bucket(bucket, now)
        unique_pairs = {(target, port) for _, target, port in bucket}
        unique_ports = {port for _, _, port in bucket}

        if len(unique_pairs) >= 20 or len(unique_ports) >= 15:
            return [
                SignatureFinding(
                    rule_id="SIG-PORT-SCAN",
                    name="Horizontal or vertical port scan",
                    severity="high",
                    description=f"{src_ip} touched {len(unique_pairs)} destination/port pairs in {self.window_seconds}s.",
                )
            ]
        return []

    def _syn_rules(
        self,
        now: float,
        src_ip: str,
        dst_ip: str,
        protocol: int,
        features: dict[str, Any],
    ) -> list[SignatureFinding]:
        if protocol != 6:
            return []

        syn_count = int(features.get("syn_flag_count", 0))
        ack_count = int(features.get("ack_flag_count", 0))
        flow_packets_per_s = float(features.get("flow_packets_per_s", 0.0))

        findings: list[SignatureFinding] = []
        if syn_count >= 5 and ack_count == 0:
            findings.append(
                SignatureFinding(
                    rule_id="SIG-HALF-OPEN-SYN",
                    name="Half-open SYN pattern",
                    severity="high",
                    description="Flow contains repeated SYN packets without ACK completion.",
                )
            )

        if syn_count:
            bucket = self._syn_by_src_dst[(src_ip, dst_ip)]
            for _ in range(syn_count):
                bucket.append(now)
            self._trim_time_bucket(bucket, now)
            if len(bucket) >= 100 or (syn_count >= 20 and flow_packets_per_s >= 50):
                findings.append(
                    SignatureFinding(
                        rule_id="SIG-SYN-FLOOD",
                        name="SYN flood pattern",
                        severity="critical",
                        description=f"{len(bucket)} SYN packets from {src_ip} to {dst_ip} in {self.window_seconds}s.",
                    )
                )

        return findings

    def _rate_rules(self, protocol: int, features: dict[str, Any]) -> list[SignatureFinding]:
        packets_per_s = float(features.get("flow_packets_per_s", 0.0))
        bytes_per_s = float(features.get("flow_bytes_per_s", 0.0))
        packet_mean = float(features.get("packet_len_mean", 0.0))
        dst_port = int(features.get("dst_port", 0))
        findings: list[SignatureFinding] = []

        if protocol == 1 and packets_per_s >= 100:
            findings.append(
                SignatureFinding(
                    rule_id="SIG-ICMP-FLOOD",
                    name="ICMP flood pattern",
                    severity="high",
                    description=f"ICMP flow rate is {packets_per_s:.1f} packets/s.",
                )
            )

        if dst_port == 53 and packet_mean >= 220 and bytes_per_s >= 5000:
            findings.append(
                SignatureFinding(
                    rule_id="SIG-DNS-TUNNELING",
                    name="Possible DNS tunneling",
                    severity="medium",
                    description="DNS traffic has unusually large packets and sustained byte rate.",
                )
            )

        return findings

    def _trim_bucket(self, bucket: deque[tuple[float, str, int]], now: float) -> None:
        while bucket and now - bucket[0][0] > self.window_seconds:
            bucket.popleft()

    def _trim_time_bucket(self, bucket: deque[float], now: float) -> None:
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
