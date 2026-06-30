from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from statistics import mean
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP


FEATURE_COLUMNS = [
    "dst_port",
    "protocol",
    "flow_duration_ms",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_len_fwd_packets",
    "total_len_bwd_packets",
    "fwd_packet_len_max",
    "fwd_packet_len_mean",
    "bwd_packet_len_max",
    "bwd_packet_len_mean",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "syn_flag_count",
    "ack_flag_count",
    "fin_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "urg_flag_count",
    "packet_len_mean",
    "average_packet_size",
    "init_win_bytes_fwd",
    "init_win_bytes_bwd",
    "active_mean_ms",
    "idle_mean_ms",
]


CIC_COLUMN_ALIASES = {
    "Destination Port": "dst_port",
    "Protocol": "protocol",
    "Flow Duration": "flow_duration_ms",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Total Length of Fwd Packets": "total_len_fwd_packets",
    "Total Length of Bwd Packets": "total_len_bwd_packets",
    "Fwd Packet Length Max": "fwd_packet_len_max",
    "Fwd Packet Length Mean": "fwd_packet_len_mean",
    "Bwd Packet Length Max": "bwd_packet_len_max",
    "Bwd Packet Length Mean": "bwd_packet_len_mean",
    "Flow Bytes/s": "flow_bytes_per_s",
    "Flow Packets/s": "flow_packets_per_s",
    "SYN Flag Count": "syn_flag_count",
    "ACK Flag Count": "ack_flag_count",
    "FIN Flag Count": "fin_flag_count",
    "RST Flag Count": "rst_flag_count",
    "PSH Flag Count": "psh_flag_count",
    "URG Flag Count": "urg_flag_count",
    "Packet Length Mean": "packet_len_mean",
    "Average Packet Size": "average_packet_size",
    "Init_Win_bytes_forward": "init_win_bytes_fwd",
    "Init_Win_bytes_backward": "init_win_bytes_bwd",
    "Active Mean": "active_mean_ms",
    "Idle Mean": "idle_mean_ms",
}


PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


@dataclass(frozen=True)
class FlowKey:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int

    def reverse(self) -> "FlowKey":
        return FlowKey(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol,
        )

    def stable_id(self) -> str:
        parts = [self.src_ip, self.dst_ip, str(self.src_port), str(self.dst_port), str(self.protocol)]
        return "|".join(parts)


@dataclass
class FlowAccumulator:
    key: FlowKey
    first_seen: float
    last_seen: float
    fwd_lengths: list[int] = field(default_factory=list)
    bwd_lengths: list[int] = field(default_factory=list)
    packet_lengths: list[int] = field(default_factory=list)
    tcp_flags: dict[str, int] = field(default_factory=lambda: {"S": 0, "A": 0, "F": 0, "R": 0, "P": 0, "U": 0})
    init_win_bytes_fwd: int = 0
    init_win_bytes_bwd: int = 0
    packet_times: list[float] = field(default_factory=list)

    def add_packet(self, packet: Any, timestamp: float, reverse: bool = False) -> None:
        length = int(len(packet))
        self.packet_lengths.append(length)
        self.packet_times.append(timestamp)
        self.last_seen = max(self.last_seen, timestamp)

        if reverse:
            self.bwd_lengths.append(length)
        else:
            self.fwd_lengths.append(length)

        if TCP in packet:
            tcp = packet[TCP]
            flags = str(tcp.flags)
            for flag in self.tcp_flags:
                if flag in flags:
                    self.tcp_flags[flag] += 1
            if reverse and not self.init_win_bytes_bwd:
                self.init_win_bytes_bwd = int(getattr(tcp, "window", 0))
            if not reverse and not self.init_win_bytes_fwd:
                self.init_win_bytes_fwd = int(getattr(tcp, "window", 0))

    def expired(self, now: float, idle_timeout: float, max_age: float) -> bool:
        return (now - self.last_seen) >= idle_timeout or (now - self.first_seen) >= max_age

    def to_event(self) -> dict[str, Any]:
        duration_seconds = max(self.last_seen - self.first_seen, 0.001)
        duration_ms = duration_seconds * 1000.0
        packet_count = len(self.packet_lengths)
        byte_count = sum(self.packet_lengths)
        idle_gaps_ms = [
            (current - previous) * 1000.0
            for previous, current in zip(self.packet_times, self.packet_times[1:])
            if current >= previous
        ]

        features = {
            "dst_port": self.key.dst_port,
            "protocol": self.key.protocol,
            "flow_duration_ms": duration_ms,
            "total_fwd_packets": len(self.fwd_lengths),
            "total_bwd_packets": len(self.bwd_lengths),
            "total_len_fwd_packets": sum(self.fwd_lengths),
            "total_len_bwd_packets": sum(self.bwd_lengths),
            "fwd_packet_len_max": max(self.fwd_lengths or [0]),
            "fwd_packet_len_mean": mean_or_zero(self.fwd_lengths),
            "bwd_packet_len_max": max(self.bwd_lengths or [0]),
            "bwd_packet_len_mean": mean_or_zero(self.bwd_lengths),
            "flow_bytes_per_s": byte_count / duration_seconds,
            "flow_packets_per_s": packet_count / duration_seconds,
            "syn_flag_count": self.tcp_flags["S"],
            "ack_flag_count": self.tcp_flags["A"],
            "fin_flag_count": self.tcp_flags["F"],
            "rst_flag_count": self.tcp_flags["R"],
            "psh_flag_count": self.tcp_flags["P"],
            "urg_flag_count": self.tcp_flags["U"],
            "packet_len_mean": mean_or_zero(self.packet_lengths),
            "average_packet_size": byte_count / packet_count if packet_count else 0.0,
            "init_win_bytes_fwd": self.init_win_bytes_fwd,
            "init_win_bytes_bwd": self.init_win_bytes_bwd,
            "active_mean_ms": duration_ms,
            "idle_mean_ms": mean_or_zero(idle_gaps_ms),
        }
        features = {key: sanitize_number(features.get(key, 0.0)) for key in FEATURE_COLUMNS}

        return {
            "schema_version": 1,
            "flow_id": self.key.stable_id(),
            "timestamp": self.last_seen,
            "src_ip": self.key.src_ip,
            "dst_ip": self.key.dst_ip,
            "src_port": self.key.src_port,
            "dst_port": self.key.dst_port,
            "protocol": self.key.protocol,
            "protocol_name": PROTOCOL_NAMES.get(self.key.protocol, str(self.key.protocol)),
            "packet_count": packet_count,
            "byte_count": byte_count,
            "features": features,
        }


def mean_or_zero(values: list[float] | list[int]) -> float:
    return float(mean(values)) if values else 0.0


def sanitize_number(value: Any) -> float:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(numeric) or math.isinf(numeric):
        return 0.0
    return numeric


def packet_to_flow_key(packet: Any) -> FlowKey | None:
    if IP not in packet:
        return None

    ip = packet[IP]
    protocol = int(ip.proto)
    src_port = 0
    dst_port = 0

    if TCP in packet:
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
    elif UDP in packet:
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
    elif ICMP in packet:
        src_port = int(getattr(packet[ICMP], "type", 0))
        dst_port = int(getattr(packet[ICMP], "code", 0))

    return FlowKey(str(ip.src), str(ip.dst), src_port, dst_port, protocol)


class FlowTable:
    def __init__(self, idle_timeout: float, max_age: float) -> None:
        self.idle_timeout = idle_timeout
        self.max_age = max_age
        self._flows: dict[FlowKey, FlowAccumulator] = {}

    def add_packet(self, packet: Any, timestamp: float | None = None) -> list[dict[str, Any]]:
        timestamp = timestamp or time.time()
        key = packet_to_flow_key(packet)
        if key is None:
            return []

        reverse_key = key.reverse()
        if key in self._flows:
            self._flows[key].add_packet(packet, timestamp, reverse=False)
        elif reverse_key in self._flows:
            self._flows[reverse_key].add_packet(packet, timestamp, reverse=True)
        else:
            flow = FlowAccumulator(key=key, first_seen=timestamp, last_seen=timestamp)
            flow.add_packet(packet, timestamp, reverse=False)
            self._flows[key] = flow

        return self.flush_expired(now=timestamp)

    def flush_expired(self, now: float | None = None) -> list[dict[str, Any]]:
        now = now or time.time()
        expired_keys = [
            key for key, flow in self._flows.items() if flow.expired(now, self.idle_timeout, self.max_age)
        ]
        return [self._flows.pop(key).to_event() for key in expired_keys]

    def flush_all(self) -> list[dict[str, Any]]:
        events = [flow.to_event() for flow in self._flows.values()]
        self._flows.clear()
        return events
