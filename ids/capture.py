from __future__ import annotations

import argparse
import json
import signal
import time
from typing import Any

from kafka import KafkaProducer
from scapy.all import conf, get_if_list, sniff

from ids.config import load_settings
from ids.features import FlowTable


def json_serializer(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def build_producer(bootstrap_servers: str) -> KafkaProducer:
    return KafkaProducer(
        bootstrap_servers=bootstrap_servers.split(","),
        value_serializer=json_serializer,
        linger_ms=50,
        acks="all",
    )


def run_capture(iface: str | None, bpf_filter: str | None) -> None:
    settings = load_settings()
    producer = build_producer(settings.kafka_bootstrap_servers)
    flows = FlowTable(
        idle_timeout=settings.flow_idle_timeout_seconds,
        max_age=settings.flow_max_age_seconds,
    )
    running = True

    def stop_handler(signum: int, frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    def publish(event: dict[str, Any]) -> None:
        producer.send(settings.flow_topic, event)
        print(
            f"flow src={event['src_ip']}:{event['src_port']} "
            f"dst={event['dst_ip']}:{event['dst_port']} packets={event['packet_count']}"
        )

    def on_packet(packet: Any) -> None:
        for event in flows.add_packet(packet, timestamp=time.time()):
            publish(event)

    print(f"capturing iface={iface or conf.iface} topic={settings.flow_topic}")
    while running:
        sniff(
            iface=iface,
            filter=bpf_filter,
            prn=on_packet,
            store=False,
            timeout=2,
        )
        for event in flows.flush_expired():
            publish(event)
        producer.flush()

    for event in flows.flush_all():
        publish(event)
    producer.flush()
    producer.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Capture live traffic with Scapy and publish flow events to Kafka.")
    parser.add_argument("--iface", default=None, help="Network interface name.")
    parser.add_argument("--filter", default=None, help="Optional BPF capture filter.")
    parser.add_argument("--list-interfaces", action="store_true", help="List Scapy interfaces and exit.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.list_interfaces:
        for iface in get_if_list():
            print(iface)
        return
    run_capture(iface=args.iface, bpf_filter=args.filter)


if __name__ == "__main__":
    main()
