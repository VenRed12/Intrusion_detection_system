from __future__ import annotations

import json
import logging
import time
from typing import Any

from kafka import KafkaConsumer, KafkaProducer

from ids.config import load_settings
from ids.model import AnomalyModel
from ids.signatures import SignatureEngine, SignatureFinding
from ids.storage import AlertStore


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOGGER = logging.getLogger("ids.detector")


SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def decode_json(value: bytes) -> dict[str, Any]:
    return json.loads(value.decode("utf-8"))


def encode_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def build_alert(
    event: dict[str, Any],
    alert_type: str,
    severity: str,
    message: str,
    finding: SignatureFinding | None = None,
    anomaly_score: float | None = None,
) -> dict[str, Any]:
    return {
        "created_at": time.time(),
        "event_timestamp": float(event.get("timestamp") or time.time()),
        "flow_id": event.get("flow_id", ""),
        "src_ip": event.get("src_ip"),
        "dst_ip": event.get("dst_ip"),
        "src_port": event.get("src_port"),
        "dst_port": event.get("dst_port"),
        "protocol": event.get("protocol"),
        "protocol_name": event.get("protocol_name"),
        "severity": severity,
        "alert_type": alert_type,
        "rule_id": finding.rule_id if finding else None,
        "signature_name": finding.name if finding else None,
        "anomaly_score": anomaly_score,
        "message": message,
        "event": event,
    }


def publish_and_store(
    alert: dict[str, Any],
    producer: KafkaProducer,
    store: AlertStore,
    alert_topic: str,
) -> None:
    store.insert_alert(alert)
    producer.send(alert_topic, alert)
    LOGGER.warning(
        "alert severity=%s type=%s src=%s dst=%s message=%s",
        alert["severity"],
        alert["alert_type"],
        alert.get("src_ip"),
        alert.get("dst_ip"),
        alert["message"],
    )


def run_detector() -> None:
    settings = load_settings()
    store = AlertStore(settings.database_url)
    store.init_schema()

    signature_engine = SignatureEngine()
    anomaly_model = AnomalyModel(settings.model_path, score_threshold=settings.alert_score_threshold)
    if settings.model_path.exists():
        anomaly_model.load()
        LOGGER.info("loaded anomaly model from %s", settings.model_path)
    else:
        LOGGER.warning("model not found at %s; detector will run signature rules only", settings.model_path)

    consumer = KafkaConsumer(
        settings.flow_topic,
        bootstrap_servers=settings.kafka_bootstrap_servers.split(","),
        group_id=settings.consumer_group,
        value_deserializer=decode_json,
        auto_offset_reset="latest",
        enable_auto_commit=True,
    )
    producer = KafkaProducer(
        bootstrap_servers=settings.kafka_bootstrap_servers.split(","),
        value_serializer=encode_json,
        linger_ms=50,
        acks="all",
    )

    LOGGER.info("listening topic=%s group=%s", settings.flow_topic, settings.consumer_group)
    for message in consumer:
        event = message.value
        findings = signature_engine.evaluate(event)
        for finding in findings:
            publish_and_store(
                build_alert(
                    event=event,
                    alert_type="signature",
                    severity=finding.severity,
                    message=finding.description,
                    finding=finding,
                ),
                producer=producer,
                store=store,
                alert_topic=settings.alert_topic,
            )

        if anomaly_model.loaded:
            result = anomaly_model.score(event)
            if result["anomalous"]:
                severity = "high"
                if findings:
                    max_signature_severity = max(findings, key=lambda item: SEVERITY_RANK.get(item.severity, 0))
                    severity = "critical" if SEVERITY_RANK.get(max_signature_severity.severity, 0) >= 3 else "high"
                publish_and_store(
                    build_alert(
                        event=event,
                        alert_type="ml_anomaly",
                        severity=severity,
                        message=f"ML anomaly detected with score {result['score']:.6f}.",
                        anomaly_score=result["score"],
                    ),
                    producer=producer,
                    store=store,
                    alert_topic=settings.alert_topic,
                )
        producer.flush()


def main() -> None:
    run_detector()


if __name__ == "__main__":
    main()
