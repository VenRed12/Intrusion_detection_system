from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg.types.json import Jsonb


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ids_alerts (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_time TIMESTAMPTZ NOT NULL,
    flow_id TEXT NOT NULL,
    src_ip INET,
    dst_ip INET,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    severity TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    rule_id TEXT,
    signature_name TEXT,
    anomaly_score DOUBLE PRECISION,
    message TEXT NOT NULL,
    event JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ids_alerts_event_time ON ids_alerts (event_time DESC);
CREATE INDEX IF NOT EXISTS idx_ids_alerts_severity ON ids_alerts (severity);
CREATE INDEX IF NOT EXISTS idx_ids_alerts_src_ip ON ids_alerts (src_ip);
"""


class AlertStore:
    def __init__(self, database_url: str) -> None:
        self.database_url = database_url

    @contextmanager
    def connect(self) -> Iterator[psycopg.Connection[Any]]:
        with psycopg.connect(self.database_url) as conn:
            yield conn

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.execute(SCHEMA_SQL)
            conn.commit()

    def insert_alert(self, alert: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO ids_alerts (
                    event_time, flow_id, src_ip, dst_ip, src_port, dst_port, protocol,
                    severity, alert_type, rule_id, signature_name, anomaly_score, message, event
                )
                VALUES (
                    to_timestamp(%(event_timestamp)s), %(flow_id)s, %(src_ip)s, %(dst_ip)s,
                    %(src_port)s, %(dst_port)s, %(protocol)s, %(severity)s, %(alert_type)s,
                    %(rule_id)s, %(signature_name)s, %(anomaly_score)s, %(message)s, %(event)s
                )
                """,
                {
                    "event_timestamp": alert["event_timestamp"],
                    "flow_id": alert["flow_id"],
                    "src_ip": alert.get("src_ip"),
                    "dst_ip": alert.get("dst_ip"),
                    "src_port": alert.get("src_port"),
                    "dst_port": alert.get("dst_port"),
                    "protocol": str(alert.get("protocol_name") or alert.get("protocol")),
                    "severity": alert["severity"],
                    "alert_type": alert["alert_type"],
                    "rule_id": alert.get("rule_id"),
                    "signature_name": alert.get("signature_name"),
                    "anomaly_score": alert.get("anomaly_score"),
                    "message": alert["message"],
                    "event": Jsonb(alert["event"]),
                },
            )
            conn.commit()
