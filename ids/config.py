from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


load_dotenv()


def _get_float(name: str, default: float | None = None) -> float | None:
    value = os.getenv(name)
    if value in (None, ""):
        return default
    return float(value)


@dataclass(frozen=True)
class Settings:
    kafka_bootstrap_servers: str = os.getenv("IDS_KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    flow_topic: str = os.getenv("IDS_FLOW_TOPIC", "ids.flows")
    alert_topic: str = os.getenv("IDS_ALERT_TOPIC", "ids.alerts")
    database_url: str = os.getenv(
        "IDS_DATABASE_URL",
        "postgresql://ids:ids_password@localhost:5432/ids",
    )
    model_path: Path = Path(os.getenv("IDS_MODEL_PATH", "models/isolation_forest.joblib"))
    consumer_group: str = os.getenv("IDS_CONSUMER_GROUP", "ids-detector")
    flow_idle_timeout_seconds: float = _get_float("IDS_FLOW_IDLE_TIMEOUT_SECONDS", 30.0) or 30.0
    flow_max_age_seconds: float = _get_float("IDS_FLOW_MAX_AGE_SECONDS", 300.0) or 300.0
    alert_score_threshold: float | None = _get_float("IDS_ALERT_SCORE_THRESHOLD")


def load_settings() -> Settings:
    return Settings()
