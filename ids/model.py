from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from ids.features import FEATURE_COLUMNS, sanitize_number


class AnomalyModel:
    def __init__(self, model_path: Path, score_threshold: float | None = None) -> None:
        self.model_path = model_path
        self.score_threshold = score_threshold
        self.pipeline: Any | None = None
        self.feature_columns = FEATURE_COLUMNS
        self.loaded = False

    def load(self) -> None:
        artifact = joblib.load(self.model_path)
        self.pipeline = artifact["pipeline"]
        self.feature_columns = artifact.get("feature_columns", FEATURE_COLUMNS)
        self.score_threshold = (
            self.score_threshold
            if self.score_threshold is not None
            else artifact.get("score_threshold")
        )
        self.loaded = True

    def score(self, event: dict[str, Any]) -> dict[str, Any]:
        if not self.loaded:
            raise RuntimeError("model is not loaded")

        features = event.get("features", {})
        row = {
            column: sanitize_number(features.get(column, 0.0))
            for column in self.feature_columns
        }
        frame = pd.DataFrame([row], columns=self.feature_columns)

        prediction = int(self.pipeline.predict(frame)[0])
        raw_score = float(self.pipeline.score_samples(frame)[0])
        threshold_hit = self.score_threshold is not None and raw_score < self.score_threshold
        anomalous = prediction == -1 or threshold_hit

        return {
            "anomalous": anomalous,
            "prediction": prediction,
            "score": raw_score,
            "threshold": self.score_threshold,
        }
