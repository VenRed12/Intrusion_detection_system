from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ids.features import CIC_COLUMN_ALIASES, FEATURE_COLUMNS


def load_cic_csvs(data_dir: Path, sample_limit: int | None = None) -> pd.DataFrame:
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    frames = []
    for csv_file in csv_files:
        frame = pd.read_csv(csv_file, low_memory=False)
        frame.columns = [str(column).strip() for column in frame.columns]
        frames.append(frame)

    data = pd.concat(frames, ignore_index=True)
    if sample_limit and len(data) > sample_limit:
        data = data.sample(sample_limit, random_state=42)
    return data


def normalize_cic_frame(data: pd.DataFrame, benign_only: bool = True) -> pd.DataFrame:
    data = data.rename(columns={source.strip(): target for source, target in CIC_COLUMN_ALIASES.items()})

    if benign_only and "Label" in data.columns:
        label = data["Label"].astype(str).str.upper().str.strip()
        data = data[label == "BENIGN"]
        if data.empty:
            raise ValueError("No BENIGN rows found after filtering CIC-IDS2017 labels.")

    normalized = pd.DataFrame(index=data.index)
    for column in FEATURE_COLUMNS:
        normalized[column] = pd.to_numeric(data[column], errors="coerce") if column in data else 0.0

    # CIC-IDS2017 stores these timing fields in microseconds; live Scapy flows use milliseconds.
    for timing_column in ("flow_duration_ms", "active_mean_ms", "idle_mean_ms"):
        if timing_column in data:
            normalized[timing_column] = normalized[timing_column] / 1000.0

    normalized = normalized.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return normalized.astype(float)


def train_model(
    data_dir: Path,
    model_out: Path,
    contamination: float,
    sample_limit: int | None,
    benign_only: bool,
) -> None:
    raw = load_cic_csvs(data_dir, sample_limit=sample_limit)
    training = normalize_cic_frame(raw, benign_only=benign_only)

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(
                    n_estimators=200,
                    contamination=contamination,
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(training)
    scores = pipeline.score_samples(training)
    score_threshold = float(np.quantile(scores, contamination))

    model_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "pipeline": pipeline,
            "feature_columns": FEATURE_COLUMNS,
            "score_threshold": score_threshold,
            "training_rows": int(len(training)),
            "contamination": contamination,
        },
        model_out,
    )

    print(f"trained_rows={len(training)}")
    print(f"features={len(FEATURE_COLUMNS)}")
    print(f"score_threshold={score_threshold:.6f}")
    print(f"model_out={model_out}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train the IDS anomaly model on CIC-IDS2017 CSV files.")
    parser.add_argument("--data-dir", type=Path, required=True, help="Directory containing CIC-IDS2017 CSV files.")
    parser.add_argument("--model-out", type=Path, default=Path("models/isolation_forest.joblib"))
    parser.add_argument("--contamination", type=float, default=0.02, help="Expected anomaly rate.")
    parser.add_argument("--sample-limit", type=int, default=None, help="Optional maximum number of rows to train on.")
    parser.add_argument("--include-attacks", action="store_true", help="Train on all rows instead of only BENIGN rows.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    train_model(
        data_dir=args.data_dir,
        model_out=args.model_out,
        contamination=args.contamination,
        sample_limit=args.sample_limit,
        benign_only=not args.include_attacks,
    )


if __name__ == "__main__":
    main()
