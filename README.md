# Signature and ML Network IDS

This project is a signature-based Network Intrusion Detection System (IDS) with an ML anomaly detector trained on CIC-IDS2017-style flow features.

Pipeline:

1. Scapy captures live packets and aggregates them into bidirectional flow records.
2. Flow records are streamed to Kafka.
3. The detector consumes Kafka flows, runs signature checks and an Isolation Forest anomaly model.
4. Alerts are written to PostgreSQL and published to a Kafka alerts topic.
5. Grafana visualizes alerts from PostgreSQL.

## Quick Start

### 1. Install Python dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Scapy live capture usually requires an elevated shell and Npcap on Windows.

### 2. Start infrastructure

```powershell
docker compose up -d
```

This starts Kafka, PostgreSQL, and Grafana.

Grafana: http://localhost:3000

Default login: `admin` / `admin`

### 3. Train on CIC-IDS2017

Place the CIC-IDS2017 CSV files under:

```text
data/cicids2017/
```

Then train:

```powershell
python -m ids.train --data-dir data/cicids2017 --model-out models/isolation_forest.joblib
```

The trainer reads all CSV files, normalizes CIC column names, trains on BENIGN flows by default, and stores a preprocessing pipeline plus feature metadata.

### 4. Run the detector

```powershell
python -m ids.detector
```

### 5. Capture live traffic

List interfaces:

```powershell
python -m ids.capture --list-interfaces
```

Capture from an interface:

```powershell
python -m ids.capture --iface "Wi-Fi"
```

The capture service emits finalized flow records to Kafka topic `ids.flows`.

## Environment

Copy `.env.example` to `.env` and adjust as needed.

Important variables:

- `IDS_KAFKA_BOOTSTRAP_SERVERS`: Kafka broker list.
- `IDS_FLOW_TOPIC`: flow topic produced by Scapy capture.
- `IDS_ALERT_TOPIC`: alert topic produced by detector.
- `IDS_DATABASE_URL`: PostgreSQL connection string.
- `IDS_MODEL_PATH`: trained model path.
- `IDS_FLOW_IDLE_TIMEOUT_SECONDS`: idle time before a flow is finalized.
- `IDS_FLOW_MAX_AGE_SECONDS`: hard max age before a flow is finalized.

## Notes on CIC-IDS2017

CIC-IDS2017 is published as flow CSV files, not packet captures. The live capture component therefore aggregates packets into flow-level features compatible with the model. Some CIC columns are not available from raw packet headers alone, so the trainer and live extractor use a stable subset and fill unavailable values with zeros.

## Project Layout

```text
ids/
  capture.py       Scapy packet capture and Kafka flow producer
  detector.py      Kafka consumer, signature engine, ML scoring, alert writer
  features.py      CIC-compatible flow feature definitions and extraction
  model.py         Model loading and scoring
  signatures.py    Stateful signature rules
  storage.py       PostgreSQL schema and alert inserts
  train.py         CIC-IDS2017 training CLI
grafana/
  provisioning/    Datasources and dashboard provisioning
infra/postgres/    Database bootstrap schema
models/            Trained model output directory
```

## Security and Operations

- Run packet capture only on networks you own or are authorized to monitor.
- Keep Kafka and PostgreSQL credentials out of source control for real deployments.
- Tune `--contamination` during training to match the expected anomaly rate in your environment.
- Review high-cardinality alert labels before exporting metrics to production monitoring systems.
