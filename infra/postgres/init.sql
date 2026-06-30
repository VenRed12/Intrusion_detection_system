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
