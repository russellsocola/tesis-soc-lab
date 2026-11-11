BEGIN;

CREATE TABLE IF NOT EXISTS cluster_results (
    result_id UUID PRIMARY KEY,
    trace_id UUID NOT NULL,
    ioc_id UUID NOT NULL REFERENCES iocs(ioc_id) ON DELETE CASCADE,
    model_version TEXT NOT NULL REFERENCES ml_models(model_version),
    cluster_id INTEGER NOT NULL CHECK (cluster_id >= 0),
    distance_to_centroid NUMERIC(16,8) NOT NULL CHECK (distance_to_centroid >= 0),
    anomaly_signal NUMERIC(9,8) NOT NULL CHECK (anomaly_signal >= 0 AND anomaly_signal <= 1),
    feature_schema_version TEXT NOT NULL,
    feature_vector JSONB NOT NULL,
    inference_latency_ms NUMERIC(12,4) NOT NULL CHECK (inference_latency_ms >= 0),
    result_payload JSONB NOT NULL,
    clustered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_cluster_result UNIQUE (ioc_id, trace_id, model_version)
);

CREATE INDEX IF NOT EXISTS idx_cluster_results_trace ON cluster_results(trace_id);
CREATE INDEX IF NOT EXISTS idx_cluster_results_ioc_time ON cluster_results(ioc_id, clustered_at DESC);
CREATE INDEX IF NOT EXISTS idx_cluster_results_model_time ON cluster_results(model_version, clustered_at DESC);
CREATE INDEX IF NOT EXISTS idx_cluster_results_signal ON cluster_results(anomaly_signal DESC);

CREATE OR REPLACE VIEW v_cluster_latest AS
SELECT DISTINCT ON (r.ioc_id)
    r.ioc_id,
    i.ioc_type,
    i.normalized_value,
    r.trace_id,
    r.model_version,
    r.cluster_id,
    r.distance_to_centroid,
    r.anomaly_signal,
    r.inference_latency_ms,
    r.clustered_at
FROM cluster_results r
JOIN iocs i ON i.ioc_id = r.ioc_id
ORDER BY r.ioc_id, r.clustered_at DESC;

COMMIT;
