BEGIN;

CREATE TABLE IF NOT EXISTS ml_models (
    model_version TEXT PRIMARY KEY,
    model_name TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    feature_schema_version TEXT NOT NULL,
    training_mode TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    metadata JSONB NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ml_results (
    result_id UUID PRIMARY KEY,
    trace_id UUID NOT NULL,
    ioc_id UUID NOT NULL REFERENCES iocs(ioc_id) ON DELETE CASCADE,
    model_version TEXT NOT NULL REFERENCES ml_models(model_version),
    predicted_class TEXT NOT NULL CHECK (predicted_class IN ('benign', 'malicious')),
    malicious_probability NUMERIC(7,6) NOT NULL CHECK (malicious_probability >= 0 AND malicious_probability <= 1),
    feature_schema_version TEXT NOT NULL,
    feature_vector JSONB NOT NULL,
    inference_latency_ms NUMERIC(12,4) NOT NULL CHECK (inference_latency_ms >= 0),
    result_payload JSONB NOT NULL,
    scored_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_ml_result UNIQUE (ioc_id, trace_id, model_version)
);

CREATE INDEX IF NOT EXISTS idx_ml_results_trace ON ml_results(trace_id);
CREATE INDEX IF NOT EXISTS idx_ml_results_ioc_time ON ml_results(ioc_id, scored_at DESC);
CREATE INDEX IF NOT EXISTS idx_ml_results_model_time ON ml_results(model_version, scored_at DESC);

CREATE OR REPLACE VIEW v_ml_latest AS
SELECT DISTINCT ON (r.ioc_id)
    r.ioc_id,
    i.ioc_type,
    i.normalized_value,
    r.trace_id,
    r.model_version,
    r.predicted_class,
    r.malicious_probability,
    r.inference_latency_ms,
    r.scored_at
FROM ml_results r
JOIN iocs i ON i.ioc_id = r.ioc_id
ORDER BY r.ioc_id, r.scored_at DESC;

COMMIT;
