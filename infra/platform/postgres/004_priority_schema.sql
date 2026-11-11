BEGIN;

CREATE TABLE IF NOT EXISTS priority_policies (
    policy_version TEXT PRIMARY KEY,
    policy_name TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    definition JSONB NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS priority_results (
    result_id UUID PRIMARY KEY,
    trace_id UUID NOT NULL,
    ioc_id UUID NOT NULL REFERENCES iocs(ioc_id) ON DELETE CASCADE,
    policy_version TEXT NOT NULL REFERENCES priority_policies(policy_version),
    rf_result_id UUID NOT NULL REFERENCES ml_results(result_id) ON DELETE CASCADE,
    cluster_result_id UUID NOT NULL REFERENCES cluster_results(result_id) ON DELETE CASCADE,
    wazuh_rule_level INTEGER NOT NULL CHECK (wazuh_rule_level >= 0 AND wazuh_rule_level <= 16),
    rf_probability NUMERIC(9,8) NOT NULL CHECK (rf_probability >= 0 AND rf_probability <= 1),
    mbk_anomaly_signal NUMERIC(9,8) NOT NULL CHECK (mbk_anomaly_signal >= 0 AND mbk_anomaly_signal <= 1),
    freshness_signal NUMERIC(9,8) NOT NULL CHECK (freshness_signal >= 0 AND freshness_signal <= 1),
    frequency_signal NUMERIC(9,8) NOT NULL CHECK (frequency_signal >= 0 AND frequency_signal <= 1),
    priority_score NUMERIC(7,4) NOT NULL CHECK (priority_score >= 0 AND priority_score <= 100),
    priority_level TEXT NOT NULL CHECK (priority_level IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    component_scores JSONB NOT NULL,
    explanation JSONB NOT NULL,
    calculation_latency_ms NUMERIC(12,4) NOT NULL CHECK (calculation_latency_ms >= 0),
    result_payload JSONB NOT NULL,
    prioritized_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_priority_result UNIQUE (ioc_id, trace_id, policy_version)
);

CREATE INDEX IF NOT EXISTS idx_priority_results_trace ON priority_results(trace_id);
CREATE INDEX IF NOT EXISTS idx_priority_results_ioc_time ON priority_results(ioc_id, prioritized_at DESC);
CREATE INDEX IF NOT EXISTS idx_priority_results_level_score ON priority_results(priority_level, priority_score DESC);
CREATE INDEX IF NOT EXISTS idx_priority_results_policy_time ON priority_results(policy_version, prioritized_at DESC);

CREATE OR REPLACE VIEW v_priority_latest AS
SELECT DISTINCT ON (p.ioc_id)
    p.ioc_id,
    i.ioc_type,
    i.normalized_value,
    p.trace_id,
    p.priority_score,
    p.priority_level,
    p.policy_version,
    p.wazuh_rule_level,
    p.rf_probability,
    p.mbk_anomaly_signal,
    p.freshness_signal,
    p.frequency_signal,
    p.calculation_latency_ms,
    p.prioritized_at
FROM priority_results p
JOIN iocs i ON i.ioc_id=p.ioc_id
ORDER BY p.ioc_id, p.prioritized_at DESC;

COMMIT;
