BEGIN;

CREATE TABLE IF NOT EXISTS soc_events (
    event_pk BIGSERIAL PRIMARY KEY,
    trace_id UUID NOT NULL UNIQUE,
    wazuh_event_id TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'wazuh',
    observed_at TIMESTAMPTZ,
    agent_id TEXT,
    agent_name TEXT,
    rule_id TEXT,
    rule_level INTEGER,
    rule_description TEXT,
    full_log TEXT,
    raw_event JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_events_observed_at ON soc_events(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_soc_events_rule_id ON soc_events(rule_id);

CREATE TABLE IF NOT EXISTS iocs (
    ioc_id UUID PRIMARY KEY,
    fingerprint CHAR(64) NOT NULL UNIQUE,
    ioc_type TEXT NOT NULL CHECK (ioc_type IN ('ipv4', 'ipv6', 'domain', 'url')),
    original_value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'telemetry',
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    confidence NUMERIC(5,4),
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'WATCH', 'EXPIRED', 'REVOKED', 'WHITELISTED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_ioc_type_value UNIQUE (ioc_type, normalized_value)
);

CREATE INDEX IF NOT EXISTS idx_iocs_status_valid_until ON iocs(status, valid_until);
CREATE INDEX IF NOT EXISTS idx_iocs_last_seen ON iocs(last_seen DESC);

CREATE TABLE IF NOT EXISTS ioc_observations (
    observation_id UUID PRIMARY KEY,
    ioc_id UUID NOT NULL REFERENCES iocs(ioc_id) ON DELETE CASCADE,
    event_pk BIGINT NOT NULL REFERENCES soc_events(event_pk) ON DELETE CASCADE,
    trace_id UUID NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    extraction_method TEXT NOT NULL,
    context JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_ioc_observation UNIQUE (ioc_id, trace_id)
);

CREATE INDEX IF NOT EXISTS idx_ioc_observations_ioc_time ON ioc_observations(ioc_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_ioc_observations_trace ON ioc_observations(trace_id);

CREATE OR REPLACE VIEW v_ioc_summary AS
SELECT
    i.ioc_id,
    i.ioc_type,
    i.normalized_value,
    i.status,
    i.first_seen,
    i.last_seen,
    i.valid_until,
    i.confidence,
    COUNT(o.observation_id)::BIGINT AS observation_count
FROM iocs i
LEFT JOIN ioc_observations o ON o.ioc_id = i.ioc_id
GROUP BY i.ioc_id;

COMMIT;
