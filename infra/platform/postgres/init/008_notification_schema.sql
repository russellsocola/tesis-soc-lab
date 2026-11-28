-- MVP 0.10.0 - Notification Gateway foundation
-- Laboratory schema. Idempotent and additive to the existing SOC database.

CREATE TABLE IF NOT EXISTS notification_policies (
    policy_version TEXT PRIMARY KEY,
    channel TEXT NOT NULL DEFAULT 'EMAIL',
    provider TEXT NOT NULL DEFAULT 'LAB_SIMULATOR',
    minimum_priority TEXT NOT NULL DEFAULT 'HIGH',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    notes TEXT
);

CREATE TABLE IF NOT EXISTS notification_requests (
    notification_id UUID PRIMARY KEY,
    trace_id TEXT,
    priority_result_id TEXT,
    priority TEXT NOT NULL,
    priority_score DOUBLE PRECISION,
    channel TEXT NOT NULL,
    provider TEXT NOT NULL,
    recipient_alias TEXT NOT NULL,
    recipient_address TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    subject TEXT,
    status TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    provider_message_id TEXT,
    dispatch_latency_ms DOUBLE PRECISION,
    error_code TEXT,
    error_detail TEXT,
    dedupe_key TEXT NOT NULL UNIQUE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS notification_attempts (
    attempt_id UUID PRIMARY KEY,
    notification_id UUID NOT NULL REFERENCES notification_requests(notification_id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
    provider TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    status TEXT NOT NULL,
    provider_message_id TEXT,
    dispatch_latency_ms DOUBLE PRECISION,
    error_code TEXT,
    error_detail TEXT,
    UNIQUE(notification_id, attempt_number)
);

CREATE INDEX IF NOT EXISTS idx_notification_requests_trace
    ON notification_requests(trace_id);
CREATE INDEX IF NOT EXISTS idx_notification_requests_status_time
    ON notification_requests(status, requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_requests_priority_time
    ON notification_requests(priority, requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_attempts_notification
    ON notification_attempts(notification_id, attempt_number);

INSERT INTO notification_policies
    (policy_version, channel, provider, minimum_priority, enabled, notes)
VALUES
    ('notify-0.1.0-lab', 'EMAIL', 'CONFIGURABLE', 'HIGH', TRUE,
     'Laboratory engineering policy. NOT_FOR_OPERATIONAL_POLICY_CLAIMS.')
ON CONFLICT (policy_version) DO NOTHING;

CREATE OR REPLACE VIEW v_notification_metrics AS
SELECT
    COUNT(*) FILTER (WHERE status NOT LIKE 'SUPPRESSED%') AS attempted,
    COUNT(*) FILTER (WHERE status = 'PROVIDER_ACCEPTED') AS provider_accepted,
    COUNT(*) FILTER (WHERE status = 'FAILED_CONTROLLED') AS failed_controlled,
    COUNT(*) FILTER (WHERE status LIKE 'SUPPRESSED%') AS suppressed,
    CASE
        WHEN COUNT(*) FILTER (WHERE status NOT LIKE 'SUPPRESSED%') = 0 THEN NULL
        ELSE ROUND(
            100.0 * COUNT(*) FILTER (WHERE status = 'PROVIDER_ACCEPTED') /
            COUNT(*) FILTER (WHERE status NOT LIKE 'SUPPRESSED%'),
            3
        )
    END AS provider_acceptance_rate_pct,
    ROUND((AVG(dispatch_latency_ms) FILTER (WHERE status = 'PROVIDER_ACCEPTED'))::numeric, 3)
        AS accepted_dispatch_avg_ms
FROM notification_requests;
