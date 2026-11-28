-- MVP 0.10.2 - SES delivery events + SLI/SLO laboratory instrumentation
-- Additive and idempotent. Thresholds are engineering gates, not CECOCI institutional SLOs.

ALTER TABLE notification_requests
    ADD COLUMN IF NOT EXISTS delivery_status TEXT NOT NULL DEFAULT 'NOT_OBSERVED',
    ADD COLUMN IF NOT EXISTS last_provider_event TEXT,
    ADD COLUMN IF NOT EXISTS last_provider_event_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS bounced_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS complained_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS delivery_latency_ms DOUBLE PRECISION;

CREATE TABLE IF NOT EXISTS notification_delivery_events (
    event_id UUID PRIMARY KEY,
    notification_id UUID REFERENCES notification_requests(notification_id) ON DELETE SET NULL,
    trace_id TEXT,
    provider_message_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    recipient_address TEXT,
    event_hash TEXT NOT NULL UNIQUE,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_notification_delivery_message
    ON notification_delivery_events(provider_message_id, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_notification_delivery_notification
    ON notification_delivery_events(notification_id, event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_notification_delivery_type_time
    ON notification_delivery_events(event_type, event_timestamp DESC);

CREATE TABLE IF NOT EXISTS notification_slo_policies (
    slo_version TEXT PRIMARY KEY,
    provider_acceptance_min_pct DOUBLE PRECISION NOT NULL,
    delivery_observed_min_pct DOUBLE PRECISION NOT NULL,
    dispatch_p95_max_ms DOUBLE PRECISION NOT NULL,
    delivery_p95_max_ms DOUBLE PRECISION NOT NULL,
    bounce_max_pct DOUBLE PRECISION NOT NULL,
    complaint_max_pct DOUBLE PRECISION NOT NULL,
    scope TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    notes TEXT
);

INSERT INTO notification_slo_policies
    (slo_version, provider_acceptance_min_pct, delivery_observed_min_pct,
     dispatch_p95_max_ms, delivery_p95_max_ms, bounce_max_pct, complaint_max_pct,
     scope, notes)
VALUES
    ('notify-slo-0.1.0-lab', 95.0, 95.0, 1000.0, 30000.0, 5.0, 0.0,
     'LAB_ENGINEERING_PROVISIONAL',
     'Provisional laboratory engineering gates. NOT_FOR_CECOCI_OPERATIONAL_SLO_CLAIMS.')
ON CONFLICT (slo_version) DO NOTHING;

-- On upgrades, retain the view installed by 010 when 009 is replayed.
DO $migration$
BEGIN
IF to_regclass('v_notification_delivery_metrics') IS NULL THEN
CREATE VIEW v_notification_delivery_metrics AS
SELECT
    COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED') AS provider_accepted,
    COUNT(*) FILTER (WHERE delivery_status = 'DELIVERED') AS delivered,
    COUNT(*) FILTER (WHERE delivery_status = 'BOUNCED') AS bounced,
    COUNT(*) FILTER (WHERE delivery_status = 'COMPLAINT') AS complained,
    COUNT(*) FILTER (WHERE delivery_status = 'DELAYED') AS delayed,
    CASE
        WHEN COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED') = 0 THEN NULL
        ELSE ROUND(
            100.0 * COUNT(*) FILTER (WHERE delivery_status = 'DELIVERED') /
            COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED'), 3
        )
    END AS delivery_observed_rate_pct,
    CASE
        WHEN COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED') = 0 THEN NULL
        ELSE ROUND(
            100.0 * COUNT(*) FILTER (WHERE delivery_status = 'BOUNCED') /
            COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED'), 3
        )
    END AS bounce_observed_rate_pct,
    CASE
        WHEN COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED') = 0 THEN NULL
        ELSE ROUND(
            100.0 * COUNT(*) FILTER (WHERE delivery_status = 'COMPLAINT') /
            COUNT(*) FILTER (WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED'), 3
        )
    END AS complaint_observed_rate_pct,
    ROUND((AVG(delivery_latency_ms) FILTER (WHERE delivery_status = 'DELIVERED'))::numeric, 3)
        AS delivery_avg_ms
FROM notification_requests;
END IF;
END;
$migration$;
