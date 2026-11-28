-- Facts remain immutable. The join reconciles either commit order.
BEGIN;

ALTER TABLE notification_requests
    ADD COLUMN IF NOT EXISTS acceptance_source TEXT,
    ADD COLUMN IF NOT EXISTS reconciled_event_id UUID REFERENCES notification_delivery_events(event_id),
    ADD COLUMN IF NOT EXISTS reconciled_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_notification_requests_ses_message
    ON notification_requests(provider_message_id)
    WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED';

-- Called in the same transaction as the immutable event insert.
CREATE OR REPLACE FUNCTION reconcile_notification_ses_event(
    fact_hash TEXT, tagged_notification_id UUID, tagged_trace_id UUID
) RETURNS UUID LANGUAGE plpgsql AS $reconcile$
DECLARE
    fact notification_delivery_events%ROWTYPE;
    matched_id UUID;
BEGIN
    SELECT * INTO STRICT fact FROM notification_delivery_events WHERE event_hash = fact_hash;
    SELECT n.notification_id INTO matched_id
    FROM notification_requests n
    WHERE n.provider = 'AWS_SES' AND n.status = 'PROVIDER_ACCEPTED'
      AND n.provider_message_id = fact.provider_message_id
    ORDER BY n.requested_at DESC, n.notification_id
    LIMIT 1;
    IF matched_id IS NOT NULL OR tagged_notification_id IS NULL
       OR fact.event_type NOT IN ('SEND', 'DELIVERY', 'BOUNCE', 'COMPLAINT', 'DELIVERY_DELAY') THEN
        RETURN matched_id;
    END IF;

    -- The trace tag corroborates the request identity. A trace can represent many requests.
    UPDATE notification_requests n
       SET status = 'PROVIDER_ACCEPTED', provider_message_id = fact.provider_message_id,
           completed_at = GREATEST(n.requested_at, fact.received_at), dispatch_latency_ms = NULL,
           acceptance_source = 'SES_EVENT_RECONCILIATION', reconciled_event_id = fact.event_id,
           reconciled_at = NOW(), error_code = NULL, error_detail = NULL
     WHERE n.notification_id = tagged_notification_id AND n.provider = 'AWS_SES'
       AND n.status IN ('DISPATCHING', 'OUTCOME_UNKNOWN')
       AND (n.provider_message_id IS NULL OR n.provider_message_id = fact.provider_message_id)
       AND (tagged_trace_id IS NULL OR lower(n.trace_id) = tagged_trace_id::text)
     RETURNING n.notification_id INTO matched_id;

    IF matched_id IS NOT NULL THEN
        UPDATE notification_attempts
           SET status = 'PROVIDER_ACCEPTED', provider_message_id = fact.provider_message_id,
               finished_at = COALESCE(finished_at, fact.received_at), dispatch_latency_ms = NULL
         WHERE notification_id = matched_id AND attempt_number = 1;
    END IF;
    RETURN matched_id;
END;
$reconcile$;

CREATE OR REPLACE VIEW v_notification_delivery_events AS
SELECT e.event_id, n.notification_id, n.trace_id, e.provider_message_id, e.event_type,
       e.event_timestamp, e.received_at, e.recipient_address, e.event_hash, e.payload_json
FROM notification_delivery_events e
LEFT JOIN notification_requests n
  ON n.provider_message_id = e.provider_message_id
 AND n.provider = 'AWS_SES' AND n.status = 'PROVIDER_ACCEPTED';

CREATE OR REPLACE VIEW v_notification_delivery_facts AS
SELECT n.notification_id, n.trace_id, n.priority, n.channel, n.provider, n.recipient_alias,
       n.status, n.requested_at, n.completed_at, n.dispatch_latency_ms, n.provider_message_id,
       n.error_code, f.sent_at, f.delivered_at, f.bounced_at, f.complained_at, f.delivery_delayed_at,
       latest.event_type AS last_provider_event, latest.event_timestamp AS last_provider_event_at,
       -- Display precedence only. Metrics use independent facts.
       CASE
           WHEN f.complained_at IS NOT NULL THEN 'COMPLAINT'
           WHEN f.bounced_at IS NOT NULL THEN 'BOUNCED'
           WHEN f.delivered_at IS NOT NULL THEN 'DELIVERED'
           WHEN f.rejected THEN 'REJECTED'
           WHEN f.rendering_failed THEN 'RENDERING_FAILURE'
           WHEN f.delivery_delayed_at IS NOT NULL THEN 'DELAYED'
           WHEN f.sent_at IS NOT NULL THEN 'SEND_OBSERVED'
           ELSE 'NOT_OBSERVED'
       END AS delivery_status,
       CASE WHEN f.delivered_at >= n.requested_at
            THEN (EXTRACT(EPOCH FROM (f.delivered_at - n.requested_at)) * 1000)::double precision
       END AS delivery_latency_ms,
       n.acceptance_source, n.reconciled_event_id, n.reconciled_at
FROM notification_requests n
LEFT JOIN LATERAL (
    SELECT MIN(e.event_timestamp) FILTER (WHERE e.event_type = 'SEND') AS sent_at,
           MIN(e.event_timestamp) FILTER (WHERE e.event_type = 'DELIVERY') AS delivered_at,
           MIN(e.event_timestamp) FILTER (WHERE e.event_type = 'BOUNCE') AS bounced_at,
           MIN(e.event_timestamp) FILTER (WHERE e.event_type = 'COMPLAINT') AS complained_at,
           MIN(e.event_timestamp) FILTER (WHERE e.event_type = 'DELIVERY_DELAY') AS delivery_delayed_at,
           BOOL_OR(e.event_type = 'REJECT') AS rejected,
           BOOL_OR(e.event_type = 'RENDERING_FAILURE') AS rendering_failed
    FROM notification_delivery_events e
    WHERE e.provider_message_id = n.provider_message_id
      AND n.provider = 'AWS_SES' AND n.status = 'PROVIDER_ACCEPTED'
) f ON TRUE
LEFT JOIN LATERAL (
    SELECT e.event_type, e.event_timestamp
    FROM notification_delivery_events e
    WHERE e.provider_message_id = n.provider_message_id
      AND n.provider = 'AWS_SES' AND n.status = 'PROVIDER_ACCEPTED'
    ORDER BY e.event_timestamp DESC, e.event_hash
    LIMIT 1
) latest ON TRUE;

-- Preserve the historical view and its dependents while marking unwindowed rates.
-- The CLI alone evaluates the provisional SLO using the matured cohort.
DO $migration$
BEGIN
    IF EXISTS (
        SELECT FROM pg_attribute
        WHERE attrelid = 'v_notification_delivery_metrics'::regclass
          AND attname = 'delivery_observed_rate_pct' AND NOT attisdropped
    ) THEN
        ALTER VIEW v_notification_delivery_metrics RENAME COLUMN delivery_observed_rate_pct TO raw_delivery_observed_rate_pct;
        ALTER VIEW v_notification_delivery_metrics RENAME COLUMN bounce_observed_rate_pct TO raw_bounce_observed_rate_pct;
        ALTER VIEW v_notification_delivery_metrics RENAME COLUMN complaint_observed_rate_pct TO raw_complaint_observed_rate_pct;
    END IF;
END;
$migration$;
CREATE OR REPLACE VIEW v_notification_delivery_metrics AS
WITH counts AS (
    SELECT COUNT(*) AS provider_accepted,
           COUNT(delivered_at) AS delivered,
           COUNT(bounced_at) AS bounced,
           COUNT(complained_at) AS complained,
           COUNT(delivery_delayed_at) AS delayed,
           COUNT(*) FILTER (WHERE COALESCE(delivered_at, bounced_at, complained_at) IS NOT NULL) AS observed,
           ROUND(AVG(delivery_latency_ms)::numeric, 3) AS delivery_avg_ms
    FROM v_notification_delivery_facts
    WHERE provider = 'AWS_SES' AND status = 'PROVIDER_ACCEPTED'
)
SELECT provider_accepted, delivered, bounced, complained, delayed,
       CASE WHEN observed > 0 THEN ROUND(100.0 * delivered / provider_accepted, 3) END AS raw_delivery_observed_rate_pct,
       ROUND(100.0 * bounced / NULLIF(observed, 0), 3) AS raw_bounce_observed_rate_pct,
       ROUND(100.0 * complained / NULLIF(observed, 0), 3) AS raw_complaint_observed_rate_pct,
       delivery_avg_ms
FROM counts;

COMMIT;
