BEGIN;

CREATE TABLE IF NOT EXISTS alert_cases (
    case_id UUID PRIMARY KEY,
    priority_result_id UUID NOT NULL UNIQUE REFERENCES priority_results(result_id) ON DELETE CASCADE,
    current_status TEXT NOT NULL DEFAULT 'NEW'
        CHECK (current_status IN ('NEW','VALIDATED','FALSE_POSITIVE','ESCALATED','RESPONSE_REQUESTED')),
    opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_action_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS analyst_actions (
    action_id UUID PRIMARY KEY,
    case_id UUID NOT NULL REFERENCES alert_cases(case_id) ON DELETE CASCADE,
    priority_result_id UUID NOT NULL REFERENCES priority_results(result_id) ON DELETE CASCADE,
    analyst_alias TEXT NOT NULL CHECK (char_length(analyst_alias) BETWEEN 1 AND 80),
    action_type TEXT NOT NULL
        CHECK (action_type IN ('VALIDATE','MARK_FALSE_POSITIVE','ESCALATE','REQUEST_RESPONSE','REOPEN')),
    status_before TEXT NOT NULL
        CHECK (status_before IN ('NEW','VALIDATED','FALSE_POSITIVE','ESCALATED','RESPONSE_REQUESTED')),
    status_after TEXT NOT NULL
        CHECK (status_after IN ('NEW','VALIDATED','FALSE_POSITIVE','ESCALATED','RESPONSE_REQUESTED')),
    note TEXT CHECK (note IS NULL OR char_length(note) <= 1200),
    workflow_version TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'SOC_ANALYST_CONSOLE',
    client_address TEXT,
    user_agent TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    action_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_cases_status_updated ON alert_cases(current_status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyst_actions_priority_time ON analyst_actions(priority_result_id, action_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyst_actions_analyst_time ON analyst_actions(analyst_alias, action_at DESC);

CREATE OR REPLACE VIEW v_analyst_queue AS
SELECT p.result_id AS priority_result_id,
       p.trace_id,
       p.ioc_id,
       i.ioc_type,
       i.normalized_value,
       p.priority_score,
       p.priority_level,
       p.wazuh_rule_level,
       p.rf_probability,
       p.mbk_anomaly_signal,
       p.freshness_signal,
       p.frequency_signal,
       p.policy_version,
       COALESCE(c.current_status,'NEW') AS workflow_status,
       c.case_id,
       c.last_action_at,
       p.prioritized_at
  FROM priority_results p
  JOIN iocs i ON i.ioc_id=p.ioc_id
  LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id;

COMMIT;
