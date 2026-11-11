BEGIN;

CREATE TABLE IF NOT EXISTS response_requests (
    request_id UUID PRIMARY KEY,
    priority_result_id UUID NOT NULL REFERENCES priority_results(result_id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES alert_cases(case_id) ON DELETE CASCADE,
    requested_by_action_id UUID NOT NULL UNIQUE REFERENCES analyst_actions(action_id) ON DELETE CASCADE,
    requested_action TEXT NOT NULL CHECK (requested_action IN ('TEMP_BLOCK_IP')),
    target_type TEXT NOT NULL CHECK (target_type IN ('ipv4')),
    target_value TEXT NOT NULL,
    requested_ttl_seconds INTEGER NOT NULL CHECK (requested_ttl_seconds BETWEEN 30 AND 3600),
    approval_source TEXT NOT NULL DEFAULT 'HUMAN_IN_THE_LOOP' CHECK (approval_source='HUMAN_IN_THE_LOOP'),
    approval_workflow_version TEXT NOT NULL,
    soar_policy_version TEXT NOT NULL DEFAULT 'soar-0.1.0-lab',
    request_status TEXT NOT NULL DEFAULT 'APPROVED_PENDING_DISPATCH'
        CHECK (request_status IN ('APPROVED_PENDING_DISPATCH','DISPATCHING','DISPATCHED','SUCCEEDED','FAILED','EXPIRED')),
    executor_mode TEXT CHECK (executor_mode IS NULL OR executor_mode IN ('LAB_SIMULATOR','SHUFFLE_WEBHOOK')),
    external_execution_id TEXT,
    dispatch_attempts INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_attempts >= 0),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dispatched_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS response_executions (
    execution_id UUID PRIMARY KEY,
    request_id UUID NOT NULL REFERENCES response_requests(request_id) ON DELETE CASCADE,
    executor_mode TEXT NOT NULL CHECK (executor_mode IN ('LAB_SIMULATOR','SHUFFLE_WEBHOOK')),
    execution_status TEXT NOT NULL CHECK (execution_status IN ('DISPATCHED','SUCCEEDED','FAILED','EXPIRED')),
    external_execution_id TEXT,
    request_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    result_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_text TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS temporary_controls (
    control_id UUID PRIMARY KEY,
    request_id UUID NOT NULL UNIQUE REFERENCES response_requests(request_id) ON DELETE CASCADE,
    execution_id UUID NOT NULL REFERENCES response_executions(execution_id) ON DELETE CASCADE,
    control_type TEXT NOT NULL CHECK (control_type='TEMP_BLOCK_IP'),
    target_type TEXT NOT NULL CHECK (target_type='ipv4'),
    target_value TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    deactivated_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_response_requests_status_created
    ON response_requests(request_status, created_at);
CREATE INDEX IF NOT EXISTS idx_response_requests_priority
    ON response_requests(priority_result_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_response_executions_request
    ON response_executions(request_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_temporary_controls_active_expiry
    ON temporary_controls(active, expires_at);

CREATE OR REPLACE VIEW v_soar_response_status AS
SELECT r.request_id,
       r.priority_result_id,
       p.trace_id,
       p.ioc_id,
       i.normalized_value,
       p.priority_level,
       p.priority_score,
       r.requested_action,
       r.target_type,
       r.target_value,
       r.requested_ttl_seconds,
       r.request_status,
       r.executor_mode,
       r.external_execution_id,
       r.dispatch_attempts,
       r.last_error,
       r.created_at,
       r.dispatched_at,
       r.completed_at,
       r.expires_at,
       a.analyst_alias,
       a.action_id AS analyst_action_id,
       a.workflow_version,
       c.current_status AS case_status,
       tc.control_id,
       tc.active AS control_active,
       tc.activated_at AS control_activated_at,
       tc.expires_at AS control_expires_at,
       tc.deactivated_at AS control_deactivated_at
  FROM response_requests r
  JOIN priority_results p ON p.result_id=r.priority_result_id
  JOIN iocs i ON i.ioc_id=p.ioc_id
  JOIN analyst_actions a ON a.action_id=r.requested_by_action_id
  JOIN alert_cases c ON c.case_id=r.case_id
  LEFT JOIN temporary_controls tc ON tc.request_id=r.request_id;

COMMIT;
