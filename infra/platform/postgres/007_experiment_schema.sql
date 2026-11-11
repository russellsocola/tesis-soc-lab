BEGIN;

CREATE TABLE IF NOT EXISTS experiment_runs (
    run_id UUID PRIMARY KEY,
    run_label TEXT NOT NULL,
    scenario TEXT NOT NULL DEFAULT 'SOAR_E2E_AUTOMATED_HITL_CONTRACT',
    measurement_scope TEXT NOT NULL DEFAULT 'LAB_ENGINEERING_NOT_HUMAN_ANALYST_STUDY',
    execution_mode TEXT,
    requested_events INTEGER NOT NULL CHECK (requested_events >= 1),
    completed_events INTEGER NOT NULL DEFAULT 0 CHECK (completed_events >= 0),
    failed_events INTEGER NOT NULL DEFAULT 0 CHECK (failed_events >= 0),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS experiment_members (
    run_id UUID NOT NULL REFERENCES experiment_runs(run_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 1),
    trace_id UUID,
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCEEDED','FAILED','TIMEOUT')),
    error_text TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (run_id, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_experiment_members_trace ON experiment_members(trace_id);
CREATE INDEX IF NOT EXISTS idx_experiment_runs_started ON experiment_runs(started_at DESC);

CREATE OR REPLACE VIEW v_trace_metrics AS
WITH base AS (
    SELECT e.trace_id,
           e.wazuh_event_id,
           e.rule_id,
           e.rule_level,
           COALESCE(e.observed_at, e.created_at) AS event_observed_at,
           e.created_at AS event_persisted_at,
           m.result_id AS rf_result_id,
           m.model_version AS rf_model_version,
           m.scored_at AS rf_scored_at,
           m.inference_latency_ms AS rf_inference_latency_ms,
           c.result_id AS cluster_result_id,
           c.model_version AS mbk_model_version,
           c.clustered_at AS mbk_clustered_at,
           c.inference_latency_ms AS mbk_inference_latency_ms,
           p.result_id AS priority_result_id,
           p.policy_version,
           p.priority_level,
           p.priority_score,
           p.prioritized_at,
           p.calculation_latency_ms AS priority_calculation_latency_ms,
           aa.action_id AS response_action_id,
           aa.analyst_alias,
           aa.action_at AS response_approved_at,
           rr.request_id AS response_request_id,
           rr.request_status,
           rr.executor_mode,
           rr.created_at AS response_requested_at,
           rr.dispatched_at AS response_dispatched_at,
           rr.completed_at AS response_completed_at,
           rr.external_execution_id
      FROM soc_events e
      LEFT JOIN LATERAL (
          SELECT x.* FROM ml_results x
           WHERE x.trace_id=e.trace_id
           ORDER BY x.scored_at ASC LIMIT 1
      ) m ON TRUE
      LEFT JOIN LATERAL (
          SELECT x.* FROM cluster_results x
           WHERE x.trace_id=e.trace_id
           ORDER BY x.clustered_at ASC LIMIT 1
      ) c ON TRUE
      LEFT JOIN LATERAL (
          SELECT x.* FROM priority_results x
           WHERE x.trace_id=e.trace_id
           ORDER BY x.prioritized_at ASC LIMIT 1
      ) p ON TRUE
      LEFT JOIN LATERAL (
          SELECT a.* FROM analyst_actions a
           WHERE p.result_id IS NOT NULL
             AND a.priority_result_id=p.result_id
             AND a.action_type='REQUEST_RESPONSE'
           ORDER BY a.action_at ASC LIMIT 1
      ) aa ON TRUE
      LEFT JOIN LATERAL (
          SELECT r.* FROM response_requests r
           WHERE p.result_id IS NOT NULL
             AND r.priority_result_id=p.result_id
           ORDER BY r.created_at ASC LIMIT 1
      ) rr ON TRUE
)
SELECT base.*,
       ROUND((EXTRACT(EPOCH FROM (event_persisted_at-event_observed_at))*1000.0)::numeric, 3) AS ingest_persist_ms,
       ROUND((EXTRACT(EPOCH FROM (rf_scored_at-event_persisted_at))*1000.0)::numeric, 3) AS rf_stage_elapsed_ms,
       ROUND((EXTRACT(EPOCH FROM (mbk_clustered_at-event_persisted_at))*1000.0)::numeric, 3) AS mbk_stage_elapsed_ms,
       ROUND((EXTRACT(EPOCH FROM (prioritized_at-event_observed_at))*1000.0)::numeric, 3) AS mttd_lab_ms,
       ROUND((EXTRACT(EPOCH FROM (response_approved_at-prioritized_at))*1000.0)::numeric, 3) AS analyst_decision_ms,
       ROUND((EXTRACT(EPOCH FROM (response_dispatched_at-response_approved_at))*1000.0)::numeric, 3) AS soar_dispatch_ms,
       ROUND((EXTRACT(EPOCH FROM (response_completed_at-response_dispatched_at))*1000.0)::numeric, 3) AS soar_completion_ms,
       ROUND((EXTRACT(EPOCH FROM (response_completed_at-prioritized_at))*1000.0)::numeric, 3) AS mttr_lab_ms,
       ROUND((EXTRACT(EPOCH FROM (response_completed_at-event_observed_at))*1000.0)::numeric, 3) AS event_to_response_ms
  FROM base;

CREATE OR REPLACE VIEW v_experiment_metrics AS
SELECT em.run_id,
       em.ordinal,
       em.outcome AS experiment_outcome,
       em.error_text AS experiment_error,
       tm.*
  FROM experiment_members em
  LEFT JOIN v_trace_metrics tm ON tm.trace_id=em.trace_id;

COMMIT;
