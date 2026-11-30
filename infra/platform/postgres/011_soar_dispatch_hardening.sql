BEGIN;

ALTER TABLE response_requests
    DROP CONSTRAINT IF EXISTS response_requests_request_status_check,
    ADD CONSTRAINT response_requests_request_status_check CHECK (
        request_status IN ('APPROVED_PENDING_DISPATCH','DISPATCHING','DISPATCHED',
                           'OUTCOME_UNKNOWN','SUCCEEDED','FAILED','EXPIRED')
    );

ALTER TABLE response_executions
    DROP CONSTRAINT IF EXISTS response_executions_execution_status_check,
    ADD CONSTRAINT response_executions_execution_status_check CHECK (
        execution_status IN ('DISPATCHING','DISPATCHED','OUTCOME_UNKNOWN',
                             'SUCCEEDED','FAILED','EXPIRED')
    );

-- The previous worker could have requeued an interrupted external dispatch.
UPDATE response_requests
   SET request_status='OUTCOME_UNKNOWN',
       last_error='Previously attempted Shuffle dispatch requires reconciliation',
       updated_at=NOW()
 WHERE request_status='APPROVED_PENDING_DISPATCH'
   AND executor_mode='SHUFFLE_WEBHOOK' AND dispatch_attempts>0;

UPDATE response_executions
   SET request_payload = request_payload - 'callback'
 WHERE request_payload ? 'callback';

COMMIT;
