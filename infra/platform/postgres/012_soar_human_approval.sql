BEGIN;

ALTER TABLE response_requests
    ALTER COLUMN request_status SET DEFAULT 'PENDING_APPROVAL',
    DROP CONSTRAINT IF EXISTS response_requests_request_status_check,
    ADD CONSTRAINT response_requests_request_status_check CHECK (
        request_status IN ('PENDING_APPROVAL','REJECTED','APPROVED_PENDING_DISPATCH',
                           'DISPATCHING','DISPATCHED','OUTCOME_UNKNOWN','SUCCEEDED','FAILED','EXPIRED')
    );

CREATE TABLE IF NOT EXISTS response_approvals (
    decision_id UUID PRIMARY KEY,
    request_id UUID NOT NULL UNIQUE REFERENCES response_requests(request_id) ON DELETE CASCADE,
    decision TEXT NOT NULL CHECK (decision IN ('APPROVE_RESPONSE','REJECT_RESPONSE')),
    analyst_alias TEXT NOT NULL CHECK (char_length(btrim(analyst_alias)) BETWEEN 1 AND 80),
    note TEXT NOT NULL CHECK (char_length(btrim(note)) BETWEEN 1 AND 1200),
    decided_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Require a fresh explicit decision for legacy requests that never dispatched.
UPDATE response_requests r
   SET request_status=CASE WHEN dispatch_attempts=0 THEN 'PENDING_APPROVAL' ELSE 'OUTCOME_UNKNOWN' END,
       updated_at=NOW()
 WHERE r.request_status='APPROVED_PENDING_DISPATCH'
   AND NOT EXISTS (SELECT 1 FROM response_approvals a WHERE a.request_id=r.request_id);

COMMIT;
