const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { PGlite } = require(process.env.NOTIFICATION_PGLITE_MODULE || "@electric-sql/pglite");

const root = path.resolve(__dirname, "../..");
const migration = (name) => fs.readFileSync(path.join(root, "infra/platform/postgres", name), "utf8");
const app = fs.readFileSync(path.join(root, "services/soar_gateway/app.py"), "utf8");
const claim = app.match(/SELECT r\.\*, p\.trace_id[\s\S]+?LIMIT 1/)[0];
const recover = app.match(/UPDATE response_requests\s+SET request_status=CASE[\s\S]+?RETURNING request_id, request_status/)[0];
const id = "00000000-0000-4000-8000-000000000006";
const execution = "00000000-0000-4000-8000-000000000011";

test("migration 011 is reentrant, preserves existing rows and permits durable reconciliation", async (t) => {
  const db = new PGlite();
  t.after(() => db.close());
  // Minimal parents expose the FK and view columns required by the real 006.
  await db.exec(`
    CREATE TABLE iocs(ioc_id uuid PRIMARY KEY, normalized_value text);
    CREATE TABLE priority_results(result_id uuid PRIMARY KEY, trace_id uuid, ioc_id uuid,
        priority_level text, priority_score numeric);
    CREATE TABLE alert_cases(case_id uuid PRIMARY KEY, current_status text);
    CREATE TABLE analyst_actions(action_id uuid PRIMARY KEY, analyst_alias text, workflow_version text, action_at timestamptz);
    INSERT INTO iocs VALUES ('${id}', '203.0.113.9');
    INSERT INTO priority_results VALUES ('${id}', '${id}', '${id}', 'HIGH', 70);
    INSERT INTO alert_cases VALUES ('${id}', 'RESPONSE_REQUESTED');
    INSERT INTO analyst_actions VALUES ('${id}', 'analyst', 'lab', NOW());
  `);
  const base = migration("006_soar_schema.sql");
  const hardening = migration("011_soar_dispatch_hardening.sql");
  await db.exec(base);
  await db.exec(`
    INSERT INTO response_requests (request_id,priority_result_id,case_id,requested_by_action_id,
        requested_action,target_type,target_value,requested_ttl_seconds,approval_workflow_version)
      VALUES ('${id}','${id}','${id}','${id}','TEMP_BLOCK_IP','ipv4','203.0.113.9',30,'lab');
  `);

  await db.exec(`
    UPDATE response_requests SET request_status='DISPATCHING',executor_mode='SHUFFLE_WEBHOOK',
        updated_at=NOW()-INTERVAL '3 minutes';
    INSERT INTO response_executions (execution_id, request_id, executor_mode, execution_status, request_payload)
      VALUES ('${execution}','${id}','SHUFFLE_WEBHOOK','DISPATCHED',
              '{"response":{"temporary":true},"callback":{"token":"synthetic-legacy-value"}}');
  `);
  for (let run = 0; run < 2; run++) {
    await db.exec(base);
    await db.exec(hardening);
  }
  await db.exec(migration("012_soar_human_approval.sql"));
  assert.equal((await db.query(claim)).rows.length, 0);
  await db.exec("UPDATE response_executions SET execution_status='DISPATCHING'");
  assert.equal((await db.query(recover)).rows[0].request_status, "OUTCOME_UNKNOWN");
  await db.exec("UPDATE response_executions SET execution_status='OUTCOME_UNKNOWN'");
  assert.deepEqual((await db.query("SELECT execution_id,execution_status,request_payload FROM response_executions")).rows,
    [{ execution_id: execution, execution_status: "OUTCOME_UNKNOWN", request_payload: { response: { temporary: true } } }]);
  assert.equal((await db.query(claim)).rows.length, 0);
});

test("upgrade quarantines external requests requeued by the previous worker", async (t) => {
  const db = new PGlite();
  t.after(() => db.close());
  await db.exec(`
    CREATE TABLE response_requests (
      request_status text, executor_mode text, dispatch_attempts integer,
      last_error text, updated_at timestamptz
    );
    CREATE TABLE response_executions (execution_status text, request_payload jsonb);
    INSERT INTO response_requests VALUES
      ('APPROVED_PENDING_DISPATCH','SHUFFLE_WEBHOOK',1,NULL,NOW()),
      ('APPROVED_PENDING_DISPATCH','LAB_SIMULATOR',1,NULL,NOW());
  `);
  await db.exec(migration("011_soar_dispatch_hardening.sql"));
  assert.deepEqual((await db.query(
    "SELECT request_status FROM response_requests ORDER BY executor_mode",
  )).rows.map((row) => row.request_status), ["APPROVED_PENDING_DISPATCH", "OUTCOME_UNKNOWN"]);
});

test("012 requires one persisted approval before the production claim can see a request", async (t) => {
  const db = new PGlite();
  t.after(() => db.close());
  await db.exec(`
    CREATE TABLE iocs(ioc_id uuid PRIMARY KEY, normalized_value text);
    CREATE TABLE priority_results(result_id uuid PRIMARY KEY, trace_id uuid, ioc_id uuid,
        priority_level text, priority_score numeric);
    CREATE TABLE alert_cases(case_id uuid PRIMARY KEY, current_status text);
    CREATE TABLE analyst_actions(action_id uuid PRIMARY KEY, analyst_alias text, workflow_version text, action_at timestamptz);
    INSERT INTO iocs VALUES ('${id}', '203.0.113.9');
    INSERT INTO priority_results VALUES ('${id}', '${id}', '${id}', 'HIGH', 70);
    INSERT INTO alert_cases VALUES ('${id}', 'RESPONSE_REQUESTED');
    INSERT INTO analyst_actions VALUES ('${id}', 'requester', 'lab', NOW());
  `);
  await db.exec(migration("006_soar_schema.sql"));
  await db.exec(migration("011_soar_dispatch_hardening.sql"));
  await db.exec(`
    INSERT INTO response_requests(request_id,priority_result_id,case_id,requested_by_action_id,
        requested_action,target_type,target_value,requested_ttl_seconds,approval_workflow_version)
      VALUES ('${id}','${id}','${id}','${id}','TEMP_BLOCK_IP','ipv4','203.0.113.9',30,'lab');
  `);
  const gate = migration("012_soar_human_approval.sql");
  await db.exec(gate);
  assert.equal((await db.query("SELECT request_status FROM response_requests")).rows[0].request_status, "PENDING_APPROVAL");
  assert.equal((await db.query(claim)).rows.length, 0);
  await db.exec("UPDATE response_requests SET request_status='APPROVED_PENDING_DISPATCH'");
  assert.equal((await db.query(claim)).rows.length, 0);
  await db.exec("UPDATE response_requests SET request_status='REJECTED'");
  await db.exec(gate);
  assert.equal((await db.query(claim)).rows.length, 0);
  const saveDecision = "INSERT INTO response_approvals(decision_id,request_id,decision,analyst_alias,note) VALUES ($1,$2,$3,'approver','Reviewed')";
  await db.query(saveDecision, [execution, id, "APPROVE_RESPONSE"]);
  await assert.rejects(db.query(saveDecision, [id, id, "REJECT_RESPONSE"]), {code: "23505"});
  assert.equal((await db.query(claim)).rows.length, 0);
  await db.exec("UPDATE response_requests SET request_status='APPROVED_PENDING_DISPATCH'");
  await db.exec(gate);
  const [approved] = (await db.query(claim)).rows;
  assert.equal(approved.decision_id, execution);
  assert.equal(approved.approved_by_alias, "approver");
});

test("CUS-5 SQL snapshot joins the case, requester, approval and durable execution", async (t) => {
  const db = new PGlite();
  t.after(() => db.close());
  await db.exec(`
    CREATE TABLE iocs(ioc_id uuid PRIMARY KEY, normalized_value text, ioc_type text);
    CREATE TABLE priority_results(result_id uuid PRIMARY KEY, trace_id uuid, ioc_id uuid,
        priority_level text, priority_score numeric);
    CREATE TABLE alert_cases(case_id uuid PRIMARY KEY, priority_result_id uuid, current_status text);
    CREATE TABLE analyst_actions(action_id uuid PRIMARY KEY, case_id uuid, priority_result_id uuid,
        analyst_alias text, workflow_version text, action_at timestamptz, note text);
    INSERT INTO iocs VALUES ('${id}', '203.0.113.9', 'ipv4');
    INSERT INTO priority_results VALUES ('${id}', '${id}', '${id}', 'HIGH', 70);
    INSERT INTO alert_cases VALUES ('${id}', '${id}', 'RESPONSE_REQUESTED');
    INSERT INTO analyst_actions VALUES ('${id}', '${id}', '${id}', 'requester', 'lab', NOW(), 'request note');
  `);
  for (const name of ["006_soar_schema.sql", "011_soar_dispatch_hardening.sql", "012_soar_human_approval.sql"]) {
    await db.exec(migration(name));
  }
  await db.exec(`
    INSERT INTO response_requests(request_id,priority_result_id,case_id,requested_by_action_id,
        requested_action,target_type,target_value,requested_ttl_seconds,approval_workflow_version)
      VALUES ('${id}','${id}','${id}','${id}','TEMP_BLOCK_IP','ipv4','203.0.113.9',30,'lab');
    INSERT INTO response_approvals(decision_id,request_id,decision,analyst_alias,note)
      VALUES ('${id}','${id}','APPROVE_RESPONSE','approver','approval note');
    INSERT INTO response_executions(execution_id,request_id,executor_mode,execution_status,request_payload,result_payload)
      VALUES ('${execution}','${id}','SHUFFLE_WEBHOOK','SUCCEEDED','{"requested":true}','{"lab_only":true}');
  `);
  const cli = fs.readFileSync(path.join(root, "soclab.py"), "utf8");
  const sql = cli.match(/def _cus5_sql_detail[\s\S]+?_cus2_postgres\(f"""([\s\S]+?)"""\)\)/)[1]
    .replace("{identifier}", id);
  const [result] = (await db.query(sql)).rows;
  const snapshot = result.json_build_object;
  assert.equal(snapshot.alert.case_id, id);
  assert.equal(snapshot.actions[0].analyst_alias, "requester");
  assert.equal(snapshot.response_requests[0].decision_note, "approval note");
  assert.equal(snapshot.response_requests[0].requested_by_action_id, id);
  assert.equal(snapshot.response_executions[0].execution_id, execution);
  assert.deepEqual(snapshot.response_executions[0].request_payload, { requested: true });
});

test("CUS-5 backlog SQL counts seven historical dispatches separately from claimable rows", async (t) => {
  const db = new PGlite();
  t.after(() => db.close());
  const cli = fs.readFileSync(path.join(root, "soclab.py"), "utf8");
  const sql = cli.match(/def _cus5_check_backlog[\s\S]+?_cus2_postgres\("""([\s\S]+?)"""\)\)/)[1];
  await db.exec(`
    CREATE TABLE response_requests (request_id int PRIMARY KEY, request_status text);
    CREATE TABLE response_approvals (request_id int PRIMARY KEY, decision text);
    CREATE TABLE response_executions (request_id int PRIMARY KEY);
  `);
  const snapshot = async () => (await db.query(sql)).rows[0].json_build_object;
  assert.deepEqual(await snapshot(), {by_status: {}, claimable_existing: 0});

  await db.exec(`
    INSERT INTO response_requests SELECT i, 'DISPATCHED' FROM generate_series(1, 7) i;
    INSERT INTO response_executions SELECT i FROM generate_series(1, 7) i;
  `);
  assert.deepEqual(await snapshot(), {by_status: {DISPATCHED: 7}, claimable_existing: 0});

  await db.exec(`
    INSERT INTO response_requests VALUES
      (8, 'APPROVED_PENDING_DISPATCH'), (9, 'APPROVED_PENDING_DISPATCH'),
      (10, 'APPROVED_PENDING_DISPATCH'), (11, 'APPROVED_PENDING_DISPATCH'),
      (12, 'OUTCOME_UNKNOWN'), (13, 'DISPATCHING'), (14, 'PENDING_APPROVAL'),
      (15, 'SUCCEEDED'), (16, 'FAILED'), (17, 'EXPIRED'), (18, 'REJECTED');
    INSERT INTO response_approvals VALUES (9, 'REJECT_RESPONSE'), (10, 'APPROVE_RESPONSE'),
      (11, 'APPROVE_RESPONSE'), (12, 'APPROVE_RESPONSE');
    INSERT INTO response_executions VALUES (10);
  `);
  assert.deepEqual(await snapshot(), {
    by_status: {DISPATCHED: 7, APPROVED_PENDING_DISPATCH: 4, OUTCOME_UNKNOWN: 1,
      DISPATCHING: 1, PENDING_APPROVAL: 1, SUCCEEDED: 1, FAILED: 1, EXPIRED: 1, REJECTED: 1},
    claimable_existing: 1,
  });
});
