const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { PGlite } = require(process.env.NOTIFICATION_PGLITE_MODULE || "@electric-sql/pglite");

const root = path.resolve(__dirname, "../..");
const migrations = [
  "008_notification_schema.sql",
  "009_notification_delivery_sli_slo.sql",
  "010_notification_delivery_facts.sql",
];
const consumer = fs.readFileSync(path.join(root, "services/ses_event_consumer/consumer.py"), "utf8");
const gateway = fs.readFileSync(path.join(root, "services/notification_gateway/app.py"), "utf8");

function placeholders(sql) {
  let index = 0;
  return sql.replace(/%s/g, () => "$" + ++index);
}

const insert = placeholders(consumer.match(
  /INSERT INTO notification_delivery_events[\s\S]+?RETURNING event_id/,
)[0]);
const reserve = placeholders(gateway.match(
  /INSERT INTO notification_requests[\s\S]+?RETURNING notification_id/,
)[0]);

async function database(t) {
  const db = new PGlite();
  t.after(() => db.close());
  for (let run = 0; run < 2; run++) {
    for (const name of migrations) {
      await db.exec(fs.readFileSync(path.join(root, "infra/platform/postgres/init", name), "utf8"));
    }
  }
  return db;
}

const requestId = "00000000-0000-0000-0000-000000000001";
async function request(db) {
  await db.exec(`
    INSERT INTO notification_requests
        (notification_id, trace_id, priority, channel, provider, recipient_alias, recipient_address,
         policy_version, status, requested_at, completed_at, provider_message_id, dedupe_key)
    VALUES ('${requestId}', 'trace-a', 'HIGH', 'EMAIL', 'AWS_SES', 'LAB', 'test@example.invalid',
            'lab', 'PROVIDER_ACCEPTED', '2026-01-01T10:00:00Z', '2026-01-01T10:00:01Z', 'ses-a', 'key-a');
  `);
}

async function event(db, type, time, id) {
  return db.query(insert, [id, "ses-a", type, time, "test@example.invalid", type, "{}"]);
}

const delivery = ["DELIVERY", "2026-01-01T10:00:02Z", "00000000-0000-0000-0000-000000000002"];

test("orphan DELIVERY reconciles after request and its replay is idempotent", async (t) => {
  const db = await database(t);
  assert.equal((await event(db, ...delivery)).rows.length, 1);
  const lookup = "SELECT notification_id, trace_id FROM v_notification_delivery_events";
  assert.deepEqual((await db.query(lookup)).rows, [{ notification_id: null, trace_id: null }]);
  await request(db);
  assert.deepEqual((await db.query(lookup)).rows, [{ notification_id: requestId, trace_id: "trace-a" }]);
  assert.equal((await event(db, ...delivery.slice(0, 2), "00000000-0000-0000-0000-000000000003")).rows.length, 0);
  assert.equal((await db.query(lookup)).rows.length, 1);
});

test("late SEND and COMPLAINT preserve DELIVERY and its latency; rates use persisted facts", async (t) => {
  const db = await database(t);
  await request(db);
  await event(db, ...delivery);
  const query = "SELECT delivery_status, delivered_at, delivery_latency_ms FROM v_notification_delivery_facts";
  const initial = (await db.query(query)).rows[0];
  await event(db, "SEND", "2026-01-01T10:00:01Z", "00000000-0000-0000-0000-000000000003");
  assert.deepEqual((await db.query(query)).rows[0], initial);
  await event(db, "COMPLAINT", "2026-01-01T10:00:05Z", "00000000-0000-0000-0000-000000000004");
  const complained = (await db.query(query)).rows[0];
  assert.equal(complained.delivery_status, "COMPLAINT");
  assert.deepEqual(complained.delivered_at, initial.delivered_at);
  assert.equal(complained.delivery_latency_ms, 2000);
  await event(db, "BOUNCE", "2026-01-01T10:00:06Z", "00000000-0000-0000-0000-000000000005");
  const metrics = (await db.query("SELECT * FROM v_notification_delivery_metrics")).rows[0];
  assert.equal(Number(metrics.raw_delivery_observed_rate_pct), 100);
  assert.equal(Number(metrics.raw_bounce_observed_rate_pct), 100);
  assert.equal(Number(metrics.raw_complaint_observed_rate_pct), 100);
  assert.equal(Number(metrics.delivery_avg_ms), 2000);
});

test("the production reservation SQL admits only one owner of a dedupe key", async (t) => {
  const db = await database(t);
  const second = "00000000-0000-0000-0000-000000000007";
  const details = [
    "trace-a", "priority-a", "HIGH", 0.9, "EMAIL", "LAB_SIMULATOR", "LAB",
    "test@example.invalid", "lab", "RESERVED", "2026-01-01T10:00:00Z", null, "same-key", "{}",
  ];
  const outcomes = await Promise.all([
    db.query(reserve, [requestId, ...details]),
    db.query(reserve, [second, ...details]),
  ]);
  assert.equal(outcomes.flatMap((outcome) => outcome.rows).length, 1);
  const persisted = await db.query("SELECT status FROM notification_requests WHERE dedupe_key = 'same-key'");
  assert.deepEqual(persisted.rows, [{ status: "RESERVED" }]);
});


const reconcile = placeholders(consumer.match(/SELECT reconcile_notification_ses_event\([^)]+\)/)[0]);

test("SES evidence reconciles an accepted send lost before MessageId commit", async (t) => {
  const db = await database(t);
  const trace = "00000000-0000-0000-0000-000000000006";
  const other = "00000000-0000-0000-0000-000000000008";
  const details = [
    trace, "priority-a", "HIGH", 0.9, "EMAIL", "AWS_SES", "LAB",
    "test@example.invalid", "lab", "RESERVED", "2026-01-01T10:00:00Z", null, "same-key", "{}",
  ];
  assert.equal((await db.query(reserve, [requestId, ...details])).rows.length, 1);
  await db.query("UPDATE notification_requests SET status='DISPATCHING' WHERE notification_id=$1", [requestId]);
  await db.query(
    "INSERT INTO notification_attempts VALUES ($1,$2,1,'AWS_SES',NOW(),NULL,'DISPATCHING')",
    [other, requestId],
  );
  // The simulated provider accepted, but PostgreSQL has no synchronous result.
  const tags = { soclab_notification_id: [requestId], soclab_trace_id: [trace] };
  const params = [delivery[2], "ses-a", delivery[0], delivery[1], null, "tagged", JSON.stringify({ mail: { tags } })];
  await db.query(insert, params);
  await db.query(reconcile, ["tagged", null, trace]);
  await db.query(reconcile, ["tagged", requestId, other]);
  assert.equal((await db.query("SELECT status FROM notification_requests")).rows[0].status, "DISPATCHING");
  await db.query(reconcile, ["tagged", requestId, trace]);
  await db.query(reconcile, ["tagged", other, trace]); // Known MessageId wins over a conflicting tag.
  const row = (await db.query(
    "SELECT trace_id, status, provider_message_id, dispatch_latency_ms, acceptance_source, reconciled_event_id FROM notification_requests",
  )).rows[0];
  assert.deepEqual(row, {
    trace_id: trace, status: "PROVIDER_ACCEPTED", provider_message_id: "ses-a", dispatch_latency_ms: null,
    acceptance_source: "SES_EVENT_RECONCILIATION", reconciled_event_id: delivery[2],
  });
  assert.equal((await db.query("SELECT status FROM notification_attempts")).rows[0].status, "PROVIDER_ACCEPTED");
  assert.equal((await db.query("SELECT notification_id FROM v_notification_delivery_events")).rows[0].notification_id, requestId);
  assert.equal((await db.query("SELECT notification_id FROM notification_delivery_events")).rows[0].notification_id, null);
  assert.equal((await db.query(reserve, [other, ...details])).rows.length, 0);
});

test("SQL exposes only a named raw rate while the SLO cohort excludes recent acceptance", async (t) => {
  const db = await database(t);
  await request(db);
  await event(db, ...delivery);
  await db.exec("UPDATE notification_requests SET completed_at=NOW()-INTERVAL '5 minutes'");
  const recent = "00000000-0000-0000-0000-000000000009";
  await db.query(reserve, [
    recent, "trace-b", "priority-b", "HIGH", 0.9, "EMAIL", "AWS_SES", "LAB", "test@example.invalid",
    "lab", "PROVIDER_ACCEPTED", new Date().toISOString(), new Date().toISOString(), "recent", "{}",
  ]);
  const raw = (await db.query("SELECT * FROM v_notification_delivery_metrics")).rows[0];
  assert.equal(raw.delivery_observed_rate_pct, undefined);
  assert.equal(Number(raw.raw_delivery_observed_rate_pct), 50);
  const rows = (await db.query(
    "SELECT *, EXTRACT(EPOCH FROM (NOW()-completed_at))::float8 AS age_seconds FROM v_notification_delivery_facts",
  )).rows;
  const { spawnSync } = require("node:child_process");
  const slo = spawnSync(process.env.NOTIFICATION_TEST_PYTHON || "python", [
    "-B", "-c",
    "import json,sys; from tools.notification_cli import _cohort_metrics; print(json.dumps(_cohort_metrics(json.load(sys.stdin),120)))",
  ], { cwd: root, input: JSON.stringify(rows), encoding: "utf8" });
  assert.equal(slo.status, 0, slo.error?.message || slo.stderr);
  const result = JSON.parse(slo.stdout);
  assert.equal(result.eligible_count, 1);
  assert.equal(result.pending_count, 1);
  assert.equal(result.delivery_observed_rate_pct, 100);
});
