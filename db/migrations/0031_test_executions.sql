-- Pentest Execution Flow: structured records of the security tests ARTEX/EMVI
-- actually executed, so the dashboard can show what was tested, how, against
-- which endpoint, by which agent, and with what result — computed from real
-- execution records, never from an LLM's plan or final report.
--
-- An execution is DERIVED from a real intent (exploration_nodes kind='intent')
-- plus the real tool/HTTP calls it produced (tool_usage links intent_id↔tool_key;
-- intercept_pending logs every real HTTP hit). The recorder (db/test_execution.go)
-- is the only writer; it is idempotent on (task_id, dedupe_key) so replaying an
-- event never creates a duplicate row.
--
-- assessment = tasks(id); endpoint = assets(id) of type endpoint/service;
-- finding = findings(id). Those entities are reused, not re-modelled.

CREATE TABLE IF NOT EXISTS test_executions (
    id                  BIGSERIAL PRIMARY KEY,
    -- Assessment the execution belongs to. Dropping the task drops its executions.
    task_id             BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    -- Endpoint under test. NULL for reconnaissance / attack-surface executions
    -- that target a host rather than a specific endpoint.
    endpoint_asset_id   BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    -- The intent this execution was derived from (the "test case" source of truth).
    intent_node_id      BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    -- Parent execution for nested/chained tests (e.g. a technique spawned by a phase).
    parent_execution_id BIGINT REFERENCES test_executions(id) ON DELETE SET NULL,
    -- The confirmed vulnerability this execution produced, when any.
    finding_id          BIGINT REFERENCES findings(id) ON DELETE SET NULL,

    agent_key       TEXT NOT NULL DEFAULT '',
    agent_name      TEXT NOT NULL DEFAULT '',
    tool_key        TEXT NOT NULL DEFAULT '',

    target_host     TEXT NOT NULL DEFAULT '',
    endpoint_url    TEXT NOT NULL DEFAULT '',
    http_method     TEXT NOT NULL DEFAULT '',
    -- Parameters tested (JSON array of names/objects); [] when none.
    params          JSONB NOT NULL DEFAULT '[]',

    -- Testing phase: reconnaissance | attack_surface | security_testing | validation | reporting.
    phase           TEXT NOT NULL DEFAULT '',
    owasp_category  TEXT NOT NULL DEFAULT '',
    test_case_name  TEXT NOT NULL DEFAULT '',
    test_case_id    TEXT NOT NULL DEFAULT '',
    methodology     TEXT NOT NULL DEFAULT '',
    technique       TEXT NOT NULL DEFAULT '',
    -- Reference to the payload used (id/hash/short label), NOT the raw payload.
    payload_ref     TEXT NOT NULL DEFAULT '',

    -- Lifecycle status. A strict enum: this is a new table, so a CHECK is safe
    -- (unlike findings.status, which predates its column). A 200 response never
    -- implies success or a vulnerability — status is set from the real outcome.
    status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN (
        'planned','queued','running','completed','vuln_found','failed','skipped','blocked','cancelled'
    )),
    result_summary  TEXT NOT NULL DEFAULT '',

    -- Idempotency key within the assessment. The recorder derives it from the
    -- real event (e.g. intent+endpoint+tool, or a tool_use id) so replaying the
    -- same event updates the one row instead of inserting a duplicate.
    dedupe_key      TEXT NOT NULL,

    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT test_executions_dedupe_key UNIQUE (task_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_test_executions_task     ON test_executions(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_test_executions_endpoint ON test_executions(endpoint_asset_id);
CREATE INDEX IF NOT EXISTS idx_test_executions_intent   ON test_executions(intent_node_id);
CREATE INDEX IF NOT EXISTS idx_test_executions_status   ON test_executions(task_id, status);
CREATE INDEX IF NOT EXISTS idx_test_executions_finding  ON test_executions(finding_id);

-- Sanitised request/response references and a short evidence summary for one
-- execution. The raw request/response live in the existing evidence stores
-- (traffic_evidence_snapshots / intercept capture); these columns hold references
-- to them, never secrets — headers, tokens and cookies are redacted upstream.
CREATE TABLE IF NOT EXISTS test_execution_evidence (
    id                 BIGSERIAL PRIMARY KEY,
    execution_id       BIGINT NOT NULL REFERENCES test_executions(id) ON DELETE CASCADE,
    request_reference  TEXT NOT NULL DEFAULT '',
    response_reference TEXT NOT NULL DEFAULT '',
    evidence_summary   TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_test_execution_evidence_exec ON test_execution_evidence(execution_id, id);
