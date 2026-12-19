-- Proxy Hub (validation history). One row per validation attempt against a
-- candidate: the audit trail behind a candidate's current status. The recorder
-- (db/proxyhub.go) inserts a row for every check and the scheduler prunes rows
-- older than the retention window so the table stays bounded.
CREATE TABLE IF NOT EXISTS proxy_health_checks (
    id             BIGSERIAL PRIMARY KEY,
    candidate_id   BIGINT NOT NULL REFERENCES proxy_candidates(id) ON DELETE CASCADE,
    checked_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    ok             BOOLEAN NOT NULL,
    latency_ms     INTEGER,
    protocol       TEXT NOT NULL DEFAULT '',
    tls_ok         BOOLEAN,
    egress_ip      TEXT NOT NULL DEFAULT '',
    failure_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_proxy_health_checks_candidate
    ON proxy_health_checks(candidate_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_proxy_health_checks_checked_at
    ON proxy_health_checks(checked_at);
