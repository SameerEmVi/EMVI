-- Proxy Hub (inventory). A proxy endpoint discovered from a source or imported
-- by an operator, together with its latest validation state. Public,
-- credential-free endpoints (ip:port), so scheme/host/port are stored in clear;
-- uniqueness is a plain (scheme, host, port) key, not the sealed-address HMAC
-- used by proxy_pool (which can carry credentials).
--
-- status lifecycle (proxyhub/):
--   pending     imported, not yet validated
--   validating  a validation check is in flight
--   healthy     last check succeeded, protocol confirmed
--   unhealthy   last check failed
--   stale       healthy once but not re-confirmed within the stale threshold
--   quarantined failed the SSRF / private-address policy — never dialled again
--   disabled    taken out of service by an operator
--
-- IMPORTANT: a candidate here is an untrusted public proxy. Being "healthy"
-- only means it is reachable and speaks its protocol; it never implies the
-- proxy is approved for routing an engagement. Routing stays gated by operator
-- assignment and engagement scope elsewhere.
CREATE TABLE IF NOT EXISTS proxy_candidates (
    id                 BIGSERIAL PRIMARY KEY,
    -- Source that last imported this endpoint; NULL for operator-imported rows
    -- or when the source was deleted.
    source_id          BIGINT REFERENCES proxy_sources(id) ON DELETE SET NULL,
    scheme             TEXT NOT NULL CHECK (scheme IN ('http', 'https', 'socks4', 'socks5')),
    host               TEXT NOT NULL CHECK (length(btrim(host)) > 0),
    port               INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    status             TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
                           'pending','validating','healthy','unhealthy','stale','quarantined','disabled'
                       )),
    latency_ms         INTEGER,
    tls_ok             BOOLEAN,
    observed_egress_ip TEXT NOT NULL DEFAULT '',
    failure_reason     TEXT NOT NULL DEFAULT '',
    check_count        INTEGER NOT NULL DEFAULT 0,
    fail_count         INTEGER NOT NULL DEFAULT 0,
    last_checked_at    TIMESTAMPTZ,
    last_success_at    TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT proxy_candidates_endpoint_key UNIQUE (scheme, host, port)
);
CREATE INDEX IF NOT EXISTS idx_proxy_candidates_status ON proxy_candidates(status, last_checked_at);
CREATE INDEX IF NOT EXISTS idx_proxy_candidates_source ON proxy_candidates(source_id);
DROP TRIGGER IF EXISTS trg_proxy_candidates_upd ON proxy_candidates;
CREATE TRIGGER trg_proxy_candidates_upd BEFORE UPDATE ON proxy_candidates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
