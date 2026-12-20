-- Proxy Hub (source ingestion). External proxy-list sources the Proxy Hub
-- fetches on a schedule (proxyhub/). A source is a URL returning a text list of
-- endpoints (one per line); kind selects the parser hint (iplocate|custom).
--
-- Conditional fetching: etag / last_modified are echoed back as
-- If-None-Match / If-Modified-Since so an unchanged source returns 304 and
-- costs nothing. last_fetch_* record the outcome of the most recent attempt; a
-- failed fetch never wipes inventory (the importer is incremental).
--
-- These lists are PUBLIC, credential-free endpoints (ip:port), so the URL is
-- stored in clear — unlike proxy_pool.address, which is sealed because it can
-- carry user:pass.
CREATE TABLE IF NOT EXISTS proxy_sources (
    id                        BIGSERIAL PRIMARY KEY,
    name                      TEXT NOT NULL CHECK (length(btrim(name)) > 0),
    kind                      TEXT NOT NULL DEFAULT 'custom'
                                  CHECK (kind IN ('iplocate', 'custom')),
    url                       TEXT NOT NULL CHECK (length(btrim(url)) > 0),
    enabled                   BOOLEAN NOT NULL DEFAULT true,
    refresh_interval_seconds  INTEGER NOT NULL DEFAULT 1800
                                  CHECK (refresh_interval_seconds >= 60),
    etag                      TEXT NOT NULL DEFAULT '',
    last_modified             TEXT NOT NULL DEFAULT '',
    last_fetch_at             TIMESTAMPTZ,
    last_fetch_ok             BOOLEAN,
    last_fetch_err            TEXT NOT NULL DEFAULT '',
    last_import_count         INTEGER NOT NULL DEFAULT 0,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT proxy_sources_name_key UNIQUE (name)
);
DROP TRIGGER IF EXISTS trg_proxy_sources_upd ON proxy_sources;
CREATE TRIGGER trg_proxy_sources_upd BEFORE UPDATE ON proxy_sources
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
