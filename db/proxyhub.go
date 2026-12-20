package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SameerEmVi/emvi/proxyhub"
	"github.com/jackc/pgx/v5/pgconn"
)

// Proxy Hub storage (migrations 0032-0034). Sources, the candidate inventory
// and validation history. Candidates are PUBLIC endpoints (ip:port), stored in
// clear; a candidate being healthy never means it is approved to route traffic
// — routing stays gated elsewhere by operator assignment and engagement scope.

const (
	// MaxProxyCandidates bounds the inventory so a runaway source cannot grow
	// the table without limit.
	MaxProxyCandidates = 100000
	MaxProxySources    = 100
)

var (
	ErrProxySourceInvalid   = errors.New("invalid proxy source")
	ErrProxySourceDuplicate = errors.New("a proxy source with this name already exists")
	ErrProxySourceLimit     = fmt.Errorf("the limit of %d proxy sources is reached", MaxProxySources)
)

// --- sources ---

const proxySourceCols = `id, name, kind, url, enabled, refresh_interval_seconds, etag, last_modified,
	last_fetch_at, last_fetch_ok, last_fetch_err, last_import_count, created_at, updated_at`

func scanProxySource(row interface{ Scan(...any) error }) (proxyhub.Source, error) {
	var s proxyhub.Source
	var refreshSec int
	var fetchAt sql.NullTime
	var fetchOK sql.NullBool
	err := row.Scan(&s.ID, &s.Name, &s.Kind, &s.URL, &s.Enabled, &refreshSec, &s.ETag, &s.LastModified,
		&fetchAt, &fetchOK, &s.LastFetchErr, &s.LastImportCount, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return s, err
	}
	s.RefreshInterval = time.Duration(refreshSec) * time.Second
	if fetchAt.Valid {
		s.LastFetchAt = &fetchAt.Time
	}
	if fetchOK.Valid {
		s.LastFetchOK = &fetchOK.Bool
	}
	return s, nil
}

func proxySourceWriteErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "proxy_sources_name_key" {
		return ErrProxySourceDuplicate
	}
	return err
}

// ListProxySources returns every source, oldest first.
func (d *DB) ListProxySources() ([]proxyhub.Source, error) {
	rows, err := d.Query(`SELECT ` + proxySourceCols + ` FROM proxy_sources ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proxyhub.Source{}
	for rows.Next() {
		s, err := scanProxySource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetProxySource returns one source, sql.ErrNoRows when it does not exist.
func (d *DB) GetProxySource(id int64) (proxyhub.Source, error) {
	return scanProxySource(d.QueryRow(`SELECT `+proxySourceCols+` FROM proxy_sources WHERE id=$1`, id))
}

// CreateProxySource stores a new source. name/url are trimmed; kind defaults to
// custom; refresh is clamped to at least 60s.
func (d *DB) CreateProxySource(name, kind, url string, enabled bool, refresh time.Duration) (out proxyhub.Source, err error) {
	name = strings.TrimSpace(name)
	url = strings.TrimSpace(url)
	if name == "" || url == "" {
		return out, fmt.Errorf("%w: name and url are required", ErrProxySourceInvalid)
	}
	if err := proxyhub.ValidateSourceURL(url); err != nil {
		return out, fmt.Errorf("%w: %v", ErrProxySourceInvalid, err)
	}
	if kind != proxyhub.KindIPLocate {
		kind = proxyhub.KindCustom
	}
	if refresh < 60*time.Second {
		refresh = proxyhub.DefaultRefreshInterval
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM proxy_sources`).Scan(&n); err != nil {
		return out, err
	}
	if n >= MaxProxySources {
		return out, ErrProxySourceLimit
	}
	out, err = scanProxySource(d.QueryRow(`
INSERT INTO proxy_sources(name, kind, url, enabled, refresh_interval_seconds)
VALUES ($1,$2,$3,$4,$5)
RETURNING `+proxySourceCols, name, kind, url, enabled, int(refresh/time.Second)))
	return out, proxySourceWriteErr(err)
}

// SetProxySourceEnabled toggles a source. sql.ErrNoRows when it does not exist.
func (d *DB) SetProxySourceEnabled(id int64, enabled bool) error {
	return oneRow(d.Exec(`UPDATE proxy_sources SET enabled=$2 WHERE id=$1`, id, enabled))
}

// DeleteProxySource removes a source; candidates keep their rows with
// source_id set NULL (ON DELETE SET NULL).
func (d *DB) DeleteProxySource(id int64) error {
	return oneRow(d.Exec(`DELETE FROM proxy_sources WHERE id=$1`, id))
}

// ProxySourceFetchOutcome records the result of a fetch attempt.
type ProxySourceFetchOutcome struct {
	OK           bool
	ETag         string
	LastModified string
	Err          string
	ImportCount  int
}

// RecordProxySourceFetch updates a source's conditional-fetch bookkeeping. On a
// failed fetch it records the error but keeps etag/last_modified so the next
// attempt is still conditional and inventory is never wiped.
func (d *DB) RecordProxySourceFetch(id int64, o ProxySourceFetchOutcome) error {
	if o.OK {
		return oneRow(d.Exec(`
UPDATE proxy_sources
   SET etag=$2, last_modified=$3, last_fetch_at=now(), last_fetch_ok=true,
       last_fetch_err='', last_import_count=$4
 WHERE id=$1`, id, o.ETag, o.LastModified, o.ImportCount))
	}
	return oneRow(d.Exec(`
UPDATE proxy_sources
   SET last_fetch_at=now(), last_fetch_ok=false, last_fetch_err=$2
 WHERE id=$1`, id, o.Err))
}

// DueProxySources returns enabled sources whose refresh interval has elapsed.
func (d *DB) DueProxySources(now time.Time) ([]proxyhub.Source, error) {
	rows, err := d.Query(`
SELECT `+proxySourceCols+` FROM proxy_sources
 WHERE enabled
   AND (last_fetch_at IS NULL OR last_fetch_at <= $1 - make_interval(secs => refresh_interval_seconds))
 ORDER BY last_fetch_at NULLS FIRST, id`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proxyhub.Source{}
	for rows.Next() {
		s, err := scanProxySource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// --- candidates ---

const proxyCandidateCols = `id, source_id, scheme, host, port, status, latency_ms, tls_ok,
	observed_egress_ip, failure_reason, check_count, fail_count, last_checked_at, last_success_at,
	created_at, updated_at`

func scanProxyCandidate(row interface{ Scan(...any) error }) (proxyhub.Candidate, error) {
	var c proxyhub.Candidate
	var sourceID sql.NullInt64
	var latency sql.NullInt64
	var tlsOK sql.NullBool
	var checkedAt, successAt sql.NullTime
	err := row.Scan(&c.ID, &sourceID, &c.Scheme, &c.Host, &c.Port, &c.Status, &latency, &tlsOK,
		&c.ObservedEgressIP, &c.FailureReason, &c.CheckCount, &c.FailCount, &checkedAt, &successAt,
		&c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	if sourceID.Valid {
		c.SourceID = &sourceID.Int64
	}
	if latency.Valid {
		n := int(latency.Int64)
		c.LatencyMS = &n
	}
	if tlsOK.Valid {
		c.TLSOK = &tlsOK.Bool
	}
	if checkedAt.Valid {
		c.LastCheckedAt = &checkedAt.Time
	}
	if successAt.Valid {
		c.LastSuccessAt = &successAt.Time
	}
	return c, nil
}

// UpsertCandidates inserts endpoints, attributing them to sourceID (nil for an
// operator import). Existing endpoints keep their status and are only
// re-attributed to the source; a failed fetch therefore never deletes or
// resets inventory. It returns how many rows were newly inserted. The total is
// capped at MaxProxyCandidates.
func (d *DB) UpsertCandidates(sourceID *int64, eps []proxyhub.Endpoint) (inserted int, err error) {
	if len(eps) == 0 {
		return 0, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	var total int
	if err := tx.QueryRow(`SELECT count(*) FROM proxy_candidates`).Scan(&total); err != nil {
		return 0, err
	}
	for _, ep := range eps {
		if total >= MaxProxyCandidates {
			break
		}
		var wasInserted bool
		err := tx.QueryRow(`
INSERT INTO proxy_candidates(source_id, scheme, host, port)
VALUES ($1,$2,$3,$4)
ON CONFLICT (scheme, host, port)
  DO UPDATE SET source_id = COALESCE(EXCLUDED.source_id, proxy_candidates.source_id)
RETURNING (xmax = 0)`, sourceID, ep.Scheme, ep.Host, ep.Port).Scan(&wasInserted)
		if err != nil {
			return inserted, err
		}
		if wasInserted {
			inserted++
			total++
		}
	}
	return inserted, tx.Commit()
}

// ProxyCandidateFilter narrows a candidate listing.
type ProxyCandidateFilter struct {
	Status string // "" = any
	Scheme string // "" = any
	Search string // substring of host; "" = any
	Limit  int    // 0 = default 200, capped at 1000
	Offset int
}

// ListProxyCandidates returns candidates matching filter, newest first.
func (d *DB) ListProxyCandidates(f ProxyCandidateFilter) ([]proxyhub.Candidate, error) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if f.Scheme != "" {
		add("scheme = $%d", f.Scheme)
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		add("host ILIKE '%%' || $%d || '%%'", s)
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT ` + proxyCandidateCols + ` FROM proxy_candidates`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit, f.Offset)
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proxyhub.Candidate{}
	for rows.Next() {
		c, err := scanProxyCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetProxyCandidate returns one candidate, sql.ErrNoRows when it does not exist.
func (d *DB) GetProxyCandidate(id int64) (proxyhub.Candidate, error) {
	return scanProxyCandidate(d.QueryRow(`SELECT `+proxyCandidateCols+` FROM proxy_candidates WHERE id=$1`, id))
}

// ProxyStatusCounts returns the candidate count per status.
func (d *DB) ProxyStatusCounts() (map[string]int, error) {
	rows, err := d.Query(`SELECT status, count(*) FROM proxy_candidates GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// SetProxyCandidateStatus sets a candidate's status directly (operator
// disable/enable). sql.ErrNoRows when it does not exist.
func (d *DB) SetProxyCandidateStatus(id int64, status string) error {
	return oneRow(d.Exec(`UPDATE proxy_candidates SET status=$2 WHERE id=$1`, id, status))
}

// ClaimProxyCandidatesForValidation atomically selects up to limit candidates
// in one of statuses (and, for non-pending, not checked since olderThan) and
// flips them to 'validating', returning the claimed rows. The row lock + status
// flip in one statement means two scheduler ticks never validate the same
// candidate at once.
func (d *DB) ClaimProxyCandidatesForValidation(statuses []string, olderThan time.Time, limit int) ([]proxyhub.Candidate, error) {
	if len(statuses) == 0 || limit <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
UPDATE proxy_candidates SET status='validating'
 WHERE id IN (
   SELECT id FROM proxy_candidates
    WHERE status = ANY($1)
      AND (last_checked_at IS NULL OR last_checked_at <= $2)
    ORDER BY last_checked_at NULLS FIRST, id
    LIMIT $3
   FOR UPDATE SKIP LOCKED
 )
RETURNING `+proxyCandidateCols, statuses, olderThan, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proxyhub.Candidate{}
	for rows.Next() {
		c, err := scanProxyCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecordProxyValidation applies a validation result to a candidate and appends
// a health-check row, in one transaction. A quarantined result parks the
// candidate so it is never dialled again; otherwise the status becomes healthy
// or unhealthy. An operator-disabled candidate is left disabled.
func (d *DB) RecordProxyValidation(id int64, res proxyhub.ValidationResult) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	status := proxyhub.StatusUnhealthy
	switch {
	case res.Quarantine:
		status = proxyhub.StatusQuarantined
	case res.OK:
		status = proxyhub.StatusHealthy
	}

	var latency, tlsOK any
	if res.OK {
		latency = res.LatencyMS
	}
	if res.TLSOK != nil {
		tlsOK = *res.TLSOK
	}

	// Do not resurrect an operator-disabled candidate.
	if err := oneRow(tx.Exec(`
UPDATE proxy_candidates
   SET status = CASE WHEN status='disabled' THEN 'disabled' ELSE $2 END,
       latency_ms = $3,
       tls_ok = $4,
       observed_egress_ip = $5,
       failure_reason = $6,
       check_count = check_count + 1,
       fail_count = fail_count + CASE WHEN $7 THEN 0 ELSE 1 END,
       last_checked_at = now(),
       last_success_at = CASE WHEN $7 THEN now() ELSE last_success_at END
 WHERE id=$1`, id, status, latency, tlsOK, res.EgressIP, res.FailureReason, res.OK)); err != nil {
		return err
	}
	var hcLatency any
	if res.OK {
		hcLatency = res.LatencyMS
	}
	if _, err := tx.Exec(`
INSERT INTO proxy_health_checks(candidate_id, ok, latency_ms, protocol, tls_ok, egress_ip, failure_reason)
VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, res.OK, hcLatency, res.Protocol, tlsOK, res.EgressIP, res.FailureReason); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkStaleProxyCandidates flips healthy candidates not re-confirmed within
// threshold to 'stale'. Returns how many changed.
func (d *DB) MarkStaleProxyCandidates(threshold time.Duration) (int, error) {
	res, err := d.Exec(`
UPDATE proxy_candidates SET status='stale'
 WHERE status='healthy'
   AND (last_success_at IS NULL OR last_success_at <= now() - make_interval(secs => $1))`,
		int(threshold/time.Second))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ListProxyHealthChecks returns the most recent checks for a candidate.
func (d *DB) ListProxyHealthChecks(candidateID int64, limit int) ([]proxyhub.HealthCheck, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, candidate_id, checked_at, ok, latency_ms, protocol, tls_ok, egress_ip, failure_reason
  FROM proxy_health_checks WHERE candidate_id=$1 ORDER BY checked_at DESC, id DESC LIMIT $2`, candidateID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proxyhub.HealthCheck{}
	for rows.Next() {
		var h proxyhub.HealthCheck
		var latency sql.NullInt64
		var tlsOK sql.NullBool
		if err := rows.Scan(&h.ID, &h.CandidateID, &h.CheckedAt, &h.OK, &latency, &h.Protocol, &tlsOK, &h.EgressIP, &h.FailureReason); err != nil {
			return nil, err
		}
		if latency.Valid {
			n := int(latency.Int64)
			h.LatencyMS = &n
		}
		if tlsOK.Valid {
			h.TLSOK = &tlsOK.Bool
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// PruneProxyHealthChecks deletes health rows older than retention. Returns how
// many were removed.
func (d *DB) PruneProxyHealthChecks(retention time.Duration) (int, error) {
	res, err := d.Exec(`DELETE FROM proxy_health_checks WHERE checked_at <= now() - make_interval(secs => $1)`,
		int(retention/time.Second))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
