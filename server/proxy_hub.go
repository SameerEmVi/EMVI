package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SameerEmVi/emvi/db"
	"github.com/SameerEmVi/emvi/proxyhub"
)

// --- Proxy Hub API (operator only) ---
//
// Discover, import, validate and inventory PUBLIC proxy endpoints. A candidate
// here is untrusted: being "healthy" means reachable and speaking its protocol,
// never that it is approved to route an engagement. Routing stays gated by
// operator assignment and engagement scope, which this v1 does not wire into
// the egress path (deferred by design).
//
// These handlers never dial through EMVI's global egress proxy: the fetcher and
// validator connect directly (SSRF-guarded) so validation reflects the proxy
// itself, not EMVI's own egress path.

// proxyHubValidationTarget is the HTTPS endpoint the validator fetches to
// confirm reachability and read the observed egress IP. Operators may override
// it with a host they control.
var proxyHubValidationTarget = proxyhub.DefaultValidationTarget

func newProxyValidator() *proxyhub.Validator {
	v := proxyhub.NewValidator()
	v.Target = proxyHubValidationTarget
	return v
}

type proxySourceDTO struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	URL             string     `json:"url"`
	Enabled         bool       `json:"enabled"`
	RefreshSeconds  int        `json:"refresh_seconds"`
	LastFetchAt     *time.Time `json:"last_fetch_at"`
	LastFetchOK     *bool      `json:"last_fetch_ok"`
	LastFetchErr    string     `json:"last_fetch_err"`
	LastImportCount int        `json:"last_import_count"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

func proxySourceToDTO(s proxyhub.Source) proxySourceDTO {
	return proxySourceDTO{
		ID: s.ID, Name: s.Name, Kind: s.Kind, URL: s.URL, Enabled: s.Enabled,
		RefreshSeconds: int(s.RefreshInterval / time.Second),
		LastFetchAt:    s.LastFetchAt, LastFetchOK: s.LastFetchOK, LastFetchErr: s.LastFetchErr,
		LastImportCount: s.LastImportCount, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

type proxyCandidateDTO struct {
	ID               int64      `json:"id"`
	SourceID         *int64     `json:"source_id"`
	Scheme           string     `json:"scheme"`
	Host             string     `json:"host"`
	Port             int        `json:"port"`
	Status           string     `json:"status"`
	LatencyMS        *int       `json:"latency_ms"`
	TLSOK            *bool      `json:"tls_ok"`
	ObservedEgressIP string     `json:"observed_egress_ip"`
	FailureReason    string     `json:"failure_reason"`
	CheckCount       int        `json:"check_count"`
	FailCount        int        `json:"fail_count"`
	LastCheckedAt    *time.Time `json:"last_checked_at"`
	LastSuccessAt    *time.Time `json:"last_success_at"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

func proxyCandidateToDTO(c proxyhub.Candidate) proxyCandidateDTO {
	return proxyCandidateDTO{
		ID: c.ID, SourceID: c.SourceID, Scheme: c.Scheme, Host: c.Host, Port: c.Port, Status: c.Status,
		LatencyMS: c.LatencyMS, TLSOK: c.TLSOK, ObservedEgressIP: c.ObservedEgressIP, FailureReason: c.FailureReason,
		CheckCount: c.CheckCount, FailCount: c.FailCount, LastCheckedAt: c.LastCheckedAt, LastSuccessAt: c.LastSuccessAt,
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}

type proxyHealthCheckDTO struct {
	ID            int64     `json:"id"`
	CheckedAt     time.Time `json:"checked_at"`
	OK            bool      `json:"ok"`
	LatencyMS     *int      `json:"latency_ms"`
	Protocol      string    `json:"protocol"`
	TLSOK         *bool     `json:"tls_ok"`
	EgressIP      string    `json:"egress_ip"`
	FailureReason string    `json:"failure_reason"`
}

// proxyHubStoreErr answers an unexpected store error with a fixed message.
func proxyHubStoreErr(w http.ResponseWriter, err error) {
	log.Printf("[proxy-hub] store error: %v", err)
	writeErr(w, 500, "proxy hub store error")
}

// --- sources ---

func (s *Server) proxySourcesList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sources, err := pg.ListProxySources()
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	out := make([]proxySourceDTO, 0, len(sources))
	for _, src := range sources {
		out = append(out, proxySourceToDTO(src))
	}
	writeJSON(w, 200, map[string]any{"sources": out})
}

type proxySourceCreateReq struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	URL            string `json:"url"`
	Enabled        *bool  `json:"enabled"`
	RefreshSeconds int    `json:"refresh_seconds"`
}

func (s *Server) proxySourceCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req proxySourceCreateReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	enabled := req.Enabled == nil || *req.Enabled
	refresh := time.Duration(req.RefreshSeconds) * time.Second
	src, err := pg.CreateProxySource(req.Name, req.Kind, req.URL, enabled, refresh)
	switch {
	case err == nil:
		writeJSON(w, 200, proxySourceToDTO(src))
	case errors.Is(err, db.ErrProxySourceInvalid):
		writeErr(w, 400, err.Error())
	case errors.Is(err, db.ErrProxySourceDuplicate), errors.Is(err, db.ErrProxySourceLimit):
		writeErr(w, 409, err.Error())
	default:
		proxyHubStoreErr(w, err)
	}
}

type proxySourcePatchReq struct {
	Enabled *bool `json:"enabled"`
}

func (s *Server) proxySourcePatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad source id")
		return
	}
	var req proxySourcePatchReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enabled == nil {
		writeErr(w, 400, "nothing to update")
		return
	}
	if err := pg.SetProxySourceEnabled(id, *req.Enabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "source not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "enabled": *req.Enabled})
}

func (s *Server) proxySourceDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad source id")
		return
	}
	if err := pg.DeleteProxySource(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "source not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// proxySourceRefresh fetches a source now and imports its endpoints. A 304
// (unchanged) imports nothing and keeps inventory intact.
func (s *Server) proxySourceRefresh(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad source id")
		return
	}
	src, err := pg.GetProxySource(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "source not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	res := refreshProxySource(r.Context(), pg, src)
	if res.err != "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": res.err})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "not_modified": res.notModified,
		"parsed": res.parsed, "rejected": res.rejected, "imported": res.imported,
	})
}

// --- inventory ---

func (s *Server) proxyInventoryList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	f := db.ProxyCandidateFilter{
		Status: q.Get("status"),
		Scheme: q.Get("scheme"),
		Search: q.Get("search"),
	}
	if n := atoiDefault(q.Get("limit"), 0); n > 0 {
		f.Limit = n
	}
	if n := atoiDefault(q.Get("offset"), 0); n > 0 {
		f.Offset = n
	}
	cands, err := pg.ListProxyCandidates(f)
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	out := make([]proxyCandidateDTO, 0, len(cands))
	for _, c := range cands {
		out = append(out, proxyCandidateToDTO(c))
	}
	writeJSON(w, 200, map[string]any{"candidates": out})
}

type proxyImportReq struct {
	Text   string `json:"text"`   // newline-separated list
	Scheme string `json:"scheme"` // default scheme for prefix-less lines
}

// proxyInventoryImport imports operator-supplied endpoints (source_id NULL).
func (s *Server) proxyInventoryImport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req proxyImportReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	scheme := req.Scheme
	if scheme == "" {
		scheme = proxyhub.SchemeHTTP
	}
	eps, parsed, rejected := proxyhub.ParseList([]byte(req.Text), scheme)
	if parsed == 0 {
		writeErr(w, 400, "no valid endpoints found")
		return
	}
	imported, err := pg.UpsertCandidates(nil, eps)
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"parsed": parsed, "rejected": rejected, "imported": imported})
}

func (s *Server) proxyCandidateGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad candidate id")
		return
	}
	c, err := pg.GetProxyCandidate(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "candidate not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	checks, err := pg.ListProxyHealthChecks(id, 50)
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	hc := make([]proxyHealthCheckDTO, 0, len(checks))
	for _, h := range checks {
		hc = append(hc, proxyHealthCheckDTO{
			ID: h.ID, CheckedAt: h.CheckedAt, OK: h.OK, LatencyMS: h.LatencyMS,
			Protocol: h.Protocol, TLSOK: h.TLSOK, EgressIP: h.EgressIP, FailureReason: h.FailureReason,
		})
	}
	writeJSON(w, 200, map[string]any{"candidate": proxyCandidateToDTO(c), "health_checks": hc})
}

// proxyCandidateValidate validates one candidate now and records the result.
func (s *Server) proxyCandidateValidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad candidate id")
		return
	}
	c, err := pg.GetProxyCandidate(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "candidate not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := newProxyValidator().Validate(ctx, c.Endpoint())
	if err := pg.RecordProxyValidation(id, res); err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	updated, err := pg.GetProxyCandidate(id)
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	writeJSON(w, 200, proxyCandidateToDTO(updated))
}

func (s *Server) proxyCandidateDisable(w http.ResponseWriter, r *http.Request) {
	s.proxyCandidateSetStatus(w, r, proxyhub.StatusDisabled)
}

func (s *Server) proxyCandidateEnable(w http.ResponseWriter, r *http.Request) {
	s.proxyCandidateSetStatus(w, r, proxyhub.StatusPending)
}

func (s *Server) proxyCandidateSetStatus(w http.ResponseWriter, r *http.Request, status string) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad candidate id")
		return
	}
	if err := pg.SetProxyCandidateStatus(id, status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "candidate not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "status": status})
}

// --- promotion to the egress pool (Phase 5) ---
//
// Promotion is the one bridge from the Proxy Hub inventory to EMVI's actual
// egress path. Discovery and validation never route engagement traffic on
// their own: "healthy" means only reachable and speaking its protocol. An
// operator promotes a healthy candidate into the global egress proxy pool
// (db.proxy_pool), which is the existing, tested mechanism that drives the
// recording proxy's upstream, the browser MCP and the agent rebuild. The pool
// entry is a copy taken at promotion time; it is owned by the proxy pool
// thereafter (deactivate or delete it there), and later inventory changes do
// not touch it.

type proxyPromoteReq struct {
	Label string `json:"label"`
	// Activate makes the new entry the global egress proxy immediately.
	Activate bool `json:"activate"`
}

// proxyCandidateAddress builds the proxy_pool address for a candidate. The Hub
// stores no credentials, so the address is scheme://host:port. socks4 is
// refused: the global egress proxy supports only http, https and socks5.
func proxyCandidateAddress(c proxyhub.Candidate) (string, error) {
	switch c.Scheme {
	case proxyhub.SchemeHTTP, proxyhub.SchemeHTTPS, proxyhub.SchemeSOCKS5:
	default:
		return "", fmt.Errorf("the egress proxy pool does not support %s proxies", c.Scheme)
	}
	raw := c.Scheme + "://" + net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	return db.NormalizeProxyAddress(raw)
}

// proxyCandidatePromote copies a healthy candidate into the egress proxy pool
// and, when asked, activates it as the global egress proxy. Creating the pool
// entry is all or nothing; activation that follows is applied best effort and
// reported in the entry's "applied" field (or activate_error when it failed,
// in which case the entry still exists, inactive).
func (s *Server) proxyCandidatePromote(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad candidate id")
		return
	}
	var req proxyPromoteReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c, err := pg.GetProxyCandidate(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "candidate not found")
			return
		}
		proxyHubStoreErr(w, err)
		return
	}
	if c.Status != proxyhub.StatusHealthy {
		writeErr(w, 409, "only a healthy candidate can be promoted to the egress pool")
		return
	}
	address, err := proxyCandidateAddress(c)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = fmt.Sprintf("Proxy Hub %s:%d", c.Host, c.Port)
	}
	entry, err := pg.CreateProxyPoolEntry(label, address, true)
	if err != nil {
		proxyPoolWriteErr(w, err)
		return
	}
	out := proxyPoolEntryDTO(entry)
	if !req.Activate {
		writeJSON(w, 200, map[string]any{"entry": out})
		return
	}
	activated, applied, err := s.m.ActivateProxyPoolEntry(entry.ID)
	if err != nil {
		// The entry was created; report it (inactive) with the reason so the
		// operator can retry activation from the proxy pool.
		writeJSON(w, 200, map[string]any{"entry": out, "activate_error": err.Error()})
		return
	}
	applied.Agents = s.rebuildAgentsForProxy()
	out = proxyPoolEntryDTO(activated)
	out.Applied = &applied
	writeJSON(w, 200, map[string]any{"entry": out})
}

// proxyHealthOverview returns inventory statistics and a source summary.
func (s *Server) proxyHealthOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	counts, err := pg.ProxyStatusCounts()
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	sources, err := pg.ListProxySources()
	if err != nil {
		proxyHubStoreErr(w, err)
		return
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	srcOut := make([]proxySourceDTO, 0, len(sources))
	for _, src := range sources {
		srcOut = append(srcOut, proxySourceToDTO(src))
	}
	var activeEgress proxyEgressStatus
	if s.proxyGuard != nil {
		activeEgress = s.proxyGuard.snapshot()
	} else {
		activeEgress = proxyEgressStatus{State: proxyEgressNone}
	}
	writeJSON(w, 200, map[string]any{
		"total":         total,
		"active_egress": activeEgress,
		"by_status": map[string]int{
			proxyhub.StatusPending:     counts[proxyhub.StatusPending],
			proxyhub.StatusValidating:  counts[proxyhub.StatusValidating],
			proxyhub.StatusHealthy:     counts[proxyhub.StatusHealthy],
			proxyhub.StatusUnhealthy:   counts[proxyhub.StatusUnhealthy],
			proxyhub.StatusStale:       counts[proxyhub.StatusStale],
			proxyhub.StatusQuarantined: counts[proxyhub.StatusQuarantined],
			proxyhub.StatusDisabled:    counts[proxyhub.StatusDisabled],
		},
		"sources": srcOut,
	})
}
