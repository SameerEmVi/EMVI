package server

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/SameerEmVi/emvi/db"
	"github.com/SameerEmVi/emvi/proxyhub"
)

// Proxy Hub background scheduler. On each tick it refreshes due sources,
// validates pending and due-for-revalidation candidates through a bounded
// worker pool, marks healthy-but-unconfirmed candidates stale, and prunes old
// health history. Steps run one at a time on a single goroutine, so two passes
// never overlap, and each pass is bounded so a large inventory cannot make a
// tick run away.
const (
	proxyHubTick         = 60 * time.Second
	proxyHubBatchPending = 200
	proxyHubBatchReval   = 100
	proxyHubConcurrency  = proxyhub.DefaultValidateConcurrency
	proxyHubStuckAfter   = 10 * time.Minute
	proxyHubHealthRetain = 7 * 24 * time.Hour
	proxyHubPruneEvery   = 24 * time.Hour
	schedKeyProxySeeded  = "proxyhub_seeded"
)

type proxyHubScheduler struct {
	s         *Server
	pg        *db.DB
	tick      time.Duration
	lastPrune time.Time
}

func newProxyHubScheduler(s *Server) *proxyHubScheduler {
	return &proxyHubScheduler{s: s, pg: s.m.pg, tick: proxyHubTick}
}

// Run loops until ctx is done. Started once from server New.
func (p *proxyHubScheduler) Run(ctx context.Context) {
	if p.pg == nil {
		return
	}
	p.seedDefaultSource()
	t := time.NewTicker(p.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.step(ctx)
		}
	}
}

// seedDefaultSource installs the IPLocate all-proxies source once. It is gated
// by a persisted flag so deleting the source does not resurrect it on restart.
func (p *proxyHubScheduler) seedDefaultSource() {
	if v, _ := p.pg.GetSchedState(schedKeyProxySeeded); v != "" {
		return
	}
	if _, err := p.pg.CreateProxySource("IPLocate all-proxies", proxyhub.KindIPLocate,
		proxyhub.IPLocateAllProxiesURL, true, proxyhub.DefaultRefreshInterval); err != nil {
		log.Printf("[proxy-hub] seed default source: %v", err)
	}
	_ = p.pg.SetSchedState(schedKeyProxySeeded, time.Now().UTC().Format(time.RFC3339))
}

func (p *proxyHubScheduler) step(ctx context.Context) {
	// Guard the active egress proxy first, so a dead one is caught (and failed
	// over / halted) before the heavier inventory work on this tick.
	if p.s.proxyGuard != nil {
		p.s.proxyGuard.run(ctx, p.s)
	}
	p.refreshDueSources(ctx)
	p.validateBatch(ctx)
	if n, err := p.pg.MarkStaleProxyCandidates(proxyhub.DefaultStaleThreshold); err == nil && n > 0 {
		log.Printf("[proxy-hub] marked %d candidate(s) stale", n)
	}
	if time.Since(p.lastPrune) >= proxyHubPruneEvery {
		if n, err := p.pg.PruneProxyHealthChecks(proxyHubHealthRetain); err == nil {
			p.lastPrune = time.Now()
			if n > 0 {
				log.Printf("[proxy-hub] pruned %d old health check(s)", n)
			}
		}
	}
}

func (p *proxyHubScheduler) refreshDueSources(ctx context.Context) {
	sources, err := p.pg.DueProxySources(time.Now())
	if err != nil {
		return
	}
	for _, src := range sources {
		if ctx.Err() != nil {
			return
		}
		res := refreshProxySource(ctx, p.pg, src)
		if res.err != "" {
			log.Printf("[proxy-hub] source %q fetch failed: %s", src.Name, res.err)
		} else if !res.notModified {
			log.Printf("[proxy-hub] source %q: parsed=%d rejected=%d imported=%d", src.Name, res.parsed, res.rejected, res.imported)
		}
	}
}

// validateBatch claims pending and due-for-revalidation candidates and probes
// them with a bounded worker pool.
func (p *proxyHubScheduler) validateBatch(ctx context.Context) {
	now := time.Now()
	claimed, err := p.pg.ClaimProxyCandidatesForValidation([]string{proxyhub.StatusPending}, now, proxyHubBatchPending)
	if err != nil {
		log.Printf("[proxy-hub] claim pending: %v", err)
	}
	// Revalidate healthy/unhealthy/stale not checked within the interval, and
	// reclaim 'validating' rows stuck past the crash-recovery threshold.
	reval, err := p.pg.ClaimProxyCandidatesForValidation(
		[]string{proxyhub.StatusHealthy, proxyhub.StatusUnhealthy, proxyhub.StatusStale},
		now.Add(-proxyhub.DefaultRevalidateInterval), proxyHubBatchReval)
	if err != nil {
		log.Printf("[proxy-hub] claim reval: %v", err)
	}
	stuck, err := p.pg.ClaimProxyCandidatesForValidation([]string{proxyhub.StatusValidating}, now.Add(-proxyHubStuckAfter), proxyHubBatchReval)
	if err != nil {
		log.Printf("[proxy-hub] claim stuck: %v", err)
	}
	batch := append(append(claimed, reval...), stuck...)
	if len(batch) == 0 {
		return
	}
	v := newProxyValidator()
	proxyhub.RunPool(ctx, proxyHubConcurrency, batch, func(ctx context.Context, c proxyhub.Candidate) {
		res := v.Validate(ctx, c.Endpoint())
		if err := p.pg.RecordProxyValidation(c.ID, res); err != nil {
			log.Printf("[proxy-hub] record validation id=%d: %v", c.ID, err)
		}
	})
}

// --- shared refresh (used by the scheduler and the manual refresh handler) ---

type proxyRefreshResult struct {
	notModified bool
	parsed      int
	rejected    int
	imported    int
	err         string // "" on success
}

// refreshProxySource fetches a source and imports its endpoints incrementally.
// A failed fetch records the error and leaves inventory untouched; a 304
// imports nothing. The source's conditional-fetch bookkeeping is always
// updated.
func refreshProxySource(ctx context.Context, pg *db.DB, src proxyhub.Source) proxyRefreshResult {
	fr, err := proxyhub.NewFetcher().Fetch(ctx, src)
	if err != nil {
		reason := fetchReason(err)
		_ = pg.RecordProxySourceFetch(src.ID, db.ProxySourceFetchOutcome{OK: false, Err: reason})
		return proxyRefreshResult{err: reason}
	}
	if fr.NotModified {
		_ = pg.RecordProxySourceFetch(src.ID, db.ProxySourceFetchOutcome{
			OK: true, ETag: fr.ETag, LastModified: fr.LastModified, ImportCount: 0,
		})
		return proxyRefreshResult{notModified: true}
	}
	eps, parsed, rejected := proxyhub.ParseList(fr.Body, proxyhub.DefaultSchemeForKind(src.Kind))
	imported, err := pg.UpsertCandidates(&src.ID, eps)
	if err != nil {
		log.Printf("[proxy-hub] import source %q: %v", src.Name, err)
		return proxyRefreshResult{err: "import failed", parsed: parsed, rejected: rejected}
	}
	_ = pg.RecordProxySourceFetch(src.ID, db.ProxySourceFetchOutcome{
		OK: true, ETag: fr.ETag, LastModified: fr.LastModified, ImportCount: imported,
	})
	return proxyRefreshResult{parsed: parsed, rejected: rejected, imported: imported}
}

// fetchReason classifies a fetch error into a short message that never echoes
// the source URL (which may be an internal address an operator typed).
func fetchReason(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not a public address") || strings.Contains(msg, "private"):
		return "source resolves to a non-public address"
	case strings.Contains(msg, "must be http") || strings.Contains(msg, "no host") || strings.Contains(msg, "credentials"):
		return "source URL is invalid"
	case strings.Contains(msg, "context deadline") || strings.Contains(msg, "timeout") || strings.Contains(msg, "Timeout"):
		return "source fetch timed out"
	case strings.Contains(msg, "no such host"):
		return "source host does not resolve"
	case strings.Contains(msg, "refused"):
		return "source connection refused"
	case strings.Contains(msg, "HTTP "):
		// Our own "source returned HTTP NNN" message is safe to surface.
		if i := strings.Index(msg, "HTTP "); i >= 0 {
			return "source returned " + msg[i:]
		}
	case strings.Contains(msg, "exceeds"):
		return "source list is too large"
	case strings.Contains(msg, "too many redirects"):
		return "source has too many redirects"
	}
	return "source fetch failed"
}
