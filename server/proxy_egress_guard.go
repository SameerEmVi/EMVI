package server

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/SameerEmVi/emvi/db"
	"github.com/SameerEmVi/emvi/traffic"
)

// Active egress proxy health guard.
//
// A promoted proxy that an operator activates becomes the global egress proxy —
// the path real target/attack traffic goes out through. Inventory validation
// keeps the *catalogue* fresh, but says nothing about the one proxy actually in
// use right now. This guard closes that gap: on its own fixed ~60s ticker —
// independent of the (potentially slow) inventory-validation batch, so a large
// inventory never stretches detection — it probes the active promoted proxy,
// and when it dies it protects the operator.
//
// Safety posture for a red-team tool: a dead egress proxy must NEVER silently
// fall back to direct egress (that would leak the operator's real IP). So on
// death the guard either fails over to another *live* promoted proxy, or —
// when none is available — halts fail-closed: it leaves the dead proxy pinned
// as the global proxy so traffic errors out instead of going direct, and
// raises a loud alert for the operator to promote a replacement.
//
// The guard only governs proxies that came through the pool (an active
// proxy_pool entry). A global proxy an operator typed by hand in Settings is
// reported as "unmanaged" and left untouched.

const (
	// proxyGuardTick is the guard's own fixed cadence. It runs on a dedicated
	// goroutine so the inventory-validation batch can never stretch it.
	proxyGuardTick = 60 * time.Second
	// proxyGuardDeadThreshold is how many consecutive failed probes mark the
	// active proxy dead and trigger failover. At the 60s tick that is ~3 min.
	proxyGuardDeadThreshold = 3
	// proxyGuardProbeTimeout bounds a single liveness probe.
	proxyGuardProbeTimeout = 10 * time.Second
)

// Egress guard states (also the API contract; keep in step with the web type).
const (
	proxyEgressNone      = "none"      // no egress proxy; target traffic goes out directly
	proxyEgressUnmanaged = "unmanaged" // a global proxy is set, but not from the pool: not guarded here
	proxyEgressHealthy   = "healthy"   // active promoted proxy answered its last probe
	proxyEgressDegraded  = "degraded"  // active promoted proxy is failing, not yet past the dead threshold
	proxyEgressHalted    = "halted"    // active proxy dead and no live failover; egress fails closed (never direct)
)

// proxyEgressStatus is the guard's last assessment, surfaced in /api/proxy/health.
type proxyEgressStatus struct {
	State         string     `json:"state"`
	EntryID       int64      `json:"entry_id,omitempty"`
	Label         string     `json:"label,omitempty"`
	EgressIP      string     `json:"egress_ip,omitempty"`
	LatencyMS     int64      `json:"latency_ms,omitempty"`
	FailStreak    int        `json:"fail_streak"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	LastOKAt      *time.Time `json:"last_ok_at,omitempty"`
	Message       string     `json:"message,omitempty"`
}

type proxyEgressGuard struct {
	mu       sync.Mutex
	status   proxyEgressStatus
	activeID int64 // the entry the fail streak is counted against
	lastOKAt *time.Time
	// probe is the liveness probe; a field so tests can stub it.
	probe func(ctx context.Context, proxyURL string) (ok bool, ip string, latencyMS int64)
}

func newProxyEgressGuard() *proxyEgressGuard {
	return &proxyEgressGuard{
		status: proxyEgressStatus{State: proxyEgressNone},
		probe:  probeProxyEgress,
	}
}

// runLoop probes the active egress proxy on the guard's own fixed ticker until
// ctx is done. Started once from server New(), independent of the Proxy Hub
// scheduler, so a slow inventory-validation pass can never delay detection.
func (g *proxyEgressGuard) runLoop(ctx context.Context, s *Server) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	t := time.NewTicker(proxyGuardTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.run(ctx, s)
		}
	}
}

// snapshot returns the last assessment for the API (safe copy).
func (g *proxyEgressGuard) snapshot() proxyEgressStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.status
}

// run performs one guard pass. Called once per scheduler tick, first, so
// liveness is checked before the heavier inventory work.
func (g *proxyEgressGuard) run(ctx context.Context, s *Server) {
	pg := s.m.pg
	if pg == nil {
		return
	}
	active, err := pg.ActiveProxyPoolEntry()
	if err != nil {
		log.Printf("[proxy-guard] read active entry: %v", err)
		return
	}
	now := time.Now()
	if active == nil {
		// No pool-managed egress proxy. Report whether a manual one is set.
		state := proxyEgressNone
		msg := "no egress proxy is active — target traffic goes out directly"
		if s.m.GlobalProxy() != "" {
			state = proxyEgressUnmanaged
			msg = "a global proxy is set outside the pool; its liveness is not guarded here"
		}
		g.mu.Lock()
		g.activeID = 0
		g.status = proxyEgressStatus{State: state, LastCheckedAt: &now, LastOKAt: g.lastOKAt, Message: msg}
		g.mu.Unlock()
		return
	}

	ok, ip, latency := g.probe(ctx, active.Address)
	if err := pg.RecordProxyPoolCheck(active.ID, ok, ip); err != nil {
		log.Printf("[proxy-guard] record check id=%d: %v", active.ID, err)
	}

	g.mu.Lock()
	if g.activeID != active.ID {
		// The active entry changed (operator activation or a prior failover):
		// start a fresh streak against it.
		g.activeID = active.ID
		g.status.FailStreak = 0
	}
	if ok {
		g.lastOKAt = &now
		g.status = proxyEgressStatus{
			State: proxyEgressHealthy, EntryID: active.ID, Label: active.Label,
			EgressIP: ip, LatencyMS: latency, FailStreak: 0,
			LastCheckedAt: &now, LastOKAt: &now,
		}
		g.mu.Unlock()
		return
	}
	streak := g.status.FailStreak + 1
	g.status = proxyEgressStatus{
		State: proxyEgressDegraded, EntryID: active.ID, Label: active.Label,
		FailStreak: streak, LastCheckedAt: &now, LastOKAt: g.lastOKAt,
		Message: "active egress proxy is not responding",
	}
	g.mu.Unlock()

	log.Printf("[proxy-guard] active egress proxy %q failed liveness probe (%d/%d)", active.Label, streak, proxyGuardDeadThreshold)
	if streak < proxyGuardDeadThreshold {
		return
	}
	g.failover(ctx, s, active)
}

// failover switches to the next live, enabled, non-active promoted proxy. When
// none passes, it halts fail-closed: the dead proxy stays pinned (so traffic
// errors instead of going direct) and the operator is alerted.
func (g *proxyEgressGuard) failover(ctx context.Context, s *Server, dead *db.ProxyPoolEntry) {
	entries, err := s.m.pg.ListProxyPool()
	if err != nil {
		log.Printf("[proxy-guard] list pool for failover: %v", err)
		return
	}
	now := time.Now()
	for _, e := range entries {
		if !e.Enabled || e.Active || e.ID == dead.ID {
			continue
		}
		ok, ip, latency := g.probe(ctx, e.Address)
		if err := s.m.pg.RecordProxyPoolCheck(e.ID, ok, ip); err != nil {
			log.Printf("[proxy-guard] record failover-candidate check id=%d: %v", e.ID, err)
		}
		if !ok {
			continue
		}
		if _, _, err := s.m.ActivateProxyPoolEntry(e.ID); err != nil {
			log.Printf("[proxy-guard] activate failover entry id=%d: %v", e.ID, err)
			continue
		}
		s.rebuildAgentsForProxy()
		log.Printf("[proxy-guard] active egress proxy %q is dead — failed over to %q", dead.Label, e.Label)
		g.mu.Lock()
		g.activeID = e.ID
		g.lastOKAt = &now
		g.status = proxyEgressStatus{
			State: proxyEgressHealthy, EntryID: e.ID, Label: e.Label,
			EgressIP: ip, LatencyMS: latency, FailStreak: 0,
			LastCheckedAt: &now, LastOKAt: &now,
			Message: "failed over from a dead proxy",
		}
		g.mu.Unlock()
		return
	}

	// Nothing live to fail over to: halt fail-closed. Do NOT clear the global
	// proxy — that would send traffic direct and leak the operator's real IP.
	log.Printf("[proxy-guard] CRITICAL: active egress proxy %q is dead and no live promoted proxy is available; egress is HALTED (fail-closed, traffic will not go direct). Promote and activate another proxy.", dead.Label)
	g.mu.Lock()
	g.status = proxyEgressStatus{
		State: proxyEgressHalted, EntryID: dead.ID, Label: dead.Label,
		FailStreak: g.status.FailStreak, LastCheckedAt: &now, LastOKAt: g.lastOKAt,
		Message: "no live proxy to fail over to — egress is failing closed (not direct); promote another proxy",
	}
	g.mu.Unlock()
}

// probeProxyEgress fetches the egress-IP target through proxyURL only (never
// through EMVI's own egress), so it reflects that proxy's own liveness. It
// returns ok=false on any error and never surfaces the proxy address.
func probeProxyEgress(ctx context.Context, proxyURL string) (ok bool, ip string, latencyMS int64) {
	pu, err := traffic.ValidateProxyURL(proxyURL)
	if err != nil {
		return false, "", 0
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	cctx, cancel := context.WithTimeout(ctx, proxyGuardProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, globalProxyTestURL, nil)
	if err != nil {
		return false, "", 0
	}
	start := time.Now()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return false, "", 0
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	latencyMS = time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusOK {
		return false, "", latencyMS
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(string(body))); err == nil {
		ip = addr.String()
	}
	return true, ip, latencyMS
}
