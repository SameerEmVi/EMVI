package server

import (
	"context"
	"strings"
	"testing"
)

// The egress guard probes the active promoted proxy each tick. After
// proxyGuardDeadThreshold consecutive failures it fails over to the next live
// promoted proxy; with none available it halts fail-closed — the dead proxy
// stays the global proxy (traffic errors out) rather than reverting to direct.
func TestProxyEgressGuard(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() { pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-guard-%'`) }
	clean()
	t.Cleanup(func() {
		_ = s.m.SetGlobalProxy("")
		clean()
	})

	ctx := context.Background()

	t.Run("failover to a live proxy", func(t *testing.T) {
		clean()
		dead, err := pg.CreateProxyPoolEntry("t-guard-dead", "http://dead.guard.example:3128", true)
		if err != nil {
			t.Fatal(err)
		}
		good, err := pg.CreateProxyPoolEntry("t-guard-good", "http://good.guard.example:3128", true)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.m.ActivateProxyPoolEntry(dead.ID); err != nil {
			t.Fatal(err)
		}

		g := newProxyEgressGuard()
		g.probe = func(_ context.Context, url string) (bool, string, int64) {
			if strings.Contains(url, "good.guard") {
				return true, "203.0.113.9", 12
			}
			return false, "", 0
		}
		// Below the threshold: degraded, still the dead proxy, not switched.
		for i := 1; i < proxyGuardDeadThreshold; i++ {
			g.run(ctx, s)
			if st := g.snapshot(); st.State != proxyEgressDegraded || st.FailStreak != i {
				t.Fatalf("probe %d: state=%s streak=%d, want degraded/%d", i, st.State, st.FailStreak, i)
			}
			if s.m.GlobalProxy() != dead.Address {
				t.Fatalf("switched too early: global proxy = %q", s.m.GlobalProxy())
			}
		}
		// Threshold reached: fail over to the live proxy.
		g.run(ctx, s)
		st := g.snapshot()
		if st.State != proxyEgressHealthy || st.EntryID != good.ID {
			t.Fatalf("after threshold: state=%s entry=%d, want healthy/%d (%s)", st.State, st.EntryID, good.ID, st.Message)
		}
		if s.m.GlobalProxy() != good.Address {
			t.Fatalf("global proxy did not fail over: %q", s.m.GlobalProxy())
		}
		if e, _ := pg.GetProxyPoolEntry(good.ID); !e.Active || e.LastCheckOK == nil || !*e.LastCheckOK {
			t.Fatalf("good entry not active/healthy after failover: %+v", e)
		}
	})

	t.Run("halt fail-closed when nothing to fail over to", func(t *testing.T) {
		clean()
		_ = s.m.SetGlobalProxy("")
		only, err := pg.CreateProxyPoolEntry("t-guard-only", "http://only.guard.example:3128", true)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.m.ActivateProxyPoolEntry(only.ID); err != nil {
			t.Fatal(err)
		}
		g := newProxyEgressGuard()
		g.probe = func(_ context.Context, _ string) (bool, string, int64) { return false, "", 0 }
		for i := 0; i < proxyGuardDeadThreshold; i++ {
			g.run(ctx, s)
		}
		st := g.snapshot()
		if st.State != proxyEgressHalted {
			t.Fatalf("state = %s, want halted (%s)", st.State, st.Message)
		}
		// Fail-closed: the dead proxy stays pinned, egress never goes direct.
		if s.m.GlobalProxy() != only.Address {
			t.Fatalf("halt must not clear the proxy (would go direct): global proxy = %q", s.m.GlobalProxy())
		}
		if e, _ := pg.GetProxyPoolEntry(only.ID); !e.Active {
			t.Fatal("halted entry should remain active (pinned, fail-closed)")
		}
	})

	t.Run("unmanaged global proxy is reported, not touched", func(t *testing.T) {
		clean()
		if err := s.m.SetGlobalProxy("http://manual.guard.example:3128"); err != nil {
			t.Fatal(err)
		}
		g := newProxyEgressGuard()
		probed := false
		g.probe = func(_ context.Context, _ string) (bool, string, int64) { probed = true; return false, "", 0 }
		g.run(ctx, s)
		if st := g.snapshot(); st.State != proxyEgressUnmanaged {
			t.Fatalf("state = %s, want unmanaged", st.State)
		}
		if probed {
			t.Fatal("guard must not probe a manually-set (unmanaged) proxy")
		}
		if s.m.GlobalProxy() != "http://manual.guard.example:3128" {
			t.Fatalf("guard altered the manual proxy: %q", s.m.GlobalProxy())
		}
	})
}
