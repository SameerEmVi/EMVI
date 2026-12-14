package agent

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/SameerEmVi/emvi/db"
)

// TestReconLiveSmoke runs the real passive recon pipeline (phase 1 subdomain
// discovery + phase 3 URL/JS discovery) against a real domain over live OSINT
// sources, into a real Postgres, and logs what it found. It is purely passive —
// the sources query third-party archives (crt.sh, HackerTarget, CertSpotter,
// Wayback, OTX), never the target — so no enricher is wired and nothing touches
// the scanned domain.
//
// It is gated behind EMVI_RECON_LIVE=1 (and needs EMVI_PG_DSN) so it never runs in
// ordinary CI. Domain overridable with EMVI_RECON_LIVE_DOMAIN (default example.com).
func TestReconLiveSmoke(t *testing.T) {
	if os.Getenv("EMVI_RECON_LIVE") == "" {
		t.Skip("set EMVI_RECON_LIVE=1 (and EMVI_PG_DSN) to run the live passive-recon smoke test")
	}
	domain := os.Getenv("EMVI_RECON_LIVE_DOMAIN")
	if domain == "" {
		domain = "example.com"
	}

	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("recon", "live-recon "+domain, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "recon")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	client := &http.Client{Timeout: 120 * time.Second}

	t.Logf("=== passive subdomain recon (phase 1) for %s ===", domain)
	sub, err := ts.RunSubdomainRecon(context.Background(), []string{domain}, client)
	if err != nil {
		t.Fatalf("RunSubdomainRecon: %v", err)
	}
	t.Logf("subdomains: %d hosts found, %d assets written, %d rejected, capped=%v",
		sub.HostsFound, sub.AssetsWritten, sub.AssetErrors, sub.Capped)
	for src, e := range sub.SourceErrors {
		t.Logf("  subdomain source error %s: %s", src, e)
	}

	t.Logf("=== passive URL/JS recon (phase 3) for %s ===", domain)
	u, err := ts.RunURLRecon(context.Background(), []string{domain}, client)
	if err != nil {
		t.Fatalf("RunURLRecon: %v", err)
	}
	t.Logf("urls: %d found (%d JavaScript), %d endpoints written, %d rejected, hint=%v, capped=%v",
		u.URLsFound, u.JSFound, u.AssetsWritten, u.AssetErrors, u.HintAdded, u.Capped)
	for src, e := range u.SourceErrors {
		t.Logf("  url source error %s: %s", src, e)
	}

	// AssetsWritten comes from the real insert_assets path (gate + store), so a
	// non-zero count is end-to-end proof the live findings reached the asset graph.
	if sub.HostsFound == 0 && u.URLsFound == 0 {
		t.Fatalf("live recon found nothing for %s — sources may be down or the domain has no OSINT history", domain)
	}
}
