package agent

import (
	"context"
	"net/http"
	"testing"

	"github.com/SameerEmVi/emvi/db"
	"github.com/SameerEmVi/emvi/recon"
)

// fakeReconSource is an injectable recon.Source that returns a fixed host for any
// domain, so the driver's DB write path can be tested without network I/O.
type fakeReconSource struct{ host string }

func (fakeReconSource) Name() string { return "fake" }
func (f fakeReconSource) Enumerate(context.Context, *http.Client, string) ([]string, error) {
	return []string{f.host}, nil
}

// RunSubdomainRecon (PG): a discovered in-domain subdomain is registered as a
// subdomain asset through the real insert_assets path, attributed to the task.
func TestRunSubdomainReconInsertsAssets(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("recon", "recon-seed.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain IN ('recon-seed.example.com','api.recon-seed.example.com')`)
	})

	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "recon")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	// Wire a recording enricher so the phase-2 hand-off can be asserted without a
	// real resolver or any network I/O.
	enr := &fakeEnrich{}
	ts.SetEnrich(enr)

	src := fakeReconSource{host: "api.recon-seed.example.com"}
	sum, err := ts.RunSubdomainRecon(context.Background(),
		[]string{"recon-seed.example.com"}, nil, src)
	if err != nil {
		t.Fatalf("RunSubdomainRecon: %v", err)
	}

	if sum.HostsFound != 1 {
		t.Fatalf("HostsFound = %d, want 1", sum.HostsFound)
	}
	if sum.AssetsWritten != 1 || sum.AssetErrors != 0 {
		t.Fatalf("assets written/errors = %d/%d, want 1/0 (summary %+v)", sum.AssetsWritten, sum.AssetErrors, sum)
	}

	// Phase 2: the written subdomain is handed to the enrich engine — a DNS resolve
	// (via the insert path's triggerEnrichment) and an HTTP probe of its https URL.
	if sum.DNSQueued != 1 || sum.ProbesQueued != 1 {
		t.Fatalf("enrichment queued dns/probes = %d/%d, want 1/1 (summary %+v)", sum.DNSQueued, sum.ProbesQueued, sum)
	}
	if len(enr.resolved) != 1 || enr.resolved[0] != "api.recon-seed.example.com" {
		t.Fatalf("resolved %v, want [api.recon-seed.example.com]", enr.resolved)
	}
	if len(enr.probed) != 1 || enr.probed[0] != "https://api.recon-seed.example.com/" {
		t.Fatalf("probed %v, want [https://api.recon-seed.example.com/]", enr.probed)
	}

	var n int
	if err := d.QueryRow(
		`SELECT count(*) FROM assets WHERE type='subdomain' AND domain='api.recon-seed.example.com'`).
		Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("subdomain assets for api.recon-seed.example.com = %d, want 1", n)
	}
}

// Keep recon import referenced even if the assertions above change.
var _ recon.Source = fakeReconSource{}
