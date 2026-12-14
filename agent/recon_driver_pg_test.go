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

// fakeURLSource is an injectable recon.URLSource returning fixed URLs for any
// domain, so RunURLRecon's DB write + hint path can be tested without network I/O.
type fakeURLSource struct{ urls []string }

func (fakeURLSource) Name() string { return "fake_urls" }
func (f fakeURLSource) EnumerateURLs(context.Context, *http.Client, string) ([]string, error) {
	return f.urls, nil
}

// RunURLRecon (PG): discovered in-domain URLs are registered as endpoint assets
// through the real insert_assets path, JS is classified, and a planner hint is
// recorded so the LLM also reviews them (the hybrid the operator asked for).
func TestRunURLReconInsertsEndpointsAndHint(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("recon", "url-seed.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "recon")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	// Wire a recording enricher so the active endpoint-probe hand-off can be
	// asserted without a real resolver or any network I/O.
	enr := &fakeEnrich{}
	ts.SetEnrich(enr)

	// Two in-domain URLs (one JS) plus one out-of-domain URL that must be dropped.
	src := fakeURLSource{urls: []string{
		"https://app.url-seed.example.com/main.js",
		"https://api.url-seed.example.com/v1/login",
		"https://evil.example/x",
	}}
	sum, err := ts.RunURLRecon(context.Background(), []string{"url-seed.example.com"}, nil, src)
	if err != nil {
		t.Fatalf("RunURLRecon: %v", err)
	}

	if sum.URLsFound != 2 {
		t.Fatalf("URLsFound = %d, want 2 (out-of-domain dropped) (summary %+v)", sum.URLsFound, sum)
	}
	if sum.JSFound != 1 {
		t.Fatalf("JSFound = %d, want 1", sum.JSFound)
	}
	if sum.AssetsWritten != 2 || sum.AssetErrors != 0 {
		t.Fatalf("endpoints written/errors = %d/%d, want 2/0 (summary %+v)", sum.AssetsWritten, sum.AssetErrors, sum)
	}
	if !sum.HintAdded {
		t.Fatalf("planner hint was not recorded (summary %+v)", sum)
	}

	// Active hand-off: each written endpoint is handed to the enrich engine for a
	// live probe that fills its status_code/content_length (passive discovery
	// leaves them NULL). Both in-domain endpoints are under the cap, so both queue.
	if sum.ProbesQueued != 2 {
		t.Fatalf("endpoint probes queued = %d, want 2 (summary %+v)", sum.ProbesQueued, sum)
	}
	if len(enr.epProbed) != 2 {
		t.Fatalf("enrich saw %d endpoint probes, want 2: %v", len(enr.epProbed), enr.epProbed)
	}
	for _, got := range enr.epProbed {
		if got != "https://app.url-seed.example.com/main.js" &&
			got != "https://api.url-seed.example.com/v1/login" {
			t.Fatalf("unexpected endpoint probe URL %q", got)
		}
	}
	// The probe must carry the caller context so the enrich engine gates the dial
	// on the target scope it holds; a background context would make it refuse.
	for _, c := range enr.epProbeCtx {
		if c == nil {
			t.Fatalf("endpoint probe handed a nil context")
		}
	}
}

// SetEndpointProbe (PG): writes the observed response code and body size onto an
// endpoint row by id, is confined to type='endpoint', and leaves a nil value
// untouched (COALESCE) so a partial probe never clobbers a prior reading.
func TestSetEndpointProbe(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("recon", "probe-seed.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()
	epID, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    "https://probe-seed.example.com/login",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}

	// A full probe writes both columns.
	code := 200
	size := int64(4096)
	if err := as.SetEndpointProbe(epID, &code, &size); err != nil {
		t.Fatalf("SetEndpointProbe: %v", err)
	}
	var gotCode int
	var gotSize int64
	if err := d.QueryRow(
		`SELECT status_code, content_length FROM assets WHERE id=$1`, epID).
		Scan(&gotCode, &gotSize); err != nil {
		t.Fatal(err)
	}
	if gotCode != 200 || gotSize != 4096 {
		t.Fatalf("after probe: status/size = %d/%d, want 200/4096", gotCode, gotSize)
	}

	// A nil value leaves that column at its prior reading (COALESCE).
	newCode := 404
	if err := as.SetEndpointProbe(epID, &newCode, nil); err != nil {
		t.Fatalf("SetEndpointProbe (partial): %v", err)
	}
	if err := d.QueryRow(
		`SELECT status_code, content_length FROM assets WHERE id=$1`, epID).
		Scan(&gotCode, &gotSize); err != nil {
		t.Fatal(err)
	}
	if gotCode != 404 || gotSize != 4096 {
		t.Fatalf("after partial probe: status/size = %d/%d, want 404/4096", gotCode, gotSize)
	}
}

// Keep recon import referenced even if the assertions above change.
var (
	_ recon.Source    = fakeReconSource{}
	_ recon.URLSource = fakeURLSource{}
)
