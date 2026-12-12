package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/SameerEmVi/emvi/recon"
)

// Deterministic recon driver (Recon-AI port, phase 1: subdomain discovery;
// phase 2: DNS-resolve + HTTP-probe hand-off to the enrich engine).
//
// This is the engine-driven, non-LLM entry point. On a recon-kind task the engine
// calls RunSubdomainRecon with the task's in-scope root domains; it runs the
// passive enumeration sources (recon package) and writes the discovered subdomains
// into the asset graph through the SAME insert_assets path the LLM tools use — so
// the asset-interception gate, company/scope attribution and dedup all apply, and
// the results land on the dashboard regardless of any model's behaviour.
//
// Phase 2: once a subdomain is written, the insert path already enqueues a DNS
// resolve for it (triggerEnrichment); this driver additionally enqueues an HTTP
// probe per written host, so the enrich engine completes each name into resolved
// IPs and a live HTTP service (status + page title) — the httpx-style half of a
// recon pass, in code, independent of any model. Both hand-offs are best-effort
// and gated by the target scope the caller's context carries.

// enumerateTimeout bounds one passive-enumeration pass (the third-party OSINT
// fetches) so a single slow source cannot stall the seed. It bounds only the
// enumeration phase: the insert and the enrichment hand-off run under the caller's
// (task-lived) context so the async DNS/HTTP jobs outlive this call.
const enumerateTimeout = 2 * time.Minute

// ReconSummary reports what one deterministic subdomain-recon pass produced.
type ReconSummary struct {
	Domains       []string          `json:"domains"`        // in-scope roots enumerated
	HostsFound    int               `json:"hosts_found"`    // distinct in-domain hosts discovered
	AssetsWritten int               `json:"assets_written"` // subdomain assets the store accepted
	AssetErrors   int               `json:"asset_errors"`   // items the gate/store rejected
	DNSQueued     int               `json:"dns_queued"`     // DNS resolve jobs handed to the enrich engine
	ProbesQueued  int               `json:"probes_queued"`  // HTTP probe jobs handed to the enrich engine
	Capped        bool              `json:"capped"`         // enumeration hit its host cap
	SourceErrors  map[string]string `json:"source_errors,omitempty"`
}

// subdomainAssets maps enumeration findings to insert_assets items. Pure: no I/O,
// so it is unit-testable without a store. The host is already normalized, validated
// and confined to the queried domain by recon.Enumerate.
func subdomainAssets(findings []recon.Finding) []assetInputItem {
	items := make([]assetInputItem, 0, len(findings))
	for _, f := range findings {
		items = append(items, assetInputItem{Type: "subdomain", Domain: f.Host})
	}
	return items
}

// reconProbeURL is the URL the enrich engine probes for a discovered host. HTTPS
// only: the enrich probe follows no redirects, and probing both schemes would
// double the queue pressure for little gain on modern targets. host is already
// normalized by recon.Enumerate.
func reconProbeURL(host string) string { return "https://" + host + "/" }

// RunSubdomainRecon enumerates subdomains of the given in-scope root domains,
// registers them as assets, and hands each written host to the enrich engine for a
// DNS resolve and an HTTP probe. client must be an ordinary outbound client (the
// passive sources hit third-party OSINT APIs, not the target); pass one wrapped in
// EMVI's egress governor for pacing. sources overrides the passive source set
// (tests inject fakes); with none passed, recon.DefaultSources() is used.
//
// ctx must be task-lived (not short-lived): the enrichment jobs run asynchronously
// after this call returns and read the target scope it carries. It is a no-op
// without an AssetStore. Enrichment is skipped (but discovery still runs) when no
// enrich engine is wired.
func (t *ToolSet) RunSubdomainRecon(ctx context.Context, domains []string, client *http.Client, sources ...recon.Source) (ReconSummary, error) {
	sum := ReconSummary{Domains: domains}
	if t.as == nil || len(domains) == 0 {
		return sum, nil
	}
	if client == nil {
		client = http.DefaultClient
	}

	// Bound only the enumeration phase; the insert + enrichment hand-off below runs
	// under the parent ctx so the async DNS/HTTP jobs it enqueues survive this call.
	enumCtx, cancel := context.WithTimeout(ctx, enumerateTimeout)
	res := recon.Enumerate(enumCtx, client, domains, sources) // falls back to DefaultSources() when sources is empty
	cancel()
	sum.HostsFound = len(res.Findings)
	sum.Capped = res.Capped
	sum.SourceErrors = res.Errors

	items := subdomainAssets(res.Findings)
	if len(items) == 0 {
		return sum, nil
	}

	// Reuse the full insert_assets path (interception gate, scope attribution,
	// dedup), exactly as runScanIngest / runIngestBbot do. For each written
	// subdomain this already enqueues a DNS resolve via triggerEnrichment.
	raw, _ := json.Marshal(map[string]any{"assets": items})
	r, err := t.insertAssets().Call(ctx, raw, nil)
	if err != nil {
		return sum, err
	}
	var out struct {
		Results []struct {
			Index int    `json:"index"`
			ID    int64  `json:"id"`
			Type  string `json:"type"`
		} `json:"results"`
		Errors []json.RawMessage `json:"errors"`
	}
	_ = json.Unmarshal([]byte(r.Flatten()), &out)
	sum.AssetsWritten = len(out.Results)
	sum.AssetErrors = len(out.Errors)

	// Enrichment hand-off. The insert already queued a DNS resolve per written
	// subdomain (triggerEnrichment only acts when an enrich engine is wired), so
	// count those; then queue an HTTP probe per host for liveness (status + title).
	if t.enrich != nil {
		sum.DNSQueued = sum.AssetsWritten
		for _, w := range out.Results {
			if w.Type != "subdomain" || w.ID <= 0 || w.Index < 0 || w.Index >= len(items) {
				continue
			}
			host := items[w.Index].Domain
			if host == "" {
				continue
			}
			t.enrich.ProbeSite(ctx, w.ID, reconProbeURL(host))
			sum.ProbesQueued++
		}
	}
	return sum, nil
}
