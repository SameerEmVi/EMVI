package agent

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/SameerEmVi/emvi/recon"
)

// Deterministic recon driver (Recon-AI port, phase 1: subdomain discovery).
//
// This is the engine-driven, non-LLM entry point. On a recon-kind task the engine
// calls RunSubdomainRecon with the task's in-scope root domains; it runs the
// passive enumeration sources (recon package) and writes the discovered subdomains
// into the asset graph through the SAME insert_assets path the LLM tools use — so
// the asset-interception gate, company/scope attribution and dedup all apply, and
// the results land on the dashboard regardless of any model's behaviour. The
// enrich engine then reactively resolves and probes the new subdomains.

// ReconSummary reports what one deterministic subdomain-recon pass produced.
type ReconSummary struct {
	Domains       []string          `json:"domains"`        // in-scope roots enumerated
	HostsFound    int               `json:"hosts_found"`    // distinct in-domain hosts discovered
	AssetsWritten int               `json:"assets_written"` // subdomain assets the store accepted
	AssetErrors   int               `json:"asset_errors"`   // items the gate/store rejected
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

// RunSubdomainRecon enumerates subdomains of the given in-scope root domains and
// registers them as assets. client must be an ordinary outbound client (the
// passive sources hit third-party OSINT APIs, not the target); pass one wrapped in
// EMVI's egress governor for pacing. sources overrides the passive source set
// (tests inject fakes); with none passed, recon.DefaultSources() is used. It is a
// no-op without an AssetStore.
func (t *ToolSet) RunSubdomainRecon(ctx context.Context, domains []string, client *http.Client, sources ...recon.Source) (ReconSummary, error) {
	sum := ReconSummary{Domains: domains}
	if t.as == nil || len(domains) == 0 {
		return sum, nil
	}
	if client == nil {
		client = http.DefaultClient
	}

	// recon.Enumerate falls back to DefaultSources() when sources is empty.
	res := recon.Enumerate(ctx, client, domains, sources)
	sum.HostsFound = len(res.Findings)
	sum.Capped = res.Capped
	sum.SourceErrors = res.Errors

	items := subdomainAssets(res.Findings)
	if len(items) == 0 {
		return sum, nil
	}

	// Reuse the full insert_assets path (interception gate, scope attribution,
	// dedup), exactly as runScanIngest / runIngestBbot do.
	raw, _ := json.Marshal(map[string]any{"assets": items})
	r, err := t.insertAssets().Call(ctx, raw, nil)
	if err != nil {
		return sum, err
	}
	var out struct {
		Results []json.RawMessage `json:"results"`
		Errors  []json.RawMessage `json:"errors"`
	}
	_ = json.Unmarshal([]byte(r.Flatten()), &out)
	sum.AssetsWritten = len(out.Results)
	sum.AssetErrors = len(out.Errors)
	return sum, nil
}
