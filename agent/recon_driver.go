package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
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

// URLReconSummary reports what one deterministic passive URL-recon pass produced.
type URLReconSummary struct {
	Domains       []string          `json:"domains"`
	URLsFound     int               `json:"urls_found"`     // distinct in-scope URLs discovered
	JSFound       int               `json:"js_found"`       // of those, JavaScript files
	AssetsWritten int               `json:"assets_written"` // endpoint assets the store accepted
	AssetErrors   int               `json:"asset_errors"`   // items the gate/store rejected
	ProbesQueued  int               `json:"probes_queued"`  // endpoint HTTP probes handed to enrich
	HintAdded     bool              `json:"hint_added"`     // a planner steering hint was recorded
	Capped        bool              `json:"capped"`
	SourceErrors  map[string]string `json:"source_errors,omitempty"`
}

// urlEndpointAssets maps URL findings to insert_assets endpoint items. Pure: no I/O.
// Each URL is already normalized, validated and confined in-domain by EnumerateURLs.
// Passive URLs are archived/OSINT, not verified live, so method is a plain GET and
// nothing is probed — the worker verifies liveness with its own tools.
func urlEndpointAssets(findings []recon.URLFinding) []assetInputItem {
	items := make([]assetInputItem, 0, len(findings))
	for _, f := range findings {
		items = append(items, assetInputItem{Type: "endpoint", URL: f.URL, Method: "GET"})
	}
	return items
}

// reconURLHintText is the steering hint the passive URL seed leaves for the planner,
// so the LLM also reviews what the deterministic pass discovered (the hybrid the
// user asked for: code enumerates, the model reasons over it).
func reconURLHintText(sum URLReconSummary) string {
	var b strings.Builder
	b.WriteString("Passive URL recon seeded ")
	b.WriteString(strconv.Itoa(sum.AssetsWritten))
	b.WriteString(" endpoint(s)")
	if sum.JSFound > 0 {
		b.WriteString(" including ")
		b.WriteString(strconv.Itoa(sum.JSFound))
		b.WriteString(" JavaScript file(s)")
	}
	b.WriteString(" for ")
	b.WriteString(strings.Join(sum.Domains, ", "))
	b.WriteString(" (from web archives / OSINT, NOT yet verified live). ")
	b.WriteString("Review the JavaScript for hardcoded secrets, API keys and hidden endpoints; ")
	b.WriteString("prioritize interesting paths (admin, api, upload, token, debug, config, graphql, internal); ")
	b.WriteString("and verify liveness before relying on any of them.")
	return b.String()
}

// reconProbeURL is the URL the enrich engine probes for a discovered host. HTTPS
// only: the enrich probe follows no redirects, and probing both schemes would
// double the queue pressure for little gain on modern targets. host is already
// normalized by recon.Enumerate.
func reconProbeURL(host string) string { return "https://" + host + "/" }

// maxEndpointProbes caps how many passively discovered endpoints one URL-recon
// pass hands to the enrich engine for an active liveness probe. Discovery can
// surface thousands of archived URLs; probing every one would flood the target
// and the enrich queue, so the seed probes only the first batch (the planner can
// drive the rest with its own tools via the steering hint).
const maxEndpointProbes = 50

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

// RunURLRecon discovers URLs/endpoints of the given in-scope root domains from
// passive OSINT archives (the Wayback Machine, AlienVault OTX), registers them as
// endpoint assets through the SAME insert_assets gate the LLM tools use, and leaves
// a steering hint so the planner also reviews them — the hybrid the operator asked
// for: deterministic code enumerates, the model reasons over the result.
//
// Nothing here fetches the URLs: the sources query third-party services, not the
// target, so client must be an ordinary outbound client (wrap it in the egress
// governor for pacing). Passive URLs are not verified live; the worker does that
// with its own tools. It is a no-op without an AssetStore or with no domains.
func (t *ToolSet) RunURLRecon(ctx context.Context, domains []string, client *http.Client, sources ...recon.URLSource) (URLReconSummary, error) {
	sum := URLReconSummary{Domains: domains}
	if t.as == nil || len(domains) == 0 {
		return sum, nil
	}
	if client == nil {
		client = http.DefaultClient
	}

	// Bound only the enumeration phase; the insert runs under the parent ctx.
	enumCtx, cancel := context.WithTimeout(ctx, enumerateTimeout)
	res := recon.EnumerateURLs(enumCtx, client, domains, sources) // falls back to DefaultURLSources() when empty
	cancel()
	sum.URLsFound = len(res.Findings)
	sum.JSFound = res.JSCount()
	sum.Capped = res.Capped
	sum.SourceErrors = res.Errors

	items := urlEndpointAssets(res.Findings)
	if len(items) == 0 {
		return sum, nil
	}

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

	// Active hand-off: probe a bounded batch of the discovered endpoints so their
	// response code and body size are filled in (passive discovery leaves them
	// NULL). This is the one place the seed makes a live request to the target;
	// the probe is scope/sandbox gated inside the enrich engine. Capped so a huge
	// archive dump does not flood the target or the enrich queue.
	if t.enrich != nil {
		for _, w := range out.Results {
			if sum.ProbesQueued >= maxEndpointProbes {
				break
			}
			if w.Type != "endpoint" || w.ID <= 0 || w.Index < 0 || w.Index >= len(items) {
				continue
			}
			url := items[w.Index].URL
			if url == "" {
				continue
			}
			t.enrich.ProbeEndpoint(ctx, w.ID, url)
			sum.ProbesQueued++
		}
	}

	// Hybrid hand-off: leave a planner hint so the LLM reviews the passively
	// discovered surface (JS for secrets, interesting endpoints). Best-effort — a
	// hint failure must not fail the seed.
	if sum.AssetsWritten > 0 {
		if _, herr := t.addOneHint(hintItem{Text: reconURLHintText(sum)}); herr == nil {
			sum.HintAdded = true
			switch {
			case t.notifyHint != nil:
				t.notifyHint(t.worker, []string{reconURLHintText(sum)})
			case t.notify != nil:
				t.notify()
			}
		}
	}
	return sum, nil
}
