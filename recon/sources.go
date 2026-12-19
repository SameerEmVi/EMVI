// Package recon is EMVI's deterministic (non-AI) reconnaissance seed layer,
// ported from the Recon-AI platform's passive "seed modules". It discovers the
// attack surface of in-scope domains up front, in code, so the asset graph is
// populated before — and independently of — any LLM planner run. The engine runs
// it at the start of a recon-kind task; results feed the existing scope gate and
// asset store, and the enrich engine then reactively resolves and probes them.
//
// Design mirrors Recon-AI's split: deterministic code owns enumeration; the LLM
// only reasons over what code discovered. The passive sources here query
// third-party OSINT services (crt.sh, HackerTarget, Cert Spotter, the Wayback
// Machine), never the target, so they use an ordinary outbound HTTP client — not
// the scoped target-probe path — and never feed the target WAF/noise backoff.
package recon

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxSourceBody caps how many bytes we read from one third-party response. These
// are untrusted external services; a source must never be able to exhaust memory.
const maxSourceBody = 32 << 20 // 32 MiB

// reconUserAgent is a neutral, generic client identifier sent to the OSINT APIs.
// Several (notably AlienVault OTX) reject requests with no User-Agent. It carries
// no user- or deployment-identifying information by design.
const reconUserAgent = "emvi-recon/1.0"

// Source is one passive subdomain-discovery provider. Enumerate returns raw host
// strings for domain; normalization, validation and in-scope filtering are the
// caller's job (see Enumerate in enumerate.go). It must respect ctx and must read
// at most maxSourceBody bytes from the network.
type Source interface {
	// Name is a short, stable identifier recorded against discovered assets.
	Name() string
	// Enumerate queries the provider for subdomains of domain using client.
	Enumerate(ctx context.Context, client *http.Client, domain string) ([]string, error)
}

// DefaultSources is the passive set that needs no API key and no external binary
// — the direct port of Recon-AI's osint-tier seed modules.
func DefaultSources() []Source {
	return []Source{
		CrtSh{},
		HackerTarget{},
		CertSpotter{},
		Wayback{},
	}
}

// getJSON performs a GET and decodes the (size-capped) body as JSON into v.
func getJSON(ctx context.Context, client *http.Client, rawURL string, v any) error {
	body, err := getBody(ctx, client, rawURL)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode json: %w", err)
	}
	return nil
}

// getBody performs a GET and returns the size-capped response body.
func getBody(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", reconUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxSourceBody))
}

// baseOr returns base when set (tests point it at an httptest server), else def.
func baseOr(base, def string) string {
	if base != "" {
		return base
	}
	return def
}

// ── crt.sh (Certificate Transparency logs) ──────────────────────────────────────

// CrtSh queries the crt.sh Certificate Transparency search for certificates
// issued to names under the domain. One name_value may hold several newline-
// separated names and leading "*." wildcards. base overrides the API root in
// tests; the zero value CrtSh{} uses the production endpoint.
type CrtSh struct{ base string }

func (CrtSh) Name() string { return "crt_sh" }

func (c CrtSh) Enumerate(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	u := baseOr(c.base, "https://crt.sh") + "/?q=%25." + url.QueryEscape(domain) + "&output=json"
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := getJSON(ctx, client, u, &rows); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		for _, name := range strings.Split(r.NameValue, "\n") {
			out = append(out, strings.TrimPrefix(strings.TrimSpace(name), "*."))
		}
	}
	return out, nil
}

// ── HackerTarget (hostsearch API) ───────────────────────────────────────────────

// HackerTarget queries the HackerTarget hostsearch API, which returns CSV lines
// of "hostname,ip". The free tier is rate-limited; a quota message comes back as
// a non-CSV body and yields no hosts rather than an error. base overrides the API
// root in tests.
type HackerTarget struct{ base string }

func (HackerTarget) Name() string { return "hackertarget" }

func (h HackerTarget) Enumerate(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	u := baseOr(h.base, "https://api.hackertarget.com") + "/hostsearch/?q=" + url.QueryEscape(domain)
	body, err := getBody(ctx, client, u)
	if err != nil {
		return nil, err
	}
	text := string(body)
	// API quota / error bodies are plain prose, not CSV. Treat as empty.
	if strings.Contains(text, "API count exceeded") || strings.Contains(text, "error") {
		return nil, nil
	}
	cr := csv.NewReader(strings.NewReader(text))
	cr.FieldsPerRecord = -1 // tolerate ragged rows
	records, err := cr.ReadAll()
	if err != nil {
		return nil, nil // malformed CSV → no hosts, not a hard error
	}
	var out []string
	for _, rec := range records {
		if len(rec) > 0 {
			out = append(out, rec[0])
		}
	}
	return out, nil
}

// ── Cert Spotter (SSLMate CT monitor) ───────────────────────────────────────────

// CertSpotter queries SSLMate's Cert Spotter issuances API for certificates
// covering the domain and its subdomains, expanding the DNS names on each. base
// overrides the API root in tests.
type CertSpotter struct{ base string }

func (CertSpotter) Name() string { return "certspotter" }

func (c CertSpotter) Enumerate(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	u := baseOr(c.base, "https://api.certspotter.com") + "/v1/issuances?domain=" + url.QueryEscape(domain) +
		"&include_subdomains=true&expand=dns_names"
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := getJSON(ctx, client, u, &rows); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		for _, name := range r.DNSNames {
			out = append(out, strings.TrimPrefix(strings.TrimSpace(name), "*."))
		}
	}
	return out, nil
}

// ── Wayback Machine (CDX API) ───────────────────────────────────────────────────

// Wayback queries the Internet Archive CDX API for archived URLs under the
// domain and extracts their hostnames. The response is a JSON array of rows whose
// first row is the column header ["original"]. base overrides the API root in tests.
type Wayback struct{ base string }

func (Wayback) Name() string { return "wayback" }

func (wb Wayback) Enumerate(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	u := baseOr(wb.base, "https://web.archive.org") + "/cdx/search/cdx?url=*." + url.QueryEscape(domain) +
		"/*&output=json&fl=original&collapse=urlkey"
	var rows [][]string
	if err := getJSON(ctx, client, u, &rows); err != nil {
		return nil, err
	}
	var out []string
	for i, row := range rows {
		if i == 0 || len(row) == 0 { // skip the ["original"] header row
			continue
		}
		if parsed, err := url.Parse(row[0]); err == nil && parsed.Hostname() != "" {
			out = append(out, parsed.Hostname())
		}
	}
	return out, nil
}
