package recon

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Passive URL discovery (Recon-AI port, phase 3).
//
// Where DefaultSources discovers hostnames, these sources discover URLs/endpoints
// already known to third-party archives and threat-intel feeds (the Wayback
// Machine, AlienVault OTX) — the keyless backbone of gau/waybackurls. Same
// philosophy as the subdomain seed: deterministic code queries OSINT services
// (NEVER the target), so these use an ordinary outbound client, not the scoped
// target-probe path, and the target sees no traffic. The caller writes the results
// as endpoint assets and the LLM reasons over them; nothing here fetches the URLs.

// maxURLsPerEnumerate caps the distinct URLs one pass returns, so a domain with a
// huge archive history cannot flood the asset graph. Ordered by URL, deterministic.
const maxURLsPerEnumerate = 2000

// maxOTXPages bounds how many pages of the OTX url_list API one domain fetches.
const maxOTXPages = 3

// URLSource is one passive URL-discovery provider. EnumerateURLs returns raw URL
// strings for domain; normalization, validation and in-scope filtering are the
// caller's job (see EnumerateURLs below). It must respect ctx and read at most
// maxSourceBody bytes per response.
type URLSource interface {
	Name() string
	EnumerateURLs(ctx context.Context, client *http.Client, domain string) ([]string, error)
}

// DefaultURLSources is the keyless passive URL set (Wayback + OTX).
func DefaultURLSources() []URLSource {
	return []URLSource{WaybackURLs{}, OTXURLs{}}
}

// URLFinding is one discovered URL with the sources that reported it and whether it
// looks like a JavaScript file (a priority target for secret/endpoint review).
type URLFinding struct {
	URL     string   `json:"url"`
	Host    string   `json:"host"`
	IsJS    bool     `json:"is_js,omitempty"`
	Sources []string `json:"sources"`
}

// URLResult is the outcome of one URL-enumeration pass.
type URLResult struct {
	Findings []URLFinding      `json:"findings"`
	Errors   map[string]string `json:"errors,omitempty"` // "source:domain" -> error
	Capped   bool              `json:"capped,omitempty"`
}

// JSCount returns how many findings look like JavaScript files.
func (r URLResult) JSCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.IsJS {
			n++
		}
	}
	return n
}

// normalizeURL parses rawURL, keeps only http/https URLs with a valid in-scope-
// shaped host, drops the fragment, and returns a canonical string plus the host.
// Returns ("","") when the URL is unusable. Query is preserved (useful for
// parameter discovery); dedup upstream is on the canonical string.
func normalizeURL(rawURL string) (canon, host string) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", ""
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return "", ""
	}
	h := normalizeHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	port := u.Port() // capture before we overwrite u.Host
	u.Fragment = ""
	u.Host = h
	if port != "" {
		u.Host = h + ":" + port
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), h
}

// looksLikeJS reports whether a URL's path is a JavaScript file.
func looksLikeJS(canonURL string) bool {
	u, err := url.Parse(canonURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs")
}

// EnumerateURLs runs every URL source against every domain concurrently, then
// normalizes, validates, confines each URL's host to the queried domains, and
// deduplicates. It is pure with respect to EMVI state: it only performs outbound
// HTTP via client. Scope enforcement and asset write-back are the caller's job.
//
// client must be an ordinary outbound client (these are third-party OSINT APIs,
// not the target). Pass one wrapped in EMVI's egress governor if pacing is wanted.
func EnumerateURLs(ctx context.Context, client *http.Client, domains []string, sources []URLSource) URLResult {
	if len(sources) == 0 {
		sources = DefaultURLSources()
	}

	type hit struct {
		url    string
		host   string
		source string
	}
	var (
		mu   sync.Mutex
		hits []hit
		errs = map[string]string{}
		wg   sync.WaitGroup
	)

	var normDomains []string
	for _, d := range domains {
		if nd := normalizeHost(d); nd != "" {
			normDomains = append(normDomains, nd)
		}
	}

	for _, src := range sources {
		for _, domain := range normDomains {
			wg.Add(1)
			go func(src URLSource, domain string) {
				defer wg.Done()
				raws, err := src.EnumerateURLs(ctx, client, domain)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs[src.Name()+":"+domain] = err.Error()
					return
				}
				for _, raw := range raws {
					canon, host := normalizeURL(raw)
					if canon == "" || !inDomain(host, domain) {
						continue
					}
					hits = append(hits, hit{url: canon, host: host, source: src.Name()})
				}
			}(src, domain)
		}
	}
	wg.Wait()

	// Deduplicate: one finding per canonical URL, merging the reporting sources.
	bySource := map[string]map[string]bool{}
	hostOf := map[string]string{}
	for _, h := range hits {
		if bySource[h.url] == nil {
			bySource[h.url] = map[string]bool{}
		}
		bySource[h.url][h.source] = true
		hostOf[h.url] = h.host
	}

	urls := make([]string, 0, len(bySource))
	for u := range bySource {
		urls = append(urls, u)
	}
	sort.Strings(urls)

	res := URLResult{}
	if len(errs) > 0 {
		res.Errors = errs
	}
	if len(urls) > maxURLsPerEnumerate {
		urls = urls[:maxURLsPerEnumerate]
		res.Capped = true
	}
	for _, u := range urls {
		srcs := make([]string, 0, len(bySource[u]))
		for s := range bySource[u] {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		res.Findings = append(res.Findings, URLFinding{
			URL: u, Host: hostOf[u], IsJS: looksLikeJS(u), Sources: srcs,
		})
	}
	return res
}

// ── Wayback Machine (CDX API) — full URLs ────────────────────────────────────────

// WaybackURLs queries the Internet Archive CDX API for archived URLs under the
// domain (and its subdomains) and returns the original URLs. collapse=urlkey dedups
// at the source. base overrides the API root in tests.
type WaybackURLs struct{ base string }

func (WaybackURLs) Name() string { return "wayback_urls" }

func (wb WaybackURLs) EnumerateURLs(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	// limit bounds the (heavy) wildcard CDX query so it returns within the outbound
	// client's timeout; collapse=urlkey dedups at the source. Kept well above the
	// caller's own maxURLsPerEnumerate cap so the cap, not the query, decides.
	u := baseOr(wb.base, "https://web.archive.org") + "/cdx/search/cdx?url=*." + url.QueryEscape(domain) +
		"/*&output=json&fl=original&collapse=urlkey&limit=10000"
	var rows [][]string
	if err := getJSON(ctx, client, u, &rows); err != nil {
		return nil, err
	}
	var out []string
	for i, row := range rows {
		if i == 0 || len(row) == 0 { // skip the ["original"] header row
			continue
		}
		out = append(out, row[0])
	}
	return out, nil
}

// ── AlienVault OTX (passive URL list) ────────────────────────────────────────────

// OTXURLs queries AlienVault OTX's passive URL list for a domain. The endpoint is
// keyless and paginated; it returns {"url_list":[{"url":...}], "has_next":bool}.
// base overrides the API root in tests.
type OTXURLs struct{ base string }

func (OTXURLs) Name() string { return "otx" }

func (o OTXURLs) EnumerateURLs(ctx context.Context, client *http.Client, domain string) ([]string, error) {
	root := baseOr(o.base, "https://otx.alienvault.com")
	var out []string
	for page := 1; page <= maxOTXPages; page++ {
		u := root + "/api/v1/indicators/domain/" + url.PathEscape(domain) + "/url_list?limit=500&page=" +
			strconvItoa(page)
		var body struct {
			URLList []struct {
				URL string `json:"url"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		if err := getJSON(ctx, client, u, &body); err != nil {
			if page == 1 {
				return nil, err
			}
			break // later-page failure: return what we have
		}
		for _, e := range body.URLList {
			if e.URL != "" {
				out = append(out, e.URL)
			}
		}
		if !body.HasNext {
			break
		}
	}
	return out, nil
}

// strconvItoa avoids importing strconv just for page numbers here.
func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
