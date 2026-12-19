package recon

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// hostRe matches a normalized DNS hostname. Same shape as the bbot ingest path's
// validator (agent/bbot_ingest.go) so a host discovered here is accepted by the
// asset store on the same terms.
var hostRe = regexp.MustCompile(`^[a-z0-9_.-]{1,253}$`)

// maxHostsPerEnumerate caps the total distinct hosts one enumeration returns, so
// a noisy source (a domain with a huge CT history) cannot flood the asset graph
// in a single pass. Ordered by host name, the cap is deterministic.
const maxHostsPerEnumerate = 50000

// Finding is one discovered host with the sources that reported it.
type Finding struct {
	Host    string   `json:"host"`
	Sources []string `json:"sources"`
}

// Result is the outcome of one enumeration pass.
type Result struct {
	Findings []Finding         `json:"findings"`
	Errors   map[string]string `json:"errors,omitempty"` // "source:domain" -> error
	Capped   bool              `json:"capped,omitempty"` // true if maxHostsPerEnumerate was hit
}

// Hosts returns just the discovered hostnames, sorted.
func (r Result) Hosts() []string {
	out := make([]string, len(r.Findings))
	for i, f := range r.Findings {
		out[i] = f.Host
	}
	return out
}

// normalizeHost lowercases, trims surrounding whitespace and a trailing dot, and
// validates the result against hostRe. The empty string means "not a valid host".
func normalizeHost(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if !hostRe.MatchString(s) {
		return ""
	}
	return s
}

// inDomain reports whether host is the domain itself or a subdomain of it. This
// confines third-party source output to the queried domain: a CT log or archive
// row may mention unrelated names, which must not become assets.
func inDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// Enumerate runs every source against every domain concurrently, then normalizes,
// validates, confines to the queried domains, and deduplicates the hosts. It is
// pure with respect to EMVI state: it only performs outbound HTTP via client and
// returns what it found. Scope enforcement and asset write-back are the caller's
// responsibility — this layer discovers candidates; the caller gates them.
//
// client must be an ordinary outbound client (these are third-party OSINT APIs,
// not the target). Pass one wrapped in EMVI's egress governor if pacing is wanted.
func Enumerate(ctx context.Context, client *http.Client, domains []string, sources []Source) Result {
	if len(sources) == 0 {
		sources = DefaultSources()
	}

	type hit struct {
		host   string
		source string
	}
	var (
		mu   sync.Mutex
		hits []hit
		errs = map[string]string{}
		wg   sync.WaitGroup
	)

	// Normalize the queried domains once; skip any invalid one.
	var normDomains []string
	for _, d := range domains {
		if nd := normalizeHost(d); nd != "" {
			normDomains = append(normDomains, nd)
		}
	}

	for _, src := range sources {
		for _, domain := range normDomains {
			wg.Add(1)
			go func(src Source, domain string) {
				defer wg.Done()
				hosts, err := src.Enumerate(ctx, client, domain)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs[src.Name()+":"+domain] = err.Error()
					return
				}
				for _, h := range hosts {
					nh := normalizeHost(h)
					if nh == "" || !inDomain(nh, domain) {
						continue
					}
					hits = append(hits, hit{host: nh, source: src.Name()})
				}
			}(src, domain)
		}
	}
	wg.Wait()

	// Deduplicate: one Finding per host, merging the sources that reported it.
	bySource := map[string]map[string]bool{}
	for _, h := range hits {
		if bySource[h.host] == nil {
			bySource[h.host] = map[string]bool{}
		}
		bySource[h.host][h.source] = true
	}

	hostNames := make([]string, 0, len(bySource))
	for host := range bySource {
		hostNames = append(hostNames, host)
	}
	sort.Strings(hostNames)

	res := Result{}
	if len(errs) > 0 {
		res.Errors = errs
	}
	if len(hostNames) > maxHostsPerEnumerate {
		hostNames = hostNames[:maxHostsPerEnumerate]
		res.Capped = true
	}
	for _, host := range hostNames {
		srcs := make([]string, 0, len(bySource[host]))
		for s := range bySource[host] {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		res.Findings = append(res.Findings, Finding{Host: host, Sources: srcs})
	}
	return res
}
