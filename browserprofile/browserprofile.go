// Package browserprofile makes EMVI's own outbound requests to a target look
// like an ordinary desktop browser, so a WAF or bot filter does not block them
// on an obvious non-browser User-Agent. It carries a handful of real, current
// browser fingerprints (Chrome, Firefox, Safari) and applies the full coherent
// header set one of them sends, not a single User-Agent string.
//
// Scope and honesty about limits:
//   - It sets header *values* only. net/http sorts request header keys when it
//     writes an HTTP/1.1 request, and the HTTP/2 transport owns header order
//     too, so the exact on-the-wire header *order* is Go's, not the browser's.
//     It also does not change the TLS/JA3 or HTTP/2 fingerprint. A determined,
//     fingerprint-aware WAF can still tell this is not a real browser; this
//     defeats the common filters that key on the User-Agent and the presence of
//     the usual browser headers, not the advanced ones.
//   - Accept-Encoding is deliberately never set, so net/http keeps adding its
//     own gzip and transparently decompresses the response body. Setting it
//     (e.g. br/zstd) would hand callers an undecoded body.
//
// It applies to the requests EMVI builds itself against a target (WebFetch, the
// http custom tools, the enrich probe). Tools the agent launches (curl, nuclei,
// httpx, sqlmap) send their own headers and are not touched here. A configured
// per-task assessment identity, or an explicit User-Agent the caller already
// set, takes precedence over a browser profile.
package browserprofile

import (
	"hash/fnv"
	"net/http"
	"net/textproto"
	"os"
	"strings"
)

// Profile is one real desktop-browser header fingerprint. Headers are listed in
// the order the browser sends them (documentation only; see the package note on
// on-the-wire order). The first entry is always User-Agent.
type Profile struct {
	Name    string
	Headers [][2]string
}

// profiles are current, internally consistent desktop fingerprints: the
// sec-ch-ua brand versions match the Chrome major in the User-Agent, Firefox and
// Safari carry no client-hint (sec-ch-ua*) headers because those browsers do not
// send them, and every profile omits Accept-Encoding on purpose.
var profiles = []Profile{
	{
		Name: "chrome-windows",
		Headers: [][2]string{
			{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"},
			{"sec-ch-ua", `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`},
			{"sec-ch-ua-mobile", "?0"},
			{"sec-ch-ua-platform", `"Windows"`},
			{"Upgrade-Insecure-Requests", "1"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-User", "?1"},
			{"Sec-Fetch-Dest", "document"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Priority", "u=0, i"},
		},
	},
	{
		Name: "chrome-macos",
		Headers: [][2]string{
			{"User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"},
			{"sec-ch-ua", `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`},
			{"sec-ch-ua-mobile", "?0"},
			{"sec-ch-ua-platform", `"macOS"`},
			{"Upgrade-Insecure-Requests", "1"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-User", "?1"},
			{"Sec-Fetch-Dest", "document"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Priority", "u=0, i"},
		},
	},
	{
		Name: "firefox-windows",
		Headers: [][2]string{
			{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8"},
			{"Accept-Language", "en-US,en;q=0.5"},
			{"Upgrade-Insecure-Requests", "1"},
			{"Sec-Fetch-Dest", "document"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-User", "?1"},
			{"Priority", "u=0, i"},
		},
	},
	{
		Name: "safari-macos",
		Headers: [][2]string{
			{"User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15"},
			{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			{"Accept-Language", "en-US,en;q=0.9"},
			{"Upgrade-Insecure-Requests", "1"},
			{"Sec-Fetch-Site", "none"},
			{"Sec-Fetch-Mode", "navigate"},
			{"Sec-Fetch-Dest", "document"},
		},
	},
}

// envDisable is the setting that turns the browser fingerprint off (then EMVI's
// requests keep whatever User-Agent the tool would otherwise send).
const envDisable = "EMVI_TARGET_FINGERPRINT"

// Enabled reports whether browser fingerprinting is on. It is on by default;
// EMVI_TARGET_FINGERPRINT=off (or false/no/0) turns it off.
func Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envDisable))) {
	case "off", "false", "no", "0", "disabled":
		return false
	}
	return true
}

// Profiles returns the built-in fingerprints (read-only; for tests and docs).
func Profiles() []Profile { return profiles }

// For returns the profile a given host is served. It is deterministic per host,
// so one target always sees one browser across a run (a real visitor uses one
// browser), while different hosts spread across the set. An empty host maps to
// the first profile.
func For(host string) Profile {
	if host == "" {
		return profiles[0]
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i] // drop any port
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(host)))
	return profiles[h.Sum32()%uint32(len(profiles))]
}

// Apply sets req's headers to the host's browser profile, overwriting any the
// profile defines. It never sets Accept-Encoding (see the package note) and
// leaves every other existing header in place. Use it where EMVI builds the
// whole request itself (WebFetch).
func Apply(req *http.Request) {
	if req == nil || req.URL == nil {
		return
	}
	p := For(req.URL.Hostname())
	for _, kv := range p.Headers {
		req.Header.Set(kv[0], kv[1])
	}
}

// ApplyMissing fills only the profile headers the request does not already have,
// so a header the caller set explicitly (including User-Agent) stands. Use it
// where the request may already carry caller- or identity-set headers (the http
// custom tools). Accept-Encoding is never set.
func ApplyMissing(req *http.Request) {
	if req == nil || req.URL == nil {
		return
	}
	p := For(req.URL.Hostname())
	for _, kv := range p.Headers {
		// Presence, not emptiness: a header the caller set to "" on purpose
		// (e.g. User-Agent: "" to suppress it) counts as set and is left alone.
		if _, ok := req.Header[textproto.CanonicalMIMEHeaderKey(kv[0])]; !ok {
			req.Header.Set(kv[0], kv[1])
		}
	}
}

// ApplyFunc returns Apply when fingerprinting is enabled, else nil. It is passed
// straight to norma's WebFetchConfig.ApplyHeaders (nil keeps norma's default
// user-agent).
func ApplyFunc() func(*http.Request) {
	if !Enabled() {
		return nil
	}
	return Apply
}
