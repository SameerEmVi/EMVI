package browserprofile

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func req(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return r
}

// Every profile must be internally consistent: a User-Agent first, no
// Accept-Encoding (so net/http keeps transparent gzip), and sec-ch-ua only on
// the Chromium profiles whose UA says Chrome.
func TestProfilesConsistent(t *testing.T) {
	for _, p := range Profiles() {
		if len(p.Headers) == 0 || p.Headers[0][0] != "User-Agent" || p.Headers[0][1] == "" {
			t.Fatalf("%s: first header must be a non-empty User-Agent", p.Name)
		}
		ua := p.Headers[0][1]
		var hasCHUA, hasAcceptEncoding bool
		for _, kv := range p.Headers {
			switch strings.ToLower(kv[0]) {
			case "accept-encoding":
				hasAcceptEncoding = true
			case "sec-ch-ua":
				hasCHUA = true
			}
		}
		if hasAcceptEncoding {
			t.Errorf("%s: must not set Accept-Encoding", p.Name)
		}
		if isChrome := strings.Contains(ua, "Chrome/"); isChrome != hasCHUA {
			t.Errorf("%s: sec-ch-ua=%v but Chrome UA=%v", p.Name, hasCHUA, isChrome)
		}
	}
}

// For is deterministic per host and spreads hosts across the set.
func TestForDeterministicAndSpread(t *testing.T) {
	a1, a2 := For("api.example.com"), For("api.example.com")
	if a1.Name != a2.Name {
		t.Fatalf("not deterministic: %s vs %s", a1.Name, a2.Name)
	}
	if For("example.com:443").Name != For("example.com").Name {
		t.Fatalf("port must not change the profile")
	}
	seen := map[string]bool{}
	for _, h := range []string{"a.com", "b.com", "c.net", "d.org", "e.io", "f.dev", "g.co", "h.ai"} {
		seen[For(h).Name] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected more than one profile across hosts, got %v", seen)
	}
}

// Apply overwrites the profile's headers but never sets Accept-Encoding, so the
// transport keeps adding gzip and decoding the body.
func TestApplySetsBrowserHeadersNoAcceptEncoding(t *testing.T) {
	r := req(t, "https://target.example/path")
	Apply(r)
	if r.Header.Get("User-Agent") == "" || r.Header.Get("Accept") == "" {
		t.Fatalf("expected browser headers, got UA=%q Accept=%q", r.Header.Get("User-Agent"), r.Header.Get("Accept"))
	}
	if _, ok := r.Header["Accept-Encoding"]; ok {
		t.Fatalf("Accept-Encoding must stay unset")
	}
}

// ApplyMissing fills gaps but never overrides a header the caller already set.
func TestApplyMissingPreservesExplicit(t *testing.T) {
	r := req(t, "https://target.example/")
	r.Header.Set("User-Agent", "my-custom-agent/9")
	r.Header.Set("Accept", "application/json")
	ApplyMissing(r)
	if got := r.Header.Get("User-Agent"); got != "my-custom-agent/9" {
		t.Errorf("User-Agent overwritten: %q", got)
	}
	if got := r.Header.Get("Accept"); got != "application/json" {
		t.Errorf("Accept overwritten: %q", got)
	}
	if r.Header.Get("Sec-Fetch-Mode") == "" {
		t.Errorf("expected missing headers to be filled")
	}
}

// Enabled is on by default and off only for the documented values.
func TestEnabledToggle(t *testing.T) {
	t.Setenv(envDisable, "")
	if !Enabled() {
		t.Fatal("expected enabled by default")
	}
	for _, v := range []string{"off", "false", "no", "0", "OFF"} {
		t.Setenv(envDisable, v)
		if Enabled() {
			t.Fatalf("expected disabled for %q", v)
		}
	}
	t.Setenv(envDisable, "browser")
	if !Enabled() {
		t.Fatal("expected enabled for a non-off value")
	}
	if ApplyFunc() == nil {
		t.Fatal("ApplyFunc should be non-nil when enabled")
	}
	t.Setenv(envDisable, "off")
	if ApplyFunc() != nil {
		t.Fatal("ApplyFunc should be nil when disabled")
	}
}

// The applied headers survive a round trip through net/http to a real server,
// i.e. they are valid header values.
func TestApplyOverRealRequest(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	defer srv.Close()
	r := req(t, srv.URL)
	Apply(r)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if !strings.Contains(got.Get("User-Agent"), "Mozilla/5.0") {
		t.Fatalf("server saw UA %q", got.Get("User-Agent"))
	}
}
