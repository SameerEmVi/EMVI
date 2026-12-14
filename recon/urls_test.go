package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestWaybackURLsSkipsHeaderReturnsFullURLs(t *testing.T) {
	body := `[["original"],["https://blog.example.com/a.js?v=1"],["http://shop.example.com/login"]]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "example.com") {
			t.Errorf("wayback query missing domain: %s", r.URL.RawQuery)
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()

	urls, err := WaybackURLs{base: srv.URL}.EnumerateURLs(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	want := []string{"https://blog.example.com/a.js?v=1", "http://shop.example.com/login"}
	if !reflect.DeepEqual(urls, want) {
		t.Fatalf("wayback urls = %v, want %v", urls, want)
	}
}

func TestOTXURLsPaginates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.RawQuery, "page=1"):
			w.Write([]byte(`{"url_list":[{"url":"https://a.example.com/one"}],"has_next":true}`))
		case strings.Contains(r.URL.RawQuery, "page=2"):
			w.Write([]byte(`{"url_list":[{"url":"https://a.example.com/two"}],"has_next":false}`))
		default:
			t.Errorf("unexpected page fetch: %s", r.URL.RawQuery)
		}
	}))
	defer srv.Close()

	urls, err := OTXURLs{base: srv.URL}.EnumerateURLs(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	if len(urls) != 2 || urls[0] != "https://a.example.com/one" || urls[1] != "https://a.example.com/two" {
		t.Fatalf("otx urls = %v, want both pages", urls)
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := []struct {
		raw       string
		wantCanon string
		wantHost  string
	}{
		{"https://WWW.Example.com/Path?a=1#frag", "https://www.example.com/Path?a=1", "www.example.com"},
		{"http://example.com", "http://example.com/", "example.com"},
		{"https://api.example.com:8443/x", "https://api.example.com:8443/x", "api.example.com"},
		{"ftp://example.com/x", "", ""}, // non-http scheme
		{"not a url", "", ""},           // unparseable as URL with host
		{"https:///nohost", "", ""},     // no host
	}
	for _, c := range cases {
		canon, host := normalizeURL(c.raw)
		if canon != c.wantCanon || host != c.wantHost {
			t.Errorf("normalizeURL(%q) = (%q,%q), want (%q,%q)", c.raw, canon, host, c.wantCanon, c.wantHost)
		}
	}
}

func TestLooksLikeJS(t *testing.T) {
	js := []string{"https://h/app.js", "https://h/x/mod.mjs?v=2"}
	notJS := []string{"https://h/login", "https://h/app.json", "https://h/a.js.map"}
	for _, u := range js {
		if !looksLikeJS(u) {
			t.Errorf("%q should be JS", u)
		}
	}
	for _, u := range notJS {
		if looksLikeJS(u) {
			t.Errorf("%q should NOT be JS", u)
		}
	}
}

func TestEnumerateURLsConfinesDedupsClassifies(t *testing.T) {
	// Source a: an in-domain JS URL, an out-of-domain URL (dropped), and a dup.
	// Source b: the same JS URL (merge sources) + another in-domain endpoint.
	a := staticURLSource{name: "a", urls: []string{
		"https://www.example.com/app.js", "https://evil.com/x", "https://www.example.com/app.js",
	}}
	b := staticURLSource{name: "b", urls: []string{
		"https://www.example.com/app.js", "https://api.example.com/v1/users",
	}}

	res := EnumerateURLs(context.Background(), http.DefaultClient, []string{"example.com"}, []URLSource{a, b})

	var urls []string
	for _, f := range res.Findings {
		urls = append(urls, f.URL)
	}
	want := []string{"https://api.example.com/v1/users", "https://www.example.com/app.js"}
	if !reflect.DeepEqual(urls, want) {
		t.Fatalf("urls = %v, want %v (sorted, confined, deduped)", urls, want)
	}
	if res.JSCount() != 1 {
		t.Fatalf("JSCount = %d, want 1", res.JSCount())
	}
	for _, f := range res.Findings {
		if f.URL == "https://www.example.com/app.js" {
			if !f.IsJS {
				t.Error("app.js not classified as JS")
			}
			if !reflect.DeepEqual(f.Sources, []string{"a", "b"}) {
				t.Errorf("app.js sources = %v, want [a b]", f.Sources)
			}
		}
	}
}

func TestEnumerateURLsRecordsSourceErrors(t *testing.T) {
	res := EnumerateURLs(context.Background(), http.DefaultClient, []string{"example.com"},
		[]URLSource{errURLSource{name: "boom"}})
	if res.Errors["boom:example.com"] == "" {
		t.Fatalf("expected recorded error, got %v", res.Errors)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("errored source should yield no findings, got %v", res.Findings)
	}
}

// ── test helpers ────────────────────────────────────────────────────────────────

type staticURLSource struct {
	name string
	urls []string
}

func (s staticURLSource) Name() string { return s.name }
func (s staticURLSource) EnumerateURLs(context.Context, *http.Client, string) ([]string, error) {
	return s.urls, nil
}

type errURLSource struct{ name string }

func (s errURLSource) Name() string { return s.name }
func (s errURLSource) EnumerateURLs(context.Context, *http.Client, string) ([]string, error) {
	return nil, errBoom
}
