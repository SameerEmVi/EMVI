package recon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

var errBoom = errors.New("boom")

func TestCrtShParsesAndSplitsNameValue(t *testing.T) {
	// name_value can hold several newline-separated names and "*." wildcards.
	body := `[{"name_value":"*.example.com\nwww.example.com"},{"name_value":"api.example.com"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "example.com") {
			t.Errorf("crt.sh query missing domain: %s", r.URL.RawQuery)
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()

	hosts, err := CrtSh{base: srv.URL}.Enumerate(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	got := normSet(hosts)
	want := map[string]bool{"example.com": true, "www.example.com": true, "api.example.com": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("crt.sh hosts = %v, want %v", got, want)
	}
}

func TestHackerTargetParsesCSV(t *testing.T) {
	body := "www.example.com,1.2.3.4\napi.example.com,1.2.3.5\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()

	hosts, err := HackerTarget{base: srv.URL}.Enumerate(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	if got := normSet(hosts); !got["www.example.com"] || !got["api.example.com"] {
		t.Fatalf("hackertarget hosts = %v", got)
	}
}

func TestHackerTargetQuotaBodyYieldsNoHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("API count exceeded - Increase Quota with Membership"))
	}))
	defer srv.Close()

	hosts, err := HackerTarget{base: srv.URL}.Enumerate(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("quota body should not error: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("quota body should yield no hosts, got %v", hosts)
	}
}

func TestCertSpotterExpandsDNSNames(t *testing.T) {
	body := `[{"dns_names":["*.example.com","mail.example.com"]},{"dns_names":["vpn.example.com"]}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()

	hosts, err := CertSpotter{base: srv.URL}.Enumerate(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	got := normSet(hosts)
	if !got["example.com"] || !got["mail.example.com"] || !got["vpn.example.com"] {
		t.Fatalf("certspotter hosts = %v", got)
	}
}

func TestWaybackSkipsHeaderAndExtractsHost(t *testing.T) {
	body := `[["original"],["https://blog.example.com/path?a=1"],["http://shop.example.com/"]]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()

	hosts, err := Wayback{base: srv.URL}.Enumerate(context.Background(), srv.Client(), "example.com")
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	got := normSet(hosts)
	if !got["blog.example.com"] || !got["shop.example.com"] {
		t.Fatalf("wayback hosts = %v", got)
	}
}

func TestEnumerateConfinesDedupsAndMergesSources(t *testing.T) {
	// Two sources: one reports www + an out-of-domain name; the other reports www
	// + api. Expect www merged across both sources, api kept, evil.com dropped,
	// and the malformed entry discarded.
	a := staticSource{name: "a", hosts: []string{"www.example.com", "evil.com", "WWW.EXAMPLE.COM"}}
	b := staticSource{name: "b", hosts: []string{"www.example.com", "api.example.com", "not a host!!"}}

	res := Enumerate(context.Background(), http.DefaultClient, []string{"example.com"}, []Source{a, b})

	hosts := res.Hosts()
	want := []string{"api.example.com", "www.example.com"}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("hosts = %v, want %v (sorted, confined, deduped)", hosts, want)
	}
	for _, f := range res.Findings {
		if f.Host == "www.example.com" && !reflect.DeepEqual(f.Sources, []string{"a", "b"}) {
			t.Fatalf("www sources = %v, want [a b]", f.Sources)
		}
	}
}

func TestEnumerateRecordsSourceErrors(t *testing.T) {
	res := Enumerate(context.Background(), http.DefaultClient, []string{"example.com"},
		[]Source{errSource{name: "boom"}})
	if res.Errors["boom:example.com"] == "" {
		t.Fatalf("expected recorded error for boom:example.com, got %v", res.Errors)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("errored source should yield no findings, got %v", res.Findings)
	}
}

// ── test helpers ────────────────────────────────────────────────────────────────

func normSet(hosts []string) map[string]bool {
	m := map[string]bool{}
	for _, h := range hosts {
		if nh := normalizeHost(h); nh != "" {
			m[nh] = true
		}
	}
	return m
}

type staticSource struct {
	name  string
	hosts []string
}

func (s staticSource) Name() string { return s.name }
func (s staticSource) Enumerate(context.Context, *http.Client, string) ([]string, error) {
	return s.hosts, nil
}

type errSource struct{ name string }

func (s errSource) Name() string { return s.name }
func (s errSource) Enumerate(context.Context, *http.Client, string) ([]string, error) {
	return nil, errBoom
}
