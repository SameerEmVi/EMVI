package agent

import (
	"strings"
	"testing"

	"github.com/SameerEmVi/emvi/recon"
)

func TestSubdomainAssetsMapsFindings(t *testing.T) {
	findings := []recon.Finding{
		{Host: "api.example.com", Sources: []string{"crt_sh", "wayback"}},
		{Host: "www.example.com", Sources: []string{"certspotter"}},
	}
	items := subdomainAssets(findings)
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}
	for i, want := range []string{"api.example.com", "www.example.com"} {
		if items[i].Type != "subdomain" {
			t.Errorf("item %d type = %q, want subdomain", i, items[i].Type)
		}
		if items[i].Domain != want {
			t.Errorf("item %d domain = %q, want %q", i, items[i].Domain, want)
		}
	}
}

func TestSubdomainAssetsEmpty(t *testing.T) {
	if got := subdomainAssets(nil); len(got) != 0 {
		t.Fatalf("nil findings should map to no items, got %d", len(got))
	}
}

func TestReconProbeURL(t *testing.T) {
	if got := reconProbeURL("api.example.com"); got != "https://api.example.com/" {
		t.Fatalf("reconProbeURL = %q, want https://api.example.com/", got)
	}
}

func TestURLEndpointAssetsMapsFindings(t *testing.T) {
	findings := []recon.URLFinding{
		{URL: "https://api.example.com/v1/users", Host: "api.example.com", Sources: []string{"otx"}},
		{URL: "https://www.example.com/app.js", Host: "www.example.com", IsJS: true, Sources: []string{"wayback_urls"}},
	}
	items := urlEndpointAssets(findings)
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}
	for i, want := range []string{"https://api.example.com/v1/users", "https://www.example.com/app.js"} {
		if items[i].Type != "endpoint" {
			t.Errorf("item %d type = %q, want endpoint", i, items[i].Type)
		}
		if items[i].URL != want {
			t.Errorf("item %d url = %q, want %q", i, items[i].URL, want)
		}
		if items[i].Method != "GET" {
			t.Errorf("item %d method = %q, want GET", i, items[i].Method)
		}
	}
}

func TestReconURLHintText(t *testing.T) {
	hint := reconURLHintText(URLReconSummary{
		Domains: []string{"example.com"}, AssetsWritten: 42, JSFound: 7,
	})
	for _, want := range []string{"42", "7 JavaScript", "example.com", "secrets", "verify liveness"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint missing %q: %s", want, hint)
		}
	}
}
