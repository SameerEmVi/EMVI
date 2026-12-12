package agent

import (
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
