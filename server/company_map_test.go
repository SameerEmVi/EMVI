package server

import (
	"testing"

	"github.com/SameerEmVi/emvi/db"
)

func intp(n int) *int { return &n }

func TestBuildTargetMap(t *testing.T) {
	assets := []*db.Asset{
		{ID: 1, Type: "root_domain", Domain: "example.com"},
		{ID: 2, Type: "subdomain", Domain: "api.example.com", RootDomain: "example.com", RecordType: "A", RecordValue: []string{"1.2.3.4"}},
		{ID: 3, Type: "subdomain", Domain: "www.example.com", RootDomain: "example.com", RecordType: "A", RecordValue: []string{"1.2.3.4", "5.6.7.8"}},
		{ID: 4, Type: "ip", IP: "1.2.3.4", BoundDomains: []string{"api.example.com"}},
		{ID: 5, Type: "service", URL: "https://api.example.com", StatusCode: intp(200), Port: intp(443), Technologies: []string{"nginx"}},
		{ID: 6, Type: "endpoint", URL: "https://api.example.com/login", Method: "POST", StatusCode: intp(200),
			Params: []map[string]any{{"location": "body", "name": "user"}, {"location": "body", "name": "pass"}}},
		{ID: 7, Type: "endpoint", URL: "https://www.example.com/search", Method: "GET",
			Params: []map[string]any{{"location": "query", "name": "q"}}},
		{ID: 8, Type: "app", AppName: "Example"},
	}

	m := buildTargetMap(42, assets)

	if m.CompanyID != 42 {
		t.Fatalf("company id = %d, want 42", m.CompanyID)
	}
	// Stats.
	s := m.Stats
	checks := map[string][2]int{
		"root_domains": {s.RootDomains, 1},
		"subdomains":   {s.Subdomains, 2},
		"services":     {s.Services, 1},
		"endpoints":    {s.Endpoints, 2},
		"urls":         {s.URLs, 3},
		"apps":         {s.Apps, 1},
		"ips":          {s.IPs, 2}, // 1.2.3.4 + 5.6.7.8, de-duplicated
		"params":       {s.Params, 3}, // user, pass, q (distinct names)
	}
	for name, c := range checks {
		if c[0] != c[1] {
			t.Errorf("stats.%s = %d, want %d", name, c[0], c[1])
		}
	}

	// One root, "example.com".
	if len(m.Roots) != 1 || m.Roots[0].Domain != "example.com" {
		t.Fatalf("roots = %+v, want single example.com", m.Roots)
	}
	root := m.Roots[0]

	hostByName := map[string]*MapHost{}
	for _, h := range root.Hosts {
		hostByName[h.Host] = h
	}

	// Apex should sort first.
	if root.Hosts[0].Host != "example.com" || !root.Hosts[0].IsApex {
		t.Errorf("first host = %q (apex=%v), want example.com apex", root.Hosts[0].Host, root.Hosts[0].IsApex)
	}

	api := hostByName["api.example.com"]
	if api == nil {
		t.Fatal("missing host api.example.com")
	}
	if len(api.IPs) != 1 || api.IPs[0] != "1.2.3.4" {
		t.Errorf("api IPs = %v, want [1.2.3.4]", api.IPs)
	}
	if len(api.Services) != 1 {
		t.Fatalf("api services = %d, want 1", len(api.Services))
	}
	svc := api.Services[0]
	if len(svc.Endpoints) != 1 || svc.Endpoints[0].URL != "https://api.example.com/login" {
		t.Errorf("service endpoints = %+v, want the /login endpoint attached by origin", svc.Endpoints)
	}
	if len(svc.Endpoints[0].Params) != 2 {
		t.Errorf("login params = %d, want 2", len(svc.Endpoints[0].Params))
	}

	www := hostByName["www.example.com"]
	if www == nil {
		t.Fatal("missing host www.example.com")
	}
	if len(www.IPs) != 2 {
		t.Errorf("www IPs = %v, want 2", www.IPs)
	}
	// No service on www, so its endpoint attaches at the host level.
	if len(www.Endpoints) != 1 || www.Endpoints[0].URL != "https://www.example.com/search" {
		t.Errorf("www host endpoints = %+v, want the /search endpoint", www.Endpoints)
	}

	if len(m.Apps) != 1 || m.Apps[0].AppName != "Example" {
		t.Errorf("apps = %+v, want single Example app", m.Apps)
	}
}
