package server

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/SameerEmVi/emvi/db"
	"github.com/SameerEmVi/emvi/proxyhub"
)

type promoteResp struct {
	Entry         proxyPoolDTO `json:"entry"`
	ActivateError string       `json:"activate_error"`
}

// Promotion is the Proxy Hub -> egress bridge. A healthy candidate becomes a
// proxy_pool entry and, with activate, the global egress proxy (reusing the
// pool's tested apply path). A non-healthy candidate is refused (409); a
// scheme the pool cannot carry (socks4) is refused (400); promoting the same
// address twice is a duplicate (409). The stored address never appears in a
// response.
func TestProxyCandidatePromoteAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()

	clean := func() {
		pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 'Proxy Hub promtest-%'`)
		pg.Exec(`DELETE FROM proxy_candidates WHERE host LIKE 'promtest-%'`)
	}
	clean()
	t.Cleanup(func() {
		if err := s.m.SetGlobalProxy(""); err != nil {
			t.Errorf("clear the global proxy: %v", err)
		}
		clean()
	})

	mk := func(scheme, host string, port int, status string) int64 {
		t.Helper()
		ep := proxyhub.Endpoint{Scheme: scheme, Host: host, Port: port}
		if _, err := pg.UpsertCandidates(nil, []proxyhub.Endpoint{ep}); err != nil {
			t.Fatalf("upsert candidate: %v", err)
		}
		cands, err := pg.ListProxyCandidates(db.ProxyCandidateFilter{Search: host})
		if err != nil || len(cands) == 0 {
			t.Fatalf("find candidate %s: err=%v n=%d", host, err, len(cands))
		}
		if err := pg.SetProxyCandidateStatus(cands[0].ID, status); err != nil {
			t.Fatalf("set status: %v", err)
		}
		return cands[0].ID
	}
	path := func(id int64) string { return "/api/proxy/inventory/" + strconv.FormatInt(id, 10) + "/promote" }
	decodePromote := func(t *testing.T, body []byte) promoteResp {
		t.Helper()
		var out promoteResp
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		return out
	}

	// Healthy candidate, promote without activating: a pool entry appears,
	// inactive, address masked, no apply report.
	healthy := mk(proxyhub.SchemeHTTP, "promtest-a.example", 3128, proxyhub.StatusHealthy)
	resp := request("POST", path(healthy), `{"label":"Proxy Hub promtest-a"}`)
	if resp.Code != 200 {
		t.Fatalf("promote healthy: HTTP %d %s", resp.Code, resp.Body.String())
	}
	got := decodePromote(t, resp.Body.Bytes())
	if got.Entry.Active || got.Entry.Applied != nil {
		t.Fatalf("promote-only should not activate: %+v", got.Entry)
	}
	if !got.Entry.AddressSet {
		t.Fatalf("promoted entry has no address: %+v", got.Entry)
	}
	if got.Entry.Address == "promtest-a.example" || got.Entry.Address == "http://promtest-a.example:3128" {
		t.Fatalf("response leaked the real address: %q", got.Entry.Address)
	}
	stored, err := pg.GetProxyPoolEntry(got.Entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Address != "http://promtest-a.example:3128" {
		t.Fatalf("stored address = %q", stored.Address)
	}

	// Promoting the same address again is a duplicate.
	if dup := request("POST", path(healthy), ""); dup.Code != 409 {
		t.Fatalf("duplicate promote: HTTP %d %s", dup.Code, dup.Body.String())
	}

	// Healthy candidate, promote + activate: it becomes the global proxy and
	// the apply steps are reported.
	act := mk(proxyhub.SchemeSOCKS5, "promtest-b.example", 1080, proxyhub.StatusHealthy)
	resp = request("POST", path(act), `{"activate":true}`)
	if resp.Code != 200 {
		t.Fatalf("promote+activate: HTTP %d %s", resp.Code, resp.Body.String())
	}
	got = decodePromote(t, resp.Body.Bytes())
	if !got.Entry.Active || got.Entry.Applied == nil || !got.Entry.Applied.Saved || got.Entry.Applied.Recorder != applyOK {
		t.Fatalf("promote+activate did not apply: entry=%+v applied=%+v", got.Entry, got.Entry.Applied)
	}
	if actStored, _ := pg.GetProxyPoolEntry(got.Entry.ID); s.m.GlobalProxy() != actStored.Address {
		t.Fatalf("activated entry is not the global proxy: proxy=%q", s.m.GlobalProxy())
	}

	// A non-healthy candidate cannot be promoted.
	pending := mk(proxyhub.SchemeHTTP, "promtest-c.example", 8080, proxyhub.StatusPending)
	if r := request("POST", path(pending), ""); r.Code != 409 {
		t.Fatalf("promote pending: want 409, got HTTP %d %s", r.Code, r.Body.String())
	}

	// socks4 is unsupported by the egress pool.
	s4 := mk(proxyhub.SchemeSOCKS4, "promtest-d.example", 1080, proxyhub.StatusHealthy)
	if r := request("POST", path(s4), ""); r.Code != 400 {
		t.Fatalf("promote socks4: want 400, got HTTP %d %s", r.Code, r.Body.String())
	}

	// A missing candidate is 404.
	if r := request("POST", path(99999999), ""); r.Code != 404 {
		t.Fatalf("promote missing: want 404, got HTTP %d %s", r.Code, r.Body.String())
	}
}
