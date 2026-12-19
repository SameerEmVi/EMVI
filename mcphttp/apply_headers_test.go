package mcphttp

import (
	"net/http"
	"testing"
)

// TestApplyHeadersHostOverride pins that a configured Host header is routed to
// req.Host (net/http ignores a "Host" entry in req.Header on send), while other
// headers — notably Origin, which an origin-pinning MCP server such as Burp
// requires — are set normally. This is what lets EMVI satisfy Burp's
// DNS-rebinding guard with Host + Origin config alone.
func TestApplyHeadersHostOverride(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "http://host.docker.internal:9876/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	applyHeaders(req, map[string]string{
		"Host":          "127.0.0.1:9876",
		"Origin":        "http://127.0.0.1:9876",
		"Authorization": "Bearer t",
	})

	if req.Host != "127.0.0.1:9876" {
		t.Errorf("req.Host = %q, want 127.0.0.1:9876", req.Host)
	}
	// A Host entry must NOT linger in the header map (it would be ignored on send
	// and is confusing); the URL host stays the dial target.
	if got := req.Header.Get("Host"); got != "" {
		t.Errorf("Host header map = %q, want empty (Host goes to req.Host)", got)
	}
	if req.URL.Host != "host.docker.internal:9876" {
		t.Errorf("req.URL.Host = %q, want host.docker.internal:9876 (dial target unchanged)", req.URL.Host)
	}
	if got := req.Header.Get("Origin"); got != "http://127.0.0.1:9876" {
		t.Errorf("Origin = %q, want http://127.0.0.1:9876", got)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer t" {
		t.Errorf("Authorization = %q, want Bearer t", got)
	}

	// A lower-case/mixed-case host key is still recognized (canonicalized).
	req2, _ := http.NewRequest(http.MethodGet, "http://example/mcp", nil)
	applyHeaders(req2, map[string]string{"host": "burp.local:9876"})
	if req2.Host != "burp.local:9876" {
		t.Errorf("mixed-case host key: req.Host = %q, want burp.local:9876", req2.Host)
	}
}
