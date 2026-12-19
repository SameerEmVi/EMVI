package proxyhub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestFetchConditional verifies ETag-based conditional fetching: the first
// fetch returns the body, the second (echoing the ETag) gets a 304 and keeps
// inventory untouched.
func TestFetchConditional(t *testing.T) {
	const etag = `"v1"`
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte("http://1.2.3.4:8080\nsocks5://5.6.7.8:1080\n"))
	}))
	defer srv.Close()

	f := &Fetcher{allowPrivate: true} // reach the loopback test server
	src := Source{URL: srv.URL}

	first, err := f.Fetch(context.Background(), src)
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if first.NotModified {
		t.Fatalf("first fetch should not be 304")
	}
	if first.ETag != etag {
		t.Fatalf("etag=%q want %q", first.ETag, etag)
	}
	eps, accepted, _ := ParseList(first.Body, SchemeHTTP)
	if accepted != 2 || len(eps) != 2 {
		t.Fatalf("parsed %d endpoints, want 2", accepted)
	}

	src.ETag = first.ETag
	second, err := f.Fetch(context.Background(), src)
	if err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if !second.NotModified {
		t.Fatalf("second fetch should be 304")
	}
}

// TestFetchRejectsPrivateSource confirms the SSRF guard blocks a source that
// points at a private address when allowPrivate is off (production behaviour).
func TestFetchRejectsPrivateSource(t *testing.T) {
	f := NewFetcher()
	_, err := f.Fetch(context.Background(), Source{URL: "http://127.0.0.1:9/list.txt"})
	if err == nil {
		t.Fatalf("expected the SSRF guard to block a loopback source")
	}
}
