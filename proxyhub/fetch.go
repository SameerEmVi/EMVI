package proxyhub

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// MaxListBytes caps a fetched proxy list so a malicious or runaway source
// cannot exhaust memory.
const MaxListBytes = 16 << 20 // 16 MiB

// FetchResult is the outcome of a conditional fetch.
type FetchResult struct {
	NotModified  bool
	Body         []byte
	ETag         string
	LastModified string
}

// Fetcher performs SSRF-guarded, conditional HTTP(S) fetches of proxy lists.
type Fetcher struct {
	Timeout  time.Duration
	Resolver *net.Resolver
	// allowPrivate relaxes the public-address guard; set only by tests.
	allowPrivate bool
}

// NewFetcher returns a Fetcher with a sane default timeout.
func NewFetcher() *Fetcher { return &Fetcher{Timeout: 30 * time.Second} }

func (f *Fetcher) timeout() time.Duration {
	if f.Timeout <= 0 {
		return 30 * time.Second
	}
	return f.Timeout
}

// ValidateSourceURL checks that a source URL is a plain http(s) URL with a host
// and no credentials — the same hygiene the fetcher enforces at dial time.
func ValidateSourceURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("source URL does not parse")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("source URL must be http:// or https://")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("source URL has no host")
	}
	if u.User != nil {
		return fmt.Errorf("source URL must not carry credentials")
	}
	return nil
}

// Fetch retrieves a source conditionally. A 304 yields NotModified (the caller
// keeps its inventory untouched). The dialer is SSRF-guarded, so a source that
// points at or redirects to a private address fails instead of reaching it.
func (f *Fetcher) Fetch(ctx context.Context, src Source) (FetchResult, error) {
	if err := ValidateSourceURL(src.URL); err != nil {
		return FetchResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, f.timeout())
	defer cancel()

	transport := &http.Transport{
		DialContext:           safeDialContext(f.Resolver, f.timeout(), f.allowPrivate),
		TLSHandshakeTimeout:   f.timeout(),
		ResponseHeaderTimeout: f.timeout(),
		DisableKeepAlives:     true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   f.timeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			// Dialing is guarded, but reject a non-http(s) redirect target early.
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to a non-http scheme")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return FetchResult{}, err
	}
	req.Header.Set("User-Agent", "emvi-proxyhub/1")
	req.Header.Set("Accept", "text/plain, */*")
	if src.ETag != "" {
		req.Header.Set("If-None-Match", src.ETag)
	}
	if src.LastModified != "" {
		req.Header.Set("If-Modified-Since", src.LastModified)
	}

	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return FetchResult{NotModified: true, ETag: src.ETag, LastModified: src.LastModified}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return FetchResult{}, fmt.Errorf("source returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxListBytes+1))
	if err != nil {
		return FetchResult{}, err
	}
	if len(body) > MaxListBytes {
		return FetchResult{}, fmt.Errorf("source list exceeds %d bytes", MaxListBytes)
	}
	return FetchResult{
		Body:         body,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}, nil
}
