package proxyhub

import (
	"errors"
	"testing"
)

func TestParseLine(t *testing.T) {
	tests := []struct {
		name          string
		line          string
		defaultScheme string
		want          Endpoint
		present       bool
		wantErr       bool
	}{
		{name: "scheme prefixed", line: "socks5://1.2.3.4:1080", defaultScheme: SchemeHTTP,
			want: Endpoint{SchemeSOCKS5, "1.2.3.4", 1080}, present: true},
		{name: "bare host:port uses default", line: "1.2.3.4:8080", defaultScheme: SchemeHTTP,
			want: Endpoint{SchemeHTTP, "1.2.3.4", 8080}, present: true},
		{name: "socks5h alias maps to socks5", line: "socks5h://example.com:1080", defaultScheme: SchemeHTTP,
			want: Endpoint{SchemeSOCKS5, "example.com", 1080}, present: true},
		{name: "trailing column ignored", line: "5.6.7.8:3128 US 120ms", defaultScheme: SchemeHTTP,
			want: Endpoint{SchemeHTTP, "5.6.7.8", 3128}, present: true},
		{name: "comment skipped", line: "# a comment", defaultScheme: SchemeHTTP, present: false},
		{name: "blank skipped", line: "   ", defaultScheme: SchemeHTTP, present: false},
		{name: "credentials rejected", line: "http://user:pass@1.2.3.4:8080", defaultScheme: SchemeHTTP, wantErr: true},
		{name: "bad port rejected", line: "1.2.3.4:99999", defaultScheme: SchemeHTTP, wantErr: true},
		{name: "non-numeric port rejected", line: "1.2.3.4:abc", defaultScheme: SchemeHTTP, wantErr: true},
		{name: "unknown scheme rejected", line: "gopher://1.2.3.4:70", defaultScheme: SchemeHTTP, wantErr: true},
		{name: "ipv6 bracketed", line: "http://[2606:4700:4700::1111]:8080", defaultScheme: SchemeHTTP,
			want: Endpoint{SchemeHTTP, "2606:4700:4700::1111", 8080}, present: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep, present, err := ParseLine(tc.line, tc.defaultScheme)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", ep)
				}
				if !errors.Is(err, ErrInvalidEndpoint) {
					t.Fatalf("want ErrInvalidEndpoint, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if present != tc.present {
				t.Fatalf("present=%v want %v", present, tc.present)
			}
			if present && ep != tc.want {
				t.Fatalf("got %+v want %+v", ep, tc.want)
			}
		})
	}
}

func TestParseListDedup(t *testing.T) {
	list := `
# header
http://1.1.1.1:8080
http://1.1.1.1:8080
socks5://2.2.2.2:1080
garbage-line
http://3.3.3.3:3128 extra-col
`
	eps, accepted, rejected := ParseList([]byte(list), SchemeHTTP)
	if accepted != 3 {
		t.Fatalf("accepted=%d want 3", accepted)
	}
	if rejected != 1 {
		t.Fatalf("rejected=%d want 1", rejected)
	}
	if len(eps) != 3 {
		t.Fatalf("len(eps)=%d want 3 (dedup failed)", len(eps))
	}
}
