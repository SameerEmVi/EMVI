package proxyhub

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":                 true,
		"1.1.1.1":                 true,
		"2606:4700:4700::1111":    true,
		"127.0.0.1":               false,
		"::1":                     false,
		"10.0.0.1":                false,
		"172.16.5.4":              false,
		"192.168.1.1":             false,
		"169.254.169.254":         false, // cloud metadata
		"100.64.0.1":              false, // CGNAT
		"fe80::1":                 false, // link-local
		"0.0.0.0":                 false, // unspecified
		"224.0.0.1":               false, // multicast
		"fc00::1":                 false, // ULA (IsPrivate)
	}
	for s, want := range cases {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %q", s)
		}
		if got := IsPublicIP(ip); got != want {
			t.Errorf("IsPublicIP(%s)=%v want %v", s, got, want)
		}
	}
}

func TestResolvePublicRejectsPrivateLiteral(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "::1"} {
		_, err := resolvePublic(context.Background(), nil, host, false)
		if !errors.Is(err, ErrPrivateAddress) {
			t.Errorf("resolvePublic(%s) err=%v, want ErrPrivateAddress", host, err)
		}
	}
	// A public literal passes.
	ips, err := resolvePublic(context.Background(), nil, "8.8.8.8", false)
	if err != nil || len(ips) != 1 {
		t.Fatalf("resolvePublic(8.8.8.8)=%v,%v", ips, err)
	}
}

func TestValidateQuarantinesPrivateEndpoint(t *testing.T) {
	v := NewValidator()
	res := v.Validate(context.Background(), Endpoint{SchemeHTTP, "127.0.0.1", 8080})
	if !res.Quarantine {
		t.Fatalf("expected quarantine for loopback endpoint, got %+v", res)
	}
	if res.OK {
		t.Fatalf("private endpoint must not validate OK")
	}
}
