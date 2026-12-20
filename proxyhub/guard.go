package proxyhub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// ErrPrivateAddress means an endpoint resolved to (or is) a non-public address.
// A candidate that triggers this is quarantined and never dialled: a public
// proxy list has no business pointing at loopback, RFC-1918, link-local
// (including the 169.254.169.254 metadata address), CGNAT or any other
// non-global-unicast range. This is EMVI's SSRF / DNS-rebinding defence for the
// Proxy Hub validator.
var ErrPrivateAddress = errors.New("endpoint is not a public address")

// cgnat is the RFC 6598 shared address space (100.64.0.0/10), which
// net.IP.IsPrivate does not cover.
var cgnat = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// IsPublicIP reports whether ip is a routable, public unicast address. It
// rejects loopback, RFC-1918 private, link-local (unicast and multicast),
// unspecified, multicast, CGNAT and anything that is not global unicast.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if cgnat.Contains(ip) {
		return false
	}
	// Global unicast excludes the ranges above; require it as a final gate.
	return ip.IsGlobalUnicast()
}

// resolvePublic resolves host and returns its addresses only if EVERY resolved
// address is public. If host is an IP literal it is checked directly. A mixed
// result (one public, one private) is refused: that is the classic rebinding
// trick where a name resolves to both a decoy public IP and an internal one.
//
// allowPrivate relaxes the public-address check; it is set only by white-box
// tests (so they can reach a loopback httptest server) and never in production.
func resolvePublic(ctx context.Context, resolver *net.Resolver, host string, allowPrivate bool) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && !IsPublicIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrPrivateAddress, host)
		}
		return []net.IP{ip}, nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	for _, ip := range ips {
		if !allowPrivate && !IsPublicIP(ip) {
			return nil, fmt.Errorf("%w: %s resolves to %s", ErrPrivateAddress, host, ip)
		}
	}
	return ips, nil
}

// safeDialContext returns a DialContext that resolves the requested host,
// verifies every resolved address is public, and then connects to the first
// public address it pins — so a name cannot resolve to a public IP for the
// check and a private IP for the connection (DNS rebinding). It is used both to
// reach the proxy endpoint and to reach the validation target through it.
func safeDialContext(resolver *net.Resolver, timeout time.Duration, allowPrivate bool) func(context.Context, string, string) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := resolvePublic(ctx, resolver, host, allowPrivate)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}
