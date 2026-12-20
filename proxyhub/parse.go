package proxyhub

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// ErrInvalidEndpoint is returned by the parser for a line it cannot turn into a
// clean endpoint. Callers count these as "rejected" rather than failing the
// whole import.
var ErrInvalidEndpoint = errors.New("invalid proxy endpoint")

// schemeAliases maps the spellings seen in public lists to our canonical set.
var schemeAliases = map[string]string{
	"http":    SchemeHTTP,
	"https":   SchemeHTTPS,
	"socks":   SchemeSOCKS5,
	"socks4":  SchemeSOCKS4,
	"socks4a": SchemeSOCKS4,
	"socks5":  SchemeSOCKS5,
	"socks5h": SchemeSOCKS5,
}

// hostnameRE is a conservative RFC-1123 hostname check (labels of
// letters/digits/hyphens, dot-separated). IP literals are validated separately.
var hostnameRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// NormalizeEndpoint validates and canonicalises a (scheme, host, port) triple:
// scheme and host lowercased, scheme mapped through its aliases, host a valid
// IP literal or hostname, port in 1..65535. It does NOT accept credentials: a
// public proxy list is credential-free, and a URL carrying user:pass is
// rejected upstream.
func NormalizeEndpoint(scheme, host string, port int) (Endpoint, error) {
	s, ok := schemeAliases[strings.ToLower(strings.TrimSpace(scheme))]
	if !ok {
		return Endpoint{}, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidEndpoint, scheme)
	}
	host = strings.ToLower(strings.TrimSpace(host))
	// A bracketed IPv6 literal may still be wrapped here.
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return Endpoint{}, fmt.Errorf("%w: empty host", ErrInvalidEndpoint)
	}
	if ip := net.ParseIP(host); ip == nil {
		if len(host) > 253 || !hostnameRE.MatchString(host) {
			return Endpoint{}, fmt.Errorf("%w: host %q is neither an IP nor a hostname", ErrInvalidEndpoint, host)
		}
	}
	if port < 1 || port > 65535 {
		return Endpoint{}, fmt.Errorf("%w: port %d out of range", ErrInvalidEndpoint, port)
	}
	return Endpoint{Scheme: s, Host: host, Port: port}, nil
}

// ParseLine turns one list line into an endpoint. It accepts:
//
//	scheme://host:port        (scheme taken from the prefix)
//	host:port                 (scheme = defaultScheme)
//	host:port whitespace rest (trailing columns ignored)
//
// Lines that are blank or start with '#' return (_, false, nil): skip, not an
// error. A malformed line returns a non-nil error (reject).
func ParseLine(line, defaultScheme string) (ep Endpoint, present bool, err error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
		return Endpoint{}, false, nil
	}
	// Keep only the first whitespace-separated field (some lists append a
	// country/latency column).
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		line = line[:i]
	}
	scheme := defaultScheme
	rest := line
	if i := strings.Index(line, "://"); i >= 0 {
		scheme = line[:i]
		rest = line[i+3:]
	}
	// Reject any embedded credentials rather than silently dropping them.
	if strings.Contains(rest, "@") {
		return Endpoint{}, false, fmt.Errorf("%w: credentials are not accepted in a proxy list", ErrInvalidEndpoint)
	}
	host, portStr, err := net.SplitHostPort(rest)
	if err != nil {
		return Endpoint{}, false, fmt.Errorf("%w: %q has no host:port", ErrInvalidEndpoint, rest)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return Endpoint{}, false, fmt.Errorf("%w: port %q is not a number", ErrInvalidEndpoint, portStr)
	}
	ep, err = NormalizeEndpoint(scheme, host, port)
	if err != nil {
		return Endpoint{}, false, err
	}
	return ep, true, nil
}

// ParseList parses a whole proxy list, de-duplicating within the batch.
// defaultScheme is used for lines without a scheme:// prefix. It returns the
// unique endpoints in first-seen order plus counts of accepted and rejected
// lines (blank/comment lines count as neither).
func ParseList(data []byte, defaultScheme string) (endpoints []Endpoint, accepted, rejected int) {
	if defaultScheme == "" {
		defaultScheme = SchemeHTTP
	}
	seen := make(map[Endpoint]struct{})
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		ep, present, err := ParseLine(sc.Text(), defaultScheme)
		if err != nil {
			rejected++
			continue
		}
		if !present {
			continue
		}
		if _, dup := seen[ep]; dup {
			continue
		}
		seen[ep] = struct{}{}
		endpoints = append(endpoints, ep)
		accepted++
	}
	return endpoints, accepted, rejected
}

// DefaultSchemeForKind picks the scheme assumed for prefix-less lines of a
// given source kind.
func DefaultSchemeForKind(kind string) string {
	// Every supported source today is scheme-prefixed; HTTP is the safe
	// assumption for a bare host:port.
	return SchemeHTTP
}
