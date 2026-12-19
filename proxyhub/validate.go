package proxyhub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Validation defaults (see the Proxy Hub plan, Phase 2). They are the starting
// values; the scheduler may be configured with others.
const (
	DefaultValidateTimeout     = 8 * time.Second
	DefaultValidateConcurrency = 20
	DefaultValidateRetries     = 2
	DefaultRefreshInterval     = 30 * time.Minute
	DefaultRevalidateInterval  = 60 * time.Minute
	DefaultStaleThreshold      = 60 * time.Minute
	// DefaultValidationTarget returns the caller's egress IP as a plain-text
	// body over HTTPS — so one fetch confirms reachability, protocol, TLS and
	// the observed egress IP. Operators may point this at infrastructure they
	// control; it must be a public HTTPS endpoint.
	DefaultValidationTarget = "https://api.ipify.org"
)

// Validator probes a candidate to confirm it is reachable and speaks its
// declared protocol. Every outbound connection is SSRF-guarded (guard.go).
type Validator struct {
	Timeout  time.Duration
	Retries  int
	Target   string
	Resolver *net.Resolver
	// allowPrivate relaxes the public-address guard; set only by tests.
	allowPrivate bool
	// rootCAs overrides the trust roots for the TLS handshakes; set only by
	// tests so a loopback httptest certificate can be trusted. nil = system roots.
	rootCAs *x509.CertPool
}

// NewValidator returns a Validator with the default configuration.
func NewValidator() *Validator {
	return &Validator{Timeout: DefaultValidateTimeout, Retries: DefaultValidateRetries, Target: DefaultValidationTarget}
}

func (v *Validator) timeout() time.Duration {
	if v.Timeout <= 0 {
		return DefaultValidateTimeout
	}
	return v.Timeout
}

func (v *Validator) target() (host string, port int, err error) {
	t := v.Target
	if t == "" {
		t = DefaultValidationTarget
	}
	u, err := url.Parse(t)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", 0, fmt.Errorf("validation target must be an https:// URL")
	}
	port = 443
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return "", 0, fmt.Errorf("bad validation target port")
		}
	}
	return u.Hostname(), port, nil
}

// Validate probes one endpoint. It never returns an error: every outcome is a
// ValidationResult (OK, or a failure/quarantine with a short, address-free
// reason) so the caller can record it uniformly.
func (v *Validator) Validate(ctx context.Context, ep Endpoint) ValidationResult {
	targetHost, targetPort, err := v.target()
	if err != nil {
		return ValidationResult{FailureReason: "misconfigured validation target"}
	}
	// Guard the proxy endpoint itself before any packet is sent.
	if _, err := resolvePublic(ctx, v.Resolver, ep.Host, v.allowPrivate); err != nil {
		if errors.Is(err, ErrPrivateAddress) {
			return ValidationResult{Quarantine: true, FailureReason: "endpoint is not a public address"}
		}
		return ValidationResult{FailureReason: "endpoint does not resolve"}
	}

	attempts := v.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var last ValidationResult
	for i := 0; i < attempts; i++ {
		last = v.probe(ctx, ep, targetHost, targetPort)
		if last.OK || last.Quarantine || ctx.Err() != nil {
			return last
		}
	}
	return last
}

// probe performs one attempt: open a tunnel to the HTTPS validation target
// through the proxy, complete TLS to the target, GET it, and read the egress IP.
func (v *Validator) probe(ctx context.Context, ep Endpoint, targetHost string, targetPort int) ValidationResult {
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()

	start := time.Now()
	raw, proxyTLS, err := v.tunnel(ctx, ep, targetHost, targetPort)
	if err != nil {
		return ValidationResult{FailureReason: dialReason(err)}
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}

	// TLS to the validation target, verified: a proxy that MITMs the
	// connection fails here, which is the intended signal.
	tconn := tls.Client(raw, &tls.Config{ServerName: targetHost, RootCAs: v.rootCAs})
	if err := tconn.HandshakeContext(ctx); err != nil {
		return ValidationResult{FailureReason: "target TLS handshake failed"}
	}
	egressIP, err := httpGetEgressIP(tconn, targetHost)
	if err != nil {
		return ValidationResult{FailureReason: dialReason(err)}
	}

	latency := int(time.Since(start).Milliseconds())
	res := ValidationResult{OK: true, Protocol: ep.Scheme, LatencyMS: latency, EgressIP: egressIP}
	if ep.Scheme == SchemeHTTPS {
		ok := proxyTLS
		res.TLSOK = &ok
	}
	return res
}

// tunnel opens a raw TCP stream to targetHost:targetPort through the proxy ep,
// using the protocol the candidate declares. For an https proxy the returned
// proxyTLS reports whether TLS to the proxy verified.
func (v *Validator) tunnel(ctx context.Context, ep Endpoint, targetHost string, targetPort int) (conn net.Conn, proxyTLS bool, err error) {
	dial := safeDialContext(v.Resolver, v.timeout(), v.allowPrivate)
	proxyAddr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	c, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, false, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	if dl, dok := ctx.Deadline(); dok {
		_ = c.SetDeadline(dl)
	}

	switch ep.Scheme {
	case SchemeHTTP, SchemeHTTPS:
		if ep.Scheme == SchemeHTTPS {
			tc := tls.Client(c, &tls.Config{ServerName: ep.Host, RootCAs: v.rootCAs})
			if err := tc.HandshakeContext(ctx); err != nil {
				return nil, false, fmt.Errorf("proxy TLS handshake failed")
			}
			c = tc
			proxyTLS = true
		}
		if err := httpConnect(c, targetHost, targetPort); err != nil {
			return nil, false, err
		}
	case SchemeSOCKS5:
		if err := socks5Connect(c, targetHost, targetPort); err != nil {
			return nil, false, err
		}
	case SchemeSOCKS4:
		ips, err := resolvePublic(ctx, v.Resolver, targetHost, v.allowPrivate)
		if err != nil {
			return nil, false, err
		}
		v4 := firstIPv4(ips)
		if v4 == nil {
			return nil, false, fmt.Errorf("socks4 needs an IPv4 target")
		}
		if err := socks4Connect(c, v4, targetPort); err != nil {
			return nil, false, err
		}
	default:
		return nil, false, fmt.Errorf("unsupported scheme")
	}
	ok = true
	return c, proxyTLS, nil
}

// httpConnect sends an HTTP CONNECT and verifies a 2xx reply, reading exactly
// the response header (nothing follows until we speak, so no tunnel bytes are
// consumed).
func httpConnect(c net.Conn, host string, port int) error {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Connection: close\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		return err
	}
	status, err := readStatusLine(c)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(status, "HTTP/1.") {
		return fmt.Errorf("not an HTTP proxy")
	}
	fields := strings.SplitN(status, " ", 3)
	if len(fields) < 2 || !strings.HasPrefix(fields[1], "2") {
		return fmt.Errorf("proxy refused CONNECT")
	}
	return drainHeaders(c)
}

// readStatusLine reads one CRLF-terminated line byte by byte so it cannot
// over-read into the tunnel.
func readStatusLine(c net.Conn) (string, error) {
	var b []byte
	buf := make([]byte, 1)
	for len(b) < 8192 {
		if _, err := io.ReadFull(c, buf); err != nil {
			return "", err
		}
		if buf[0] == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		b = append(b, buf[0])
	}
	return "", fmt.Errorf("status line too long")
}

// drainHeaders consumes header lines up to the blank line.
func drainHeaders(c net.Conn) error {
	for i := 0; i < 100; i++ {
		line, err := readStatusLine(c)
		if err != nil {
			return err
		}
		if line == "" {
			return nil
		}
	}
	return fmt.Errorf("too many proxy response headers")
}

// socks5Connect performs an unauthenticated SOCKS5 CONNECT to host:port using a
// domain-name address (remote DNS at the proxy).
func socks5Connect(c net.Conn, host string, port int) error {
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return fmt.Errorf("socks5 auth not accepted")
	}
	if len(host) > 255 {
		return fmt.Errorf("socks5 host too long")
	}
	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))})
	req.WriteString(host)
	_ = binary.Write(&req, binary.BigEndian, uint16(port))
	if _, err := c.Write(req.Bytes()); err != nil {
		return err
	}
	// Reply: VER REP RSV ATYP BND.ADDR BND.PORT
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[0] != 0x05 {
		return fmt.Errorf("not a socks5 proxy")
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5 connect refused")
	}
	var bound int
	switch head[3] {
	case 0x01:
		bound = 4
	case 0x04:
		bound = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		bound = int(l[0])
	default:
		return fmt.Errorf("bad socks5 reply")
	}
	if _, err := io.ReadFull(c, make([]byte, bound+2)); err != nil {
		return err
	}
	return nil
}

// socks4Connect performs a SOCKS4 CONNECT to an IPv4 target (no userid).
func socks4Connect(c net.Conn, ip net.IP, port int) error {
	var req bytes.Buffer
	req.Write([]byte{0x04, 0x01})
	_ = binary.Write(&req, binary.BigEndian, uint16(port))
	req.Write(ip.To4())
	req.WriteByte(0x00) // empty userid, null-terminated
	if _, err := c.Write(req.Bytes()); err != nil {
		return err
	}
	resp := make([]byte, 8)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[0] != 0x00 {
		return fmt.Errorf("not a socks4 proxy")
	}
	if resp[1] != 0x5a {
		return fmt.Errorf("socks4 connect refused")
	}
	return nil
}

// httpGetEgressIP issues GET / over an established (already-TLS) connection to
// the validation target and returns the trimmed, IP-validated body.
func httpGetEgressIP(conn net.Conn, host string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "emvi-proxyhub-validator/1")
	req.Header.Set("Connection", "close")
	if err := req.Write(conn); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("validation target returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	ipStr := strings.TrimSpace(string(body))
	if net.ParseIP(ipStr) == nil {
		return "", fmt.Errorf("unexpected validation response")
	}
	return ipStr, nil
}

func firstIPv4(ips []net.IP) net.IP {
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}

// dialReason maps a transport error to a short, address-free reason suitable
// for storage and display.
func dialReason(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrPrivateAddress):
		return "endpoint is not a public address"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return "connection refused"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "deadline"):
		return "timeout"
	case strings.Contains(msg, "no such host") || strings.Contains(msg, "does not resolve"):
		return "dns resolution failed"
	case strings.Contains(msg, "reset"):
		return "connection reset"
	case strings.Contains(msg, "TLS") || strings.Contains(msg, "tls") || strings.Contains(msg, "certificate"):
		return "tls error"
	}
	// Address-free fallback: return the error's short classification only.
	if _, ok := err.(net.Error); ok {
		return "network error"
	}
	return "connect failed"
}
