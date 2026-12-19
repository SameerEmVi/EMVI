package proxyhub

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// serveConnectProxy is a minimal HTTP CONNECT proxy for tests: it tunnels one
// CONNECT per connection to the requested host and relays bytes.
func serveConnectProxy(t *testing.T, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			br := bufio.NewReader(c)
			reqLine, err := br.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(reqLine)
			if len(fields) < 2 || fields[0] != "CONNECT" {
				_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
				return
			}
			// Drain headers up to the blank line.
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\r\n" || line == "\n" {
					break
				}
			}
			up, err := net.Dial("tcp", fields[1])
			if err != nil {
				_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
			defer up.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(up, br) }()
			go func() { defer wg.Done(); _, _ = io.Copy(c, up) }()
			wg.Wait()
		}(c)
	}
}

func TestValidateHTTPProxyRoundTrip(t *testing.T) {
	const egressIP = "203.0.113.5"
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(egressIP))
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveConnectProxy(t, ln)

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())

	v := NewValidator()
	v.allowPrivate = true
	v.Target = target.URL // https://127.0.0.1:<port>
	v.rootCAs = pool

	res := v.Validate(context.Background(), Endpoint{SchemeHTTP, host, port})
	if !res.OK {
		t.Fatalf("validation failed: %+v", res)
	}
	if res.Protocol != SchemeHTTP {
		t.Fatalf("protocol=%q want http", res.Protocol)
	}
	if res.EgressIP != egressIP {
		t.Fatalf("egress IP=%q want %q", res.EgressIP, egressIP)
	}
	if res.LatencyMS < 0 {
		t.Fatalf("latency should be non-negative")
	}
}

func TestValidateRefusedProxy(t *testing.T) {
	// A loopback port with nothing listening: with allowPrivate the guard lets
	// the dial proceed, and it fails with a connection error (not quarantine).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // free the port so the connect is refused

	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)

	v := NewValidator()
	v.allowPrivate = true
	res := v.Validate(context.Background(), Endpoint{SchemeHTTP, host, port})
	if res.OK {
		t.Fatalf("expected failure for a dead port")
	}
	if res.Quarantine {
		t.Fatalf("a dead public-ish port is unhealthy, not quarantined")
	}
}
