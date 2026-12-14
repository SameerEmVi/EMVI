package honeypot

import (
	"strings"
	"testing"
)

func hasSignal(ev Evidence, code string) bool {
	for _, s := range ev.Signals {
		if s.Code == code {
			return true
		}
	}
	return false
}

func hasFingerprint(ev Evidence, name string) bool {
	for _, f := range ev.Fingerprints {
		if f == name {
			return true
		}
	}
	return false
}

// A plain host with a couple of ordinary services and a real-looking site must not
// trip any signal and must land in the "unlikely" band.
func TestAssessBenignHostIsUnlikely(t *testing.T) {
	obs := Observed{
		Host: "www.example.com",
		OpenPorts: []Port{
			{Port: 22, Service: "ssh", Product: "OpenSSH", Version: "9.6p1"},
			{Port: 443, Service: "https", Product: "nginx", Version: "1.24.0"},
		},
		HTTP: []HTTPObservation{{URL: "https://www.example.com/", Status: 200, Title: "Example", Server: "nginx"}},
	}
	probes := []Probe{
		{Name: "root", URL: "https://www.example.com/", Status: 200, BodyKey: "a", BodyLen: 1000, LatencyMS: 40},
		{Name: "random_path", URL: "https://www.example.com/zxqw-nope", Status: 404, BodyKey: "b", BodyLen: 150, LatencyMS: 120},
	}
	ev := Assess(obs, probes)
	if ev.Band != "unlikely" {
		t.Fatalf("benign host band = %q (suspicion %d, signals %+v), want unlikely", ev.Band, ev.Suspicion, ev.Signals)
	}
	if len(ev.Signals) != 0 {
		t.Fatalf("benign host raised signals: %+v", ev.Signals)
	}
}

// A wide, implausible port spread across unrelated domains is a structural tell.
func TestAssessWidePortSpread(t *testing.T) {
	var ports []Port
	// 26 distinct ports spanning SCADA, DB, Windows and remote-access.
	base := []Port{
		{Port: 22, Service: "ssh"}, {Port: 23, Service: "telnet"}, {Port: 3389, Service: "ms-wbt-server"},
		{Port: 445, Service: "microsoft-ds"}, {Port: 139, Service: "netbios-ssn"},
		{Port: 3306, Service: "mysql"}, {Port: 1433, Service: "ms-sql-s"}, {Port: 5432, Service: "postgresql"},
		{Port: 502, Service: "modbus"}, {Port: 102, Service: "s7comm"},
	}
	ports = append(ports, base...)
	for p := 8000; p < 8016; p++ { // pad to >25 distinct ports
		ports = append(ports, Port{Port: p, Service: "http"})
	}
	ev := Assess(Observed{Host: "trap.example", OpenPorts: ports}, nil)
	if !hasSignal(ev, SigPortCountImplausible) {
		t.Errorf("want %s signal", SigPortCountImplausible)
	}
	if !hasSignal(ev, SigServiceComboOdd) {
		t.Errorf("want %s signal", SigServiceComboOdd)
	}
	if ev.Band != "likely" {
		t.Errorf("wide spread band = %q (suspicion %d), want likely", ev.Band, ev.Suspicion)
	}
}

// Cowrie's stale default SSH banner is a named fingerprint.
func TestAssessCowrieFingerprint(t *testing.T) {
	obs := Observed{
		Host:      "ssh.trap.example",
		OpenPorts: []Port{{Port: 22, Service: "ssh", Product: "OpenSSH", Version: "6.0p1 Debian-4+deb7u2"}},
	}
	ev := Assess(obs, nil)
	if !hasSignal(ev, SigFingerprint) {
		t.Fatalf("want fingerprint signal, got %+v", ev.Signals)
	}
	if !hasFingerprint(ev, "cowrie/kippo") {
		t.Fatalf("want cowrie/kippo fingerprint, got %v", ev.Fingerprints)
	}
}

// A catch-all (random path returns 200 with the same body as root) is the clearest
// web-honeypot tell and must push the score into at least "possible".
func TestAssessHTTPCatchAll(t *testing.T) {
	probes := []Probe{
		{Name: "root", URL: "http://h/", Status: 200, BodyKey: "same", LatencyMS: 10},
		{Name: "random_path", URL: "http://h/nope-xyz", Status: 200, BodyKey: "same", LatencyMS: 10},
		{Name: "odd_method", URL: "http://h/", Method: "TRACE", Status: 200, BodyKey: "same", LatencyMS: 11},
	}
	ev := Assess(Observed{Host: "web.trap.example"}, probes)
	if !hasSignal(ev, SigHTTPCatchAll) {
		t.Errorf("want %s signal, got %+v", SigHTTPCatchAll, ev.Signals)
	}
	if !hasSignal(ev, SigBodyUniform) {
		t.Errorf("want %s signal (identical bodies across probes)", SigBodyUniform)
	}
	if ev.Suspicion < scorePossible {
		t.Errorf("catch-all suspicion = %d, want >= %d", ev.Suspicion, scorePossible)
	}
}

// Conpot's default web template outs it via the page title.
func TestAssessConpotTitle(t *testing.T) {
	obs := Observed{
		Host: "scada.trap.example",
		HTTP: []HTTPObservation{{URL: "http://scada.trap.example/", Status: 200, Title: "Technodrome"}},
	}
	ev := Assess(obs, nil)
	if !hasFingerprint(ev, "conpot") {
		t.Fatalf("want conpot fingerprint, got %v (signals %+v)", ev.Fingerprints, ev.Signals)
	}
}

// aggregate must saturate (never exceed 100) and combine with diminishing returns.
func TestAggregateSaturates(t *testing.T) {
	s := []Signal{{Weight: 70}, {Weight: 60}, {Weight: 55}}
	got := aggregate(s)
	if got <= 70 || got > 100 {
		t.Fatalf("aggregate = %d, want (70,100]", got)
	}
	if aggregate(nil) != 0 {
		t.Fatalf("aggregate(nil) must be 0")
	}
}

// Band boundaries are pinned so UI/agent text stays stable.
func TestBandBoundaries(t *testing.T) {
	cases := map[int]string{0: "unlikely", scorePossible - 1: "unlikely", scorePossible: "possible", scoreLikely - 1: "possible", scoreLikely: "likely", 100: "likely"}
	for score, want := range cases {
		if got := band(score); got != want {
			t.Errorf("band(%d) = %q, want %q", score, got, want)
		}
	}
}

// Evidence detail strings must be human-readable (used in the activity log and the
// LLM prompt) — a cheap guard that no Detail is empty.
func TestSignalsHaveDetail(t *testing.T) {
	ev := Assess(Observed{Host: "h", OpenPorts: []Port{{Port: 22, Service: "ssh", Product: "cowrie"}}}, nil)
	for _, s := range ev.Signals {
		if strings.TrimSpace(s.Detail) == "" {
			t.Errorf("signal %s has empty detail", s.Code)
		}
	}
}
