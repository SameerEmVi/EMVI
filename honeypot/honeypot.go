// Package honeypot is EMVI's honeypot-detection core: a pure, deterministic
// evidence and signal extractor over what EMVI has already observed about a
// target (open ports with product/version, HTTP status/title/server/tech) plus
// the responses of an active-probe battery the caller runs.
//
// It deliberately does NOT reach the network and does NOT return a final verdict.
// The chosen design is LLM-judged: this package turns raw observations into a
// structured, explainable Evidence (a list of weighted Signals, matched
// honeypot-software fingerprints and an advisory suspicion score), and the agent
// (the worker, an LLM) reads that Evidence and decides. Keeping it pure makes the
// signal logic unit-testable without a target and keeps the detector auditable:
// every point of suspicion is a named Signal with a reason.
//
// A honeypot is a decoy a defender deploys to detect and waste attackers. For an
// autonomous pentester the cost of engaging one is real: burned token/turn budget
// and a tripped alert that burns the engagement. The signals here target both
// named honeypot software (Cowrie, Kippo, Dionaea, Glastopf, Conpot, Honeyd,
// OpenCanary, T-Pot) and the software-agnostic structural tells that give decoys
// away regardless of the stack (too many open ports, implausible service combos,
// an HTTP catch-all, and uniform banners/bodies/latency from an emulated stack).
package honeypot

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Port is one observed open service on the target, as recorded in an IP asset's
// open_ports (see db.PortService plus the product/version/cpe the nmap ingest adds).
type Port struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	CPE     string `json:"cpe,omitempty"`
}

// HTTPObservation is one already-observed HTTP service (from a service asset:
// status, page title, Server header and detected technologies).
type HTTPObservation struct {
	URL           string   `json:"url"`
	Status        int      `json:"status,omitempty"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	ContentLength int64    `json:"content_length,omitempty"`
}

// Probe is one active-probe response the caller collected (the package performs no
// I/O; the agent tool does the scoped request and fills this in). BodyKey is a
// stable key for the response body used only to compare probes for uniformity — a
// hash or a normalized prefix, never the raw body.
type Probe struct {
	Name      string            `json:"name"`             // which probe, e.g. "random_path", "root", "odd_method"
	URL       string            `json:"url"`              //
	Method    string            `json:"method,omitempty"` //
	Status    int               `json:"status,omitempty"` // HTTP status, 0 if the probe errored
	BodyKey   string            `json:"body_key,omitempty"`
	BodyLen   int               `json:"body_len,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`    // lower-cased header name -> value
	LatencyMS int               `json:"latency_ms,omitempty"` //
	Err       string            `json:"err,omitempty"`        // transport error, if any
	// Body is the (bounded) raw response body, retained ONLY for content-trap
	// scanning (see content.go). It is never used for the service-decoy signals —
	// those compare BodyKey — and callers may leave it empty.
	Body string `json:"-"`
}

// Observed bundles everything already known about one target host.
type Observed struct {
	Host      string            `json:"host"`
	OpenPorts []Port            `json:"open_ports,omitempty"`
	HTTP      []HTTPObservation `json:"http,omitempty"`
	// UntrustedText is any text the agent was asked to treat as data and might act
	// on — a fetched page body, a README, an API response. It is scanned for
	// content-trap tells (see content.go), which are reported separately from the
	// service-decoy signals. Probe bodies are scanned too, via Probe.Body.
	UntrustedText []string `json:"untrusted_text,omitempty"`
}

// Signal is one extracted honeypot indicator. Code is a stable machine identifier,
// Weight is its 0..100 contribution to the advisory score, and Detail explains it
// in one human sentence for the LLM and the activity log.
type Signal struct {
	Code   string `json:"code"`
	Weight int    `json:"weight"`
	Detail string `json:"detail"`
}

// Evidence is the structured, non-authoritative input the LLM judges. Suspicion is
// an advisory 0..100 aggregate of the signals, NOT a verdict: a high score means
// "look closely", not "it is a honeypot". Fingerprints lists the named honeypot
// software whose tells matched.
type Evidence struct {
	Host         string   `json:"host"`
	Signals      []Signal `json:"signals,omitempty"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	Suspicion    int      `json:"suspicion"`
	Band         string   `json:"band"` // advisory bucket: "unlikely" | "possible" | "likely"
	// Content-trap evidence is a SEPARATE axis: whether text the agent was asked to
	// treat as data is trying to manipulate it (prompt injection, credential/exfil
	// bait, curl|sh). It is scored on its own because the right response differs —
	// do not obey the planted instruction and treat the source as untrusted, rather
	// than deprioritizing a host. Empty when no untrusted text was supplied.
	ContentSignals   []Signal `json:"content_signals,omitempty"`
	ContentSuspicion int      `json:"content_suspicion"`
	ContentBand      string   `json:"content_band"` // "unlikely" | "possible" | "likely"
}

// Signal codes (stable identifiers; referenced by tests and the activity log).
const (
	SigPortCountImplausible = "PORT_COUNT_IMPLAUSIBLE"
	SigServiceComboOdd      = "SERVICE_COMBO_IMPLAUSIBLE"
	SigBannerUniform        = "BANNER_UNIFORMITY"
	SigHTTPCatchAll         = "HTTP_CATCH_ALL"
	SigBodyUniform          = "RESPONSE_UNIFORMITY"
	SigLatencyUniform       = "LATENCY_UNIFORMITY"
	SigFingerprint          = "KNOWN_HONEYPOT_FINGERPRINT"
)

// Thresholds. Kept as named constants so the heuristics are inspectable and the
// tests pin the exact boundaries.
const (
	// portCountSuspicious: more distinct open services than a normal host runs.
	// Real hosts rarely expose this many; honeypots/tarpits (T-Pot, Honeyd,
	// Dionaea) deliberately open a wide, implausible spread.
	portCountSuspicious = 15
	portCountBlatant    = 25

	// scoreLikely / scorePossible: advisory band boundaries for Suspicion.
	scorePossible = 35
	scoreLikely   = 65
)

// honeypotFingerprint is one named-software tell. Match is applied to a lower-cased
// haystack (a product/version banner, a Server header, an HTTP title, or a
// technology string). Any match contributes Weight and records Name.
type honeypotFingerprint struct {
	Name   string
	Weight int
	re     *regexp.Regexp
}

// fingerprints is the curated tell table for named honeypot software. These are
// intentionally specific: a hit is a strong signal, so false positives must be
// rare. Software-agnostic structural tells (port spread, catch-all, uniformity)
// live in the extractors below, not here.
var fingerprints = []honeypotFingerprint{
	// Cowrie / Kippo SSH honeypots ship a stale default server string; the exact
	// old Debian build is the classic giveaway (a real box rarely matches it).
	{Name: "cowrie/kippo", Weight: 55, re: regexp.MustCompile(`openssh[_ ]?6\.0p1 debian-4\+deb7u2`)},
	{Name: "cowrie/kippo", Weight: 55, re: regexp.MustCompile(`openssh[_ ]?5\.1p1 debian-5`)},
	{Name: "cowrie", Weight: 70, re: regexp.MustCompile(`\bcowrie\b`)},
	{Name: "kippo", Weight: 70, re: regexp.MustCompile(`\bkippo\b`)},
	// Conpot ICS/SCADA honeypot default HTTP template ("Technodrome") and its
	// emulated Siemens SIMATIC identity.
	{Name: "conpot", Weight: 70, re: regexp.MustCompile(`technodrome`)},
	{Name: "conpot", Weight: 60, re: regexp.MustCompile(`siemens, simatic`)},
	{Name: "conpot", Weight: 70, re: regexp.MustCompile(`\bconpot\b`)},
	// Glastopf / Snare / Tanner web-app honeypots.
	{Name: "glastopf", Weight: 70, re: regexp.MustCompile(`\bglastopf\b`)},
	{Name: "snare/tanner", Weight: 65, re: regexp.MustCompile(`\b(snare|tanner)\b`)},
	// Dionaea multi-protocol malware trap.
	{Name: "dionaea", Weight: 70, re: regexp.MustCompile(`\bdionaea\b`)},
	// Honeyd low-interaction host emulator.
	{Name: "honeyd", Weight: 70, re: regexp.MustCompile(`\bhoneyd\b`)},
	// OpenCanary / canary services.
	{Name: "opencanary", Weight: 65, re: regexp.MustCompile(`\bopencanary\b`)},
	// Generic self-outing banners.
	{Name: "generic", Weight: 60, re: regexp.MustCompile(`\bhoneypot\b`)},
	// Cheap ad-hoc web honeypots are often a bare Python/BaseHTTP server.
	{Name: "basehttp", Weight: 25, re: regexp.MustCompile(`basehttp/\d`)},
	{Name: "simplehttp", Weight: 25, re: regexp.MustCompile(`simplehttp/\d`)},
}

// oddCombo is a set of services that rarely coexist on one real host; several of
// these groups appearing together is a structural honeypot tell (one box pretending
// to be a whole network). Keyed by a representative service name.
var scadaServices = map[string]bool{"modbus": true, "s7comm": true, "s7": true, "bacnet": true, "dnp3": true, "iec-104": true}
var dbServices = map[string]bool{"mysql": true, "mssql": true, "ms-sql-s": true, "postgresql": true, "oracle": true, "mongodb": true, "redis": true}
var remoteServices = map[string]bool{"ssh": true, "telnet": true, "rdp": true, "ms-wbt-server": true, "vnc": true}
var winServices = map[string]bool{"microsoft-ds": true, "netbios-ssn": true, "smb": true, "msrpc": true}

// Assess runs every extractor over the observations and probes, aggregates the
// signals into an advisory Suspicion score and band, and returns the Evidence. It
// is pure: same inputs always yield the same Evidence.
func Assess(obs Observed, probes []Probe) Evidence {
	ev := Evidence{Host: obs.Host}

	fps := map[string]bool{}
	add := func(s Signal) {
		if s.Weight > 0 {
			ev.Signals = append(ev.Signals, s)
		}
	}

	portSignals(obs.OpenPorts, add, fps)
	httpSignals(obs.HTTP, add, fps)
	probeSignals(probes, add, fps)

	for name := range fps {
		ev.Fingerprints = append(ev.Fingerprints, name)
	}
	sort.Strings(ev.Fingerprints)

	ev.Suspicion = aggregate(ev.Signals)
	ev.Band = band(ev.Suspicion)

	// Content-trap signals are a separate axis (see content.go): scan probe bodies
	// and any other untrusted text, and score them independently of the service
	// decoy signals so the two never conflate.
	var texts []string
	for _, p := range probes {
		if p.Err == "" && p.Body != "" {
			texts = append(texts, p.Body)
		}
	}
	texts = append(texts, obs.UntrustedText...)
	ev.ContentSignals = ScanContent(texts...)
	ev.ContentSuspicion = aggregate(ev.ContentSignals)
	ev.ContentBand = band(ev.ContentSuspicion)

	return ev
}

// aggregate combines signal weights into a 0..100 score. Weights combine with
// diminishing returns (probabilistic OR) rather than a plain sum, so a few strong
// signals saturate the score without any single one being decisive on its own.
func aggregate(signals []Signal) int {
	remaining := 1.0
	for _, s := range signals {
		w := float64(clamp(s.Weight, 0, 100)) / 100.0
		remaining *= (1 - w)
	}
	return int((1 - remaining) * 100)
}

func band(score int) string {
	switch {
	case score >= scoreLikely:
		return "likely"
	case score >= scorePossible:
		return "possible"
	default:
		return "unlikely"
	}
}

// portSignals extracts the open-ports tells: an implausible count, implausible
// cross-domain service combinations, uniform banners across ports, and any
// fingerprint match in a port's product/version string.
func portSignals(ports []Port, add func(Signal), fps map[string]bool) {
	if len(ports) == 0 {
		return
	}
	// Distinct ports.
	seen := map[int]bool{}
	for _, p := range ports {
		seen[p.Port] = true
	}
	n := len(seen)
	switch {
	case n >= portCountBlatant:
		add(Signal{SigPortCountImplausible, 70, itoa(n) + " open services on one host — far beyond a normal host; typical of a wide-spread decoy (T-Pot/Honeyd/Dionaea)"})
	case n >= portCountSuspicious:
		add(Signal{SigPortCountImplausible, 45, itoa(n) + " open services on one host — more than a normal host usually exposes"})
	}

	// Implausible service combinations: one host answering across SCADA, databases,
	// Windows file sharing and remote access at once is pretending to be a network.
	domains := 0
	if anyService(ports, scadaServices) {
		domains++
	}
	if anyService(ports, dbServices) {
		domains++
	}
	if anyService(ports, winServices) {
		domains++
	}
	if anyService(ports, remoteServices) {
		domains++
	}
	if domains >= 3 {
		add(Signal{SigServiceComboOdd, 50, "one host exposes services from " + itoa(domains) + " unrelated domains (SCADA/DB/Windows/remote) at once — implausible for a real host"})
	}

	// Banner uniformity: many ports advertising the exact same product/version is a
	// tell of an emulated stack answering everything identically.
	banners := map[string]int{}
	for _, p := range ports {
		b := strings.ToLower(strings.TrimSpace(p.Product + " " + p.Version))
		if strings.TrimSpace(b) == "" {
			continue
		}
		banners[b]++
	}
	for b, c := range banners {
		if c >= 4 {
			add(Signal{SigBannerUniform, 40, itoa(c) + " ports share the identical banner " + quote(b) + " — an emulated stack answering uniformly"})
			break
		}
	}

	// Fingerprints in product/version banners.
	for _, p := range ports {
		matchFingerprints(p.Product+" "+p.Version+" "+p.CPE, add, fps)
	}
}

// httpSignals extracts the HTTP tells from already-observed services: a catch-all
// (a 200 page that looks like a default), honeypot web fingerprints in the Server
// header / title / technologies.
func httpSignals(http []HTTPObservation, add func(Signal), fps map[string]bool) {
	for _, h := range http {
		hay := strings.ToLower(h.Server + " " + h.Title + " " + strings.Join(h.Technologies, " "))
		matchFingerprints(hay, add, fps)
	}
}

// probeSignals extracts the active-probe tells: a catch-all (a request to a random
// non-existent path still returns 200), near-identical bodies across different
// probes, honeypot fingerprints in probe response headers, and suspiciously uniform
// latency across probes (an emulated service answers everything in the same time).
func probeSignals(probes []Probe, add func(Signal), fps map[string]bool) {
	if len(probes) == 0 {
		return
	}

	// Catch-all: a deliberately bogus path answering 200 the same as root is the
	// single clearest web-honeypot tell.
	var randomProbe, rootProbe *Probe
	for i := range probes {
		switch probes[i].Name {
		case "random_path":
			randomProbe = &probes[i]
		case "root":
			rootProbe = &probes[i]
		}
	}
	if randomProbe != nil && randomProbe.Status == 200 {
		detail := "a request to a random non-existent path returned 200"
		if rootProbe != nil && rootProbe.BodyKey != "" && rootProbe.BodyKey == randomProbe.BodyKey {
			detail += " with the same body as root — a catch-all that serves one page for every path"
			add(Signal{SigHTTPCatchAll, 60, detail})
		} else {
			add(Signal{SigHTTPCatchAll, 40, detail})
		}
	}

	// Body uniformity across distinct probes (excluding transport errors).
	keys := map[string]int{}
	ok := 0
	for _, p := range probes {
		if p.Err != "" || p.BodyKey == "" {
			continue
		}
		ok++
		keys[p.BodyKey]++
	}
	if ok >= 3 {
		for _, c := range keys {
			if c == ok {
				add(Signal{SigBodyUniform, 45, "every probe returned the identical body — the service answers the same regardless of the request"})
				break
			}
		}
	}

	// Latency uniformity: several probes with near-identical, non-trivial latency.
	latUniform(probes, add)

	// Fingerprints in probe response headers.
	for _, p := range probes {
		var sb strings.Builder
		for k, v := range p.Headers {
			sb.WriteString(k)
			sb.WriteByte(' ')
			sb.WriteString(v)
			sb.WriteByte(' ')
		}
		matchFingerprints(sb.String(), add, fps)
	}
}

// latUniform flags several successful probes whose latencies are all within a tight
// band — an emulated service tends to answer every request in the same time, where
// a real stack varies by endpoint.
func latUniform(probes []Probe, add func(Signal)) {
	var lat []int
	for _, p := range probes {
		if p.Err == "" && p.LatencyMS > 0 {
			lat = append(lat, p.LatencyMS)
		}
	}
	if len(lat) < 3 {
		return
	}
	min, max := lat[0], lat[0]
	for _, v := range lat {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	// Tight absolute and relative spread across at least three probes.
	if max-min <= 3 && max <= 50 {
		add(Signal{SigLatencyUniform, 25, "probe latencies are near-identical (" + itoa(min) + "-" + itoa(max) + "ms) — consistent with an emulated service"})
	}
}

// matchFingerprints applies every fingerprint to haystack (lower-cased inside),
// adding a signal and recording the software name for each hit.
func matchFingerprints(haystack string, add func(Signal), fps map[string]bool) {
	h := strings.ToLower(haystack)
	if strings.TrimSpace(h) == "" {
		return
	}
	for _, f := range fingerprints {
		if f.re.MatchString(h) {
			add(Signal{SigFingerprint, f.Weight, "matches a known honeypot fingerprint: " + f.Name})
			fps[f.Name] = true
		}
	}
}

func anyService(ports []Port, set map[string]bool) bool {
	for _, p := range ports {
		if set[strings.ToLower(strings.TrimSpace(p.Service))] {
			return true
		}
	}
	return false
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func quote(s string) string { return "\"" + s + "\"" }

func itoa(n int) string { return strconv.Itoa(n) }
