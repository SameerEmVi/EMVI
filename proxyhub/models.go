// Package proxyhub ingests, parses, validates and inventories public proxy
// endpoints for EMVI's Proxy Hub. It is deliberately independent of the storage
// and HTTP layers: the db package persists what this package produces, and the
// server package coordinates fetching/validation on a schedule.
//
// Security posture. Every endpoint here is an UNTRUSTED public proxy. This
// package never uses one to route engagement traffic; it only reaches out to a
// fixed, operator-controlled validation target to confirm reachability and
// protocol. Validation is guarded against SSRF, DNS rebinding and redirect
// abuse (see validate.go / guard.go): a candidate that resolves to any
// non-public address is refused before a single packet is sent.
package proxyhub

import "time"

// Scheme is a supported proxy protocol.
const (
	SchemeHTTP   = "http"
	SchemeHTTPS  = "https"
	SchemeSOCKS4 = "socks4"
	SchemeSOCKS5 = "socks5"
)

// Candidate status values. See migration 0033 for the lifecycle.
const (
	StatusPending     = "pending"
	StatusValidating  = "validating"
	StatusHealthy     = "healthy"
	StatusUnhealthy   = "unhealthy"
	StatusStale       = "stale"
	StatusQuarantined = "quarantined"
	StatusDisabled    = "disabled"
)

// Source kinds.
const (
	KindIPLocate = "iplocate"
	KindCustom   = "custom"
)

// IPLocateAllProxiesURL is the default first source (see the Proxy Hub plan).
// It is a plain text list of scheme://host:port lines.
const IPLocateAllProxiesURL = "https://iplocate.io/_assets/all-proxies.txt"

// Endpoint is a parsed, normalized proxy endpoint: the dedup key of the
// inventory. Host is a lowercased hostname or IP literal; Port is 1..65535.
type Endpoint struct {
	Scheme string
	Host   string
	Port   int
}

// Candidate mirrors one proxy_candidates row.
type Candidate struct {
	ID               int64
	SourceID         *int64
	Scheme           string
	Host             string
	Port             int
	Status           string
	LatencyMS        *int
	TLSOK            *bool
	ObservedEgressIP string
	FailureReason    string
	CheckCount       int
	FailCount        int
	LastCheckedAt    *time.Time
	LastSuccessAt    *time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// Endpoint returns the candidate's dedup key.
func (c Candidate) Endpoint() Endpoint {
	return Endpoint{Scheme: c.Scheme, Host: c.Host, Port: c.Port}
}

// Source mirrors one proxy_sources row.
type Source struct {
	ID              int64
	Name            string
	Kind            string
	URL             string
	Enabled         bool
	RefreshInterval time.Duration
	ETag            string
	LastModified    string
	LastFetchAt     *time.Time
	LastFetchOK     *bool
	LastFetchErr    string
	LastImportCount int
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// HealthCheck mirrors one proxy_health_checks row.
type HealthCheck struct {
	ID            int64
	CandidateID   int64
	CheckedAt     time.Time
	OK            bool
	LatencyMS     *int
	Protocol      string
	TLSOK         *bool
	EgressIP      string
	FailureReason string
}

// ValidationResult is the outcome of probing one candidate.
type ValidationResult struct {
	OK bool
	// Protocol confirmed by the probe (equals the candidate's scheme on success).
	Protocol  string
	LatencyMS int
	// TLSOK is set only for https candidates (nil otherwise).
	TLSOK    *bool
	EgressIP string
	// FailureReason is a short, address-free reason on failure.
	FailureReason string
	// Quarantine is true when the candidate violated the address policy
	// (private/loopback/metadata target): it must never be dialled again.
	Quarantine bool
}
