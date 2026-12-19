package server

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/SameerEmVi/emvi/agent"
	"github.com/SameerEmVi/emvi/db"
)

// toolProfile maps a recognized security/recon binary to how its run is
// classified on the Pentest Execution Flow dashboard. The classification is
// derived from the real tool that ran (plus the intent that spawned it), never
// invented: this is the "derive from intent + tool" model. Fields left empty
// stay empty rather than guessing a category the run does not warrant.
type toolProfile struct {
	phase       string
	owasp       string
	methodology string
	technique   string
}

// scannerRegistry is the recognized-tool set. Extend it freely — an unknown
// binary simply is not recorded as a classified test (raw HTTP is handled
// separately). Keys are matched on the command's binary basename, word-bounded.
var scannerRegistry = map[string]toolProfile{
	// Injection / exploitation
	"ghauri":  {db.PhaseSecurityTest, "A03:2021-Injection", "OWASP WSTG-INPV", "SQL injection"},
	"sqlmap":  {db.PhaseSecurityTest, "A03:2021-Injection", "OWASP WSTG-INPV", "SQL injection"},
	"dalfox":  {db.PhaseSecurityTest, "A03:2021-Injection", "OWASP WSTG-INPV", "Cross-site scripting"},
	"commix":  {db.PhaseSecurityTest, "A03:2021-Injection", "OWASP WSTG-INPV", "Command injection"},
	"tplmap":  {db.PhaseSecurityTest, "A03:2021-Injection", "OWASP WSTG-INPV", "Template injection"},
	"nosqlmap": {db.PhaseSecurityTest, "A03:2021-Injection", "OWASP WSTG-INPV", "NoSQL injection"},
	// Vulnerability / template scanning
	"nuclei": {db.PhaseSecurityTest, "", "Template-based scanning", "nuclei templates"},
	"nikto":  {db.PhaseSecurityTest, "A05:2021-Security Misconfiguration", "Web server scan", "misconfiguration scan"},
	"wpscan": {db.PhaseSecurityTest, "A06:2021-Vulnerable Components", "CMS scan", "WordPress scan"},
	// TLS / crypto
	"testssl.sh": {db.PhaseSecurityTest, "A02:2021-Cryptographic Failures", "TLS assessment", "TLS scan"},
	"testssl":    {db.PhaseSecurityTest, "A02:2021-Cryptographic Failures", "TLS assessment", "TLS scan"},
	"sslscan":    {db.PhaseSecurityTest, "A02:2021-Cryptographic Failures", "TLS assessment", "TLS scan"},
	// Content / parameter discovery (attack-surface mapping)
	"ffuf":        {db.PhaseAttackSurface, "", "Content discovery", "fuzzing"},
	"gobuster":    {db.PhaseAttackSurface, "", "Content discovery", "directory brute-force"},
	"feroxbuster": {db.PhaseAttackSurface, "", "Content discovery", "directory brute-force"},
	"dirsearch":   {db.PhaseAttackSurface, "", "Content discovery", "directory brute-force"},
	"arjun":       {db.PhaseAttackSurface, "", "Parameter discovery", "parameter mining"},
	// Reconnaissance
	"nmap":        {db.PhaseReconnaissance, "", "Port/service scan", "port scan"},
	"masscan":     {db.PhaseReconnaissance, "", "Port/service scan", "port scan"},
	"naabu":       {db.PhaseReconnaissance, "", "Port/service scan", "port scan"},
	"httpx":       {db.PhaseReconnaissance, "", "HTTP probing", "HTTP probe"},
	"katana":      {db.PhaseReconnaissance, "", "Crawling", "crawl"},
	"hakrawler":   {db.PhaseReconnaissance, "", "Crawling", "crawl"},
	"subfinder":   {db.PhaseReconnaissance, "", "Subdomain enumeration", "subdomain enumeration"},
	"amass":       {db.PhaseReconnaissance, "", "Subdomain enumeration", "subdomain enumeration"},
	"assetfinder": {db.PhaseReconnaissance, "", "Subdomain enumeration", "subdomain enumeration"},
	"dnsx":        {db.PhaseReconnaissance, "", "DNS resolution", "DNS resolution"},
	"waybackurls": {db.PhaseReconnaissance, "", "URL discovery", "wayback URLs"},
	"gau":         {db.PhaseReconnaissance, "", "URL discovery", "URL discovery"},
	"gospider":    {db.PhaseReconnaissance, "", "Crawling", "crawl"},
	"whatweb":     {db.PhaseReconnaissance, "", "Technology fingerprinting", "fingerprint"},
	"wafw00f":     {db.PhaseReconnaissance, "", "WAF detection", "WAF fingerprint"},
}

// rawHTTPTools are generic HTTP clients: not a named scanner, but a real
// request against a target. The user opted to record these too (request-level
// manual testing). sqlmap/ghauri also use -u, so URL/arg parsing is per-tool.
var rawHTTPTools = map[string]bool{"curl": true, "wget": true, "http": true, "https": true, "httpie": true}

var (
	reTestURL      = regexp.MustCompile(`https?://[^\s'"$><|)]+`)
	reBinToken = regexp.MustCompile(`[A-Za-z0-9_.\-/]+`)
	// Sanitizer patterns (§11): redact auth material before the command is stored.
	reAuthHeader = regexp.MustCompile(`(?i)(-H\s+['"]?\s*(?:authorization|cookie|x-api-key|x-auth-token)\s*:\s*)[^'"]*(['"]?)`)
	reCookieFlag = regexp.MustCompile(`(?i)((?:--cookie|-b)\s+)('[^']*'|"[^"]*"|\S+)`)
	reCurlCreds  = regexp.MustCompile(`(?i)((?:--user|-u)\s+)('[^']*'|"[^"]*"|\S+)`)
	reBearer     = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-]+`)
	reSecretKV   = regexp.MustCompile(`(?i)\b(token|apikey|api_key|access_token|refresh_token|password|passwd|secret|session|sessionid|jwt)=[^\s&'"]+`)
)

// redactCommand removes auth material from a command string so it can be stored
// as payload_ref/evidence. Conservative and order-sensitive: header/cookie/cred
// flags first, then bearer tokens and secret-looking key=value pairs anywhere.
func redactCommand(cmd string) string {
	cmd = reAuthHeader.ReplaceAllString(cmd, "${1}REDACTED${2}")
	cmd = reCookieFlag.ReplaceAllString(cmd, "${1}REDACTED")
	cmd = reCurlCreds.ReplaceAllString(cmd, "${1}REDACTED")
	cmd = reBearer.ReplaceAllString(cmd, "${1}REDACTED")
	cmd = reSecretKV.ReplaceAllString(cmd, "${1}=REDACTED")
	return cmd
}

// classifyCommand finds the recognized tool (or raw-HTTP client) a command
// invokes and returns its key and profile. ok is false for plain shell.
func classifyCommand(cmd string) (toolKey string, prof toolProfile, raw bool, ok bool) {
	// First recognized binary basename by position wins. Skip env assignments and
	// absolute paths by taking the basename of each bare token.
	best := -1
	for _, tok := range reBinToken.FindAllStringIndex(cmd, -1) {
		word := cmd[tok[0]:tok[1]]
		base := word
		if i := strings.LastIndexByte(base, '/'); i >= 0 {
			base = base[i+1:]
		}
		if base == "" || strings.Contains(word, "=") {
			continue
		}
		if p, isScanner := scannerRegistry[base]; isScanner {
			if best == -1 || tok[0] < best {
				return base, p, false, true
			}
		}
		if rawHTTPTools[base] {
			if best == -1 || tok[0] < best {
				toolKey, raw, ok = base, true, true
				best = tok[0]
			}
		}
	}
	if ok {
		return toolKey, toolProfile{technique: "raw HTTP request"}, true, true
	}
	return "", toolProfile{}, false, false
}

// parseRequest pulls the target URL, HTTP method and parameter names out of a
// command. Best-effort: a missing piece is left empty rather than guessed.
func parseRequest(cmd, toolKey string, raw bool) (rawURL, host, method string, params []string) {
	if m := reTestURL.FindString(cmd); m != "" {
		rawURL = strings.TrimRight(m, "/'\")")
		if u, err := url.Parse(rawURL); err == nil {
			host = u.Hostname()
			for k := range u.Query() {
				params = append(params, k)
			}
		}
	}
	// Method: -X / --request, or implied POST by a data flag.
	if m := regexp.MustCompile(`(?i)(?:-X|--request)\s+([A-Za-z]+)`).FindStringSubmatch(cmd); m != nil {
		method = strings.ToUpper(m[1])
	} else if raw && regexp.MustCompile(`(?i)(?:--data(?:-raw|-binary|-urlencode)?|-d|-F|--form)\b`).MatchString(cmd) {
		method = "POST"
	} else if rawURL != "" {
		method = "GET"
	}
	// Explicit tested parameters: ghauri/sqlmap -p name[,name].
	if !raw {
		for _, m := range regexp.MustCompile(`(?i)(?:-p|--param)\s+([A-Za-z0-9_,]+)`).FindAllStringSubmatch(cmd, -1) {
			params = append(params, strings.Split(m[1], ",")...)
		}
	}
	// data keys: -d key=val&k2=v2.
	for _, m := range regexp.MustCompile(`(?i)(?:--data(?:-raw|-urlencode)?|-d)\s+('[^']*'|"[^"]*"|\S+)`).FindAllStringSubmatch(cmd, -1) {
		v := strings.Trim(m[1], `'"`)
		for _, pair := range strings.Split(v, "&") {
			if k, _, found := strings.Cut(pair, "="); found && k != "" {
				params = append(params, k)
			}
		}
	}
	return rawURL, host, method, dedupeSorted(params)
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

const maxResultSummary = 600

// blocksText joins the text of a tool result and redacts auth material from it
// (output can echo Set-Cookie / tokens), then truncates for a summary.
func blocksText(res actool.Result) string {
	var b strings.Builder
	for _, c := range res.Content {
		if c.Text != "" {
			b.WriteString(c.Text)
			b.WriteByte('\n')
		}
	}
	s := redactCommand(strings.TrimSpace(b.String()))
	if len(s) > maxResultSummary {
		s = s[:maxResultSummary] + "…"
	}
	return s
}

// statusFor maps the real outcome of the tool call to a lifecycle status. It
// never returns vuln_found: a confirmed vulnerability is established only by a
// report_finding linkage, not by a scanner's exit code or a 200 response.
func statusFor(res actool.Result, callErr error) string {
	if callErr != nil {
		msg := callErr.Error()
		if strings.Contains(msg, "TARGET_") || strings.Contains(strings.ToLower(msg), "denied") ||
			strings.Contains(strings.ToLower(msg), "blocked") || strings.Contains(strings.ToLower(msg), "egress") {
			return db.TestStatusBlocked
		}
		return db.TestStatusFailed
	}
	if res.IsError {
		return db.TestStatusFailed
	}
	return db.TestStatusCompleted
}

// deriveTestExecution turns one real tool invocation into a test-execution
// record, or reports ok=false when the invocation is not a test (plain shell, a
// non-HTTP tool). Only Bash commands and the WebFetch HTTP tool qualify.
func deriveTestExecution(toolName string, input json.RawMessage, res actool.Result, callErr error, ri agent.RunInfo, toolUseID string) (db.TestExecution, bool) {
	if ri.TaskID <= 0 {
		return db.TestExecution{}, false // only task assessments are tracked
	}
	var toolKey, rawURL, host, method string
	var prof toolProfile
	var params []string
	var payload string

	switch toolName {
	case "Bash":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) != nil || strings.TrimSpace(in.Command) == "" {
			return db.TestExecution{}, false
		}
		var raw, ok bool
		toolKey, prof, raw, ok = classifyCommand(in.Command)
		if !ok {
			return db.TestExecution{}, false
		}
		rawURL, host, method, params = parseRequest(in.Command, toolKey, raw)
		payload = redactCommand(strings.TrimSpace(in.Command))
	case "WebFetch":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) != nil || strings.TrimSpace(in.URL) == "" {
			return db.TestExecution{}, false
		}
		toolKey = "WebFetch"
		prof = toolProfile{technique: "raw HTTP request"}
		rawURL = strings.TrimSpace(in.URL)
		method = "GET"
		if u, err := url.Parse(rawURL); err == nil {
			host = u.Hostname()
			for k := range u.Query() {
				params = append(params, k)
			}
		}
		params = dedupeSorted(params)
		payload = redactCommand(rawURL)
	default:
		return db.TestExecution{}, false
	}

	paramsJSON, _ := json.Marshal(params)
	if len(paramsJSON) == 0 {
		paramsJSON = []byte("[]")
	}
	tcName := prof.technique
	if tcName == "" {
		tcName = toolKey
	}
	te := db.TestExecution{
		TaskID:        ri.TaskID,
		AgentKey:      "",
		ToolKey:       toolKey,
		TargetHost:    host,
		EndpointURL:   rawURL,
		HTTPMethod:    method,
		Params:        paramsJSON,
		Phase:         prof.phase,
		OWASPCategory: prof.owasp,
		TestCaseName:  tcName,
		Methodology:   prof.methodology,
		Technique:     prof.technique,
		PayloadRef:    payload,
		Status:        statusFor(res, callErr),
		ResultSummary: blocksText(res),
		DedupeKey:     execDedupeKey(toolUseID, ri.IntentID, toolKey, payload),
	}
	if ri.IntentID > 0 {
		id := ri.IntentID
		te.IntentNodeID = &id
	}
	return te, true
}

// execDedupeKey is stable per real invocation: the tool_use id when present
// (one Call per tool_use block), otherwise a hash of intent+tool+command so a
// retry of the identical command folds into one row rather than duplicating.
func execDedupeKey(toolUseID string, intentID int64, toolKey, payload string) string {
	if toolUseID != "" {
		return "tooluse:" + toolUseID
	}
	sum := sha1.Sum([]byte(fmt.Sprintf("%d|%s|%s", intentID, toolKey, payload)))
	return "cmd:" + hex.EncodeToString(sum[:])
}
