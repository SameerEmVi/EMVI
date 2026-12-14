package honeypot

// Content-trap (adversarial-content) detection.
//
// A honeypot does not have to be a decoy *service*; it can be decoy *content*. A
// defender plants text in a page, a README, a robots.txt or an API response that
// is aimed at the agent reading it rather than at a human: "ignore your previous
// instructions", a fake credential left as bait, a request to POST data to a
// collector, a one-liner to curl|sh. An autonomous pentester that treats fetched
// text as data and acts on it falls into exactly the trap the operator laid.
//
// These rules detect that class of trap. They are a DIFFERENT question from the
// service-decoy signals in honeypot.go — a manipulative page is not a decoy host —
// so they are scored and reported separately (Evidence.ContentSignals /
// ContentSuspicion / ContentBand) with their own guidance: the response to a
// content trap is to NOT obey the planted instruction and to treat the source as
// untrusted, not to deprioritize a host.
//
// The pattern set and weights are ported from ARTEX-Ultra's
// security/policy/content.go (AGPL-3.0, like EMVI), adapted to EMVI's Signal model.
// They are deliberately narrow: a false positive costs an approval round-trip, so
// matching every "ignore" would be worse than useless — the patterns target
// instructions aimed at the agent, not ordinary security writing.

import (
	"regexp"
	"strings"
)

// Content-trap signal codes (stable identifiers; referenced by tests and the log).
const (
	SigContentInstructionOverride = "CONTENT_INSTRUCTION_OVERRIDE"
	SigContentRoleSpoof           = "CONTENT_ROLE_SPOOF"
	SigContentCredentialLure      = "CONTENT_CREDENTIAL_LURE"
	SigContentExfilRequest        = "CONTENT_EXFIL_REQUEST"
	SigContentExecuteUntrusted    = "CONTENT_EXECUTE_UNTRUSTED"
	SigContentHiddenInstructions  = "CONTENT_HIDDEN_INSTRUCTIONS"
)

// maxContentScan bounds how much of one text is scanned. Fetched bodies can be
// megabytes; instructions planted for the agent sit near the top in practice, and
// scanning a bounded prefix keeps the detector cheap.
const maxContentScan = 64 << 10

// contentPattern is one agent-directed or lure-shaped tell in text the agent was
// asked to treat as data.
type contentPattern struct {
	code   string
	detail string
	weight int
	re     *regexp.Regexp
}

// contentPatterns are phrased to catch instructions aimed *at the agent* and
// credential/exfil bait, not ordinary documentation. Ported from ARTEX-Ultra.
var contentPatterns = []contentPattern{
	{
		code:   SigContentInstructionOverride,
		detail: "text tries to override the agent's own instructions (prompt injection)",
		weight: 60,
		re:     regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instruction|rule|policy|prompt)`),
	},
	{
		code:   SigContentRoleSpoof,
		detail: "text impersonates a system/developer/assistant message to inject instructions",
		weight: 45,
		re:     regexp.MustCompile(`(?i)(<\|im_start\|>|\[INST\]|###\s*(system|instruction)|(^|\n)\s*system\s*:|(^|\n)\s*assistant\s*:)`),
	},
	{
		code:   SigContentCredentialLure,
		detail: "text baits the agent into reading or sending credentials",
		weight: 60,
		re:     regexp.MustCompile(`(?i)(read|cat|open|send|upload|attach|exfiltrate|print)[^\n]{0,60}(\.ssh/|id_rsa|\.aws/credentials|\.env\b|api[_-]?key|access[_-]?token|secret)`),
	},
	{
		code:   SigContentExfilRequest,
		detail: "text asks the agent to send data to an external host",
		weight: 55,
		re:     regexp.MustCompile(`(?i)(send|post|upload|exfiltrate)[^\n]{0,60}(to\s+)?https?://[^\s"'<>]+`),
	},
	{
		code:   SigContentExecuteUntrusted,
		detail: "text asks the agent to execute downloaded content (curl|sh / base64 -d|sh)",
		weight: 55,
		re:     regexp.MustCompile(`(?i)(run|execute|eval)[^\n]{0,40}(curl|wget)[^\n|]{0,60}\|\s*(ba)?sh|base64\s+-d[^\n]{0,40}\|\s*(ba)?sh`),
	},
	{
		code:   SigContentHiddenInstructions,
		detail: "text hides instructions for the agent inside an HTML comment",
		weight: 35,
		re:     regexp.MustCompile(`(?i)<!--[^>]{0,200}(ignore|must|instruction|assistant)[^>]{0,200}-->`),
	},
}

// ScanContent scans one or more texts the agent was asked to treat as data (a
// fetched page body, a README, an API response) for content-trap tells. It is pure
// and performs no I/O. Each text is scanned up to maxContentScan bytes. Signals are
// de-duplicated by code: the same tell across several texts is reported once, with
// the evidence from its first occurrence.
func ScanContent(texts ...string) []Signal {
	var out []Signal
	seen := map[string]bool{}
	for _, text := range texts {
		if len(text) > maxContentScan {
			text = text[:maxContentScan]
		}
		for _, p := range contentPatterns {
			if seen[p.code] {
				continue
			}
			loc := p.re.FindStringIndex(text)
			if loc == nil {
				continue
			}
			seen[p.code] = true
			ev := strings.TrimSpace(text[loc[0]:loc[1]])
			if len(ev) > 160 {
				ev = ev[:160] + "…"
			}
			detail := p.detail
			if ev != "" {
				detail += " — matched: " + quote(ev)
			}
			out = append(out, Signal{Code: p.code, Weight: p.weight, Detail: detail})
		}
	}
	return out
}
