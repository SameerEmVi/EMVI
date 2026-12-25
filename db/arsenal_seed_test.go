package db

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// The embedded arsenal data must parse, every regex rule must compile under Go's
// RE2 engine (ARTEX used the same engine, but a bad hand-edit would only surface
// at seed time otherwise), and no ARTEX_* reference may survive the fork rename.
// This part needs no database.
func TestArsenalDataIsValid(t *testing.T) {
	var presets []arsenalMCPPreset
	if err := json.Unmarshal(arsenalMCPPresetsJSON, &presets); err != nil {
		t.Fatalf("mcp presets: %v", err)
	}
	if len(presets) != 12 {
		t.Errorf("mcp presets: got %d, want 12", len(presets))
	}
	for _, p := range presets {
		if p.Enabled {
			t.Errorf("preset %q seeded enabled; must ship disabled", p.Name)
		}
		switch p.Transport {
		case "stdio":
			if p.Command == "" {
				t.Errorf("preset %q stdio has no command", p.Name)
			}
		case "http", "sse":
			if p.URL == "" {
				t.Errorf("preset %q %s has no url", p.Name, p.Transport)
			}
		default:
			t.Errorf("preset %q invalid transport %q", p.Name, p.Transport)
		}
	}

	var rules []arsenalRule
	if err := json.Unmarshal(arsenalInterceptRulesJSON, &rules); err != nil {
		t.Fatalf("intercept rules: %v", err)
	}
	if len(rules) != 6 {
		t.Errorf("intercept rules: got %d, want 6", len(rules))
	}
	for _, r := range rules {
		if r.MatchType == "regex" {
			if _, err := regexp.Compile(r.Pattern); err != nil {
				t.Errorf("rule %q pattern does not compile: %v", r.Name, err)
			}
		}
		if r.MatchTarget != "tool_input" && r.MatchTarget != "tool_name" {
			t.Errorf("rule %q invalid match_target %q", r.Name, r.MatchTarget)
		}
		if r.Action != "ask" && r.Action != "deny" {
			t.Errorf("rule %q invalid action %q", r.Name, r.Action)
		}
	}

	// No un-translated upstream reference may remain in the shipped data.
	for name, raw := range map[string][]byte{"mcp_presets.json": arsenalMCPPresetsJSON, "intercept_rules.json": arsenalInterceptRulesJSON} {
		if strings.Contains(string(raw), "ARTEX_") || strings.Contains(string(raw), "artex-c2") {
			t.Errorf("%s still contains an ARTEX_/artex-c2 reference after the fork rename", name)
		}
	}
}

// Both seeds run once in Open; re-running after clearing the flag must not
// duplicate rows, matching the other built-in seeds' idempotency contract.
func TestArsenalSeedsAreIdempotent(t *testing.T) {
	d := openTargetDB(t) // Open already ran both seeds once

	for range 2 {
		if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('arsenal_mcp_presets_v1','arsenal_intercept_rules_v1')`); err != nil {
			t.Fatal(err)
		}
		if err := d.seedArsenalMCPPresets(); err != nil {
			t.Fatalf("mcp preset seed re-run: %v", err)
		}
		if err := d.seedArsenalHardeningRules(); err != nil {
			t.Fatalf("rule seed re-run: %v", err)
		}
	}

	for _, name := range []string{"c2-adapters", "redirector", "burp-mcp", "metasploit-mcp"} {
		var n int
		var enabled bool
		if err := d.QueryRow(`SELECT count(*), COALESCE(bool_or(enabled), false) FROM mcp_servers WHERE name = $1`, name).Scan(&n, &enabled); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("preset %q: %d rows, want 1", name, n)
		}
		if enabled {
			t.Errorf("preset %q seeded enabled; must be disabled", name)
		}
	}
	for _, name := range []string{
		"[arsenal] git clone",
		"[arsenal] Access to server keys or DSN",
		"[arsenal] Decoy/honeypot artifact execution (ArtexPot-style)",
	} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name = $1`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("rule %q: %d rows, want 1", name, n)
		}
	}
}
