package db

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// Arsenal presets and hardening rules ported from the artex-arsenal-kit
// (github.com/JoasASantos/artex-arsenal-kit, MIT). The kit shipped these as
// JSON that its external installer POSTed to /api/mcp and /api/intercept/rules
// with an operator JWT. EMVI bakes them in as first-class built-in seeds
// instead, so they ship with the platform and need no external installer.
//
// Env var and path references were translated for this fork (ARTEX_* → EMVI_*,
// /opt/artex-c2 → /opt/emvi-arsenal/c2). The data lives in db/arsenal_data/*.json
// so the regexes keep their exact upstream form; translate.py in the kit import
// did the rename. Both seeds are idempotent and gated by their own settings flag,
// exactly like the other built-in seeds: a later disable or delete by the
// operator is never resurrected on restart, and no agent tool can read or edit
// either table, so an agent cannot lower them.

//go:embed arsenal_data/mcp_presets.json
var arsenalMCPPresetsJSON []byte

//go:embed arsenal_data/intercept_rules.json
var arsenalInterceptRulesJSON []byte

type arsenalMCPPreset struct {
	Name           string            `json:"name"`
	Transport      string            `json:"transport"`
	Command        string            `json:"command"`
	Args           []string          `json:"args"`
	Env            map[string]string `json:"env"`
	URL            string            `json:"url"`
	Enabled        bool              `json:"enabled"`
	Insecure       bool              `json:"insecure"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}

type arsenalRule struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

// seedArsenalMCPPresets inserts the arsenal MCP presets once, all DISABLED, so
// the operator sees them in the console and enables the ones whose backing
// server they actually run (reverse-engineering servers, Burp, Metasploit, the
// vendored C2 adapters and redirector). Insert only if the name is absent, so a
// user's later edit/enable/delete is never clobbered on restart. The two
// vendored-backend presets (c2-adapters, redirector) point at their shipped
// locations but stay disabled until the operator wires the backend.
func (d *DB) seedArsenalMCPPresets() error {
	if v, _, _ := d.GetSetting("arsenal_mcp_presets_v1"); v == "done" {
		return nil
	}
	var presets []arsenalMCPPreset
	if err := json.Unmarshal(arsenalMCPPresetsJSON, &presets); err != nil {
		return fmt.Errorf("decode arsenal mcp presets: %w", err)
	}
	for _, p := range presets {
		args := p.Args
		if args == nil {
			args = []string{}
		}
		argsRaw, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("preset %q args: %w", p.Name, err)
		}
		env := p.Env
		if env == nil {
			env = map[string]string{}
		}
		envRaw, err := json.Marshal(env)
		if err != nil {
			return fmt.Errorf("preset %q env: %w", p.Name, err)
		}
		// env is stored as plaintext JSON here, like the built-in browser seed: the
		// secrets-at-rest key is not loaded this early in startup, so sealing would
		// fail, and openSecret passes an unsealed value through unchanged. These
		// preset envs hold only non-secret placeholders (e.g. "Bearer REPLACE_ME");
		// when the operator edits one in the console, SaveMCP seals it on write.
		timeout := p.TimeoutSeconds
		if timeout <= 0 {
			timeout = 120
		}
		if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, url, enabled, insecure, timeout_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, $5, NULLIF($6,''), $7, $8, $9)
ON CONFLICT (name) DO NOTHING`,
			p.Name, p.Transport, p.Command, string(argsRaw), string(envRaw), p.URL, p.Enabled, p.Insecure, timeout,
		); err != nil {
			return fmt.Errorf("seed mcp preset %q: %w", p.Name, err)
		}
	}
	return d.SetSetting("arsenal_mcp_presets_v1", "done")
}

// seedArsenalHardeningRules inserts the arsenal approval/deny tripwires once:
// third-party code download, git clone, package install, remote-content-piped-to-shell
// (all ask, 30-min timeout → deny), server key/DSN access (hard deny), and
// decoy/honeypot artifact execution (ask). intercept_rules.name has no unique
// index, so the insert is conditional on the name — a restart between inserts and
// SetSetting re-runs them without duplicating. Gated by its own flag so a later
// disable is never undone on restart.
func (d *DB) seedArsenalHardeningRules() error {
	if v, _, _ := d.GetSetting("arsenal_intercept_rules_v1"); v == "done" {
		return nil
	}
	var rules []arsenalRule
	if err := json.Unmarshal(arsenalInterceptRulesJSON, &rules); err != nil {
		return fmt.Errorf("decode arsenal intercept rules: %w", err)
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.Name, r.Enabled, r.Priority, r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message,
			r.TimeoutEnabled, r.TimeoutSeconds, r.TimeoutAction,
		); err != nil {
			return fmt.Errorf("seed arsenal rule %q: %w", r.Name, err)
		}
	}
	return d.SetSetting("arsenal_intercept_rules_v1", "done")
}
