package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/SameerEmVi/emvi/agent"
	"github.com/SameerEmVi/emvi/db"
)

func bashInput(cmd string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return b
}

func okResult(text string) actool.Result {
	return actool.Result{Content: []llm.ContentBlock{{Text: text}}}
}

func TestDeriveTestExecution(t *testing.T) {
	ri := agent.RunInfo{TaskID: 7, IntentID: 42}

	t.Run("ghauri classified as SQLi", func(t *testing.T) {
		te, ok := deriveTestExecution("Bash", bashInput("ghauri -u https://example.com/api/v1/users/1?id=1 -p id --batch"),
			okResult("[INFO] parameter 'id' appears to be injectable"), nil, ri, "tu-1")
		if !ok {
			t.Fatal("ghauri not recorded")
		}
		if te.ToolKey != "ghauri" || te.OWASPCategory != "A03:2021-Injection" || te.Phase != db.PhaseSecurityTest {
			t.Fatalf("classification wrong: %+v", te)
		}
		if te.EndpointURL == "" || te.TargetHost != "example.com" || te.HTTPMethod != "GET" {
			t.Fatalf("request parse wrong: url=%q host=%q method=%q", te.EndpointURL, te.TargetHost, te.HTTPMethod)
		}
		if !strings.Contains(string(te.Params), "id") {
			t.Fatalf("params missing id: %s", te.Params)
		}
		if te.Status != db.TestStatusCompleted {
			t.Fatalf("status=%q want completed", te.Status)
		}
		if te.IntentNodeID == nil || *te.IntentNodeID != 42 {
			t.Fatalf("intent link wrong: %v", te.IntentNodeID)
		}
		if te.DedupeKey != "tooluse:tu-1" {
			t.Fatalf("dedupe=%q", te.DedupeKey)
		}
	})

	t.Run("plain shell ignored", func(t *testing.T) {
		if _, ok := deriveTestExecution("Bash", bashInput("ls -la /work && cat notes.txt"), okResult("total 0"), nil, ri, "x"); ok {
			t.Fatal("plain shell should not be recorded")
		}
	})

	t.Run("raw curl recorded and redacted", func(t *testing.T) {
		cmd := `curl -X POST https://example.com/login -H 'Authorization: Bearer sk_live_SECRET123' -H 'Cookie: session=abcd1234' -d 'user=admin&password=hunter2'`
		te, ok := deriveTestExecution("Bash", bashInput(cmd), okResult("HTTP/1.1 302"), nil, ri, "tu-2")
		if !ok {
			t.Fatal("raw curl not recorded")
		}
		if te.ToolKey != "curl" || te.HTTPMethod != "POST" {
			t.Fatalf("raw http parse wrong: %+v", te)
		}
		for _, secret := range []string{"sk_live_SECRET123", "abcd1234", "hunter2"} {
			if strings.Contains(te.PayloadRef, secret) {
				t.Fatalf("payload leaked %q: %s", secret, te.PayloadRef)
			}
		}
		if !strings.Contains(te.PayloadRef, "REDACTED") {
			t.Fatalf("payload not redacted: %s", te.PayloadRef)
		}
		if !strings.Contains(string(te.Params), "user") || !strings.Contains(string(te.Params), "password") {
			t.Fatalf("data params missing: %s", te.Params)
		}
	})

	t.Run("WebFetch recorded as raw http", func(t *testing.T) {
		in, _ := json.Marshal(map[string]string{"url": "https://example.com/robots.txt"})
		te, ok := deriveTestExecution("WebFetch", in, okResult("User-agent: *"), nil, ri, "tu-3")
		if !ok || te.ToolKey != "WebFetch" || te.HTTPMethod != "GET" || te.TargetHost != "example.com" {
			t.Fatalf("WebFetch derive wrong: ok=%v te=%+v", ok, te)
		}
	})

	t.Run("no task not recorded", func(t *testing.T) {
		if _, ok := deriveTestExecution("Bash", bashInput("nuclei -u https://x"), okResult(""), nil, agent.RunInfo{}, "x"); ok {
			t.Fatal("non-task run should not be recorded")
		}
	})

	t.Run("gate denial is blocked", func(t *testing.T) {
		te, ok := deriveTestExecution("Bash", bashInput("nuclei -u https://example.com -t cves/"), actool.Result{},
			errors.New("TARGET_RESOLVE_FAILED: no such host"), ri, "tu-4")
		if !ok || te.Status != db.TestStatusBlocked {
			t.Fatalf("want blocked, got ok=%v status=%q", ok, te.Status)
		}
	})

	t.Run("tool error is failed", func(t *testing.T) {
		te, ok := deriveTestExecution("Bash", bashInput("sqlmap -u https://example.com/?q=1"), actool.Result{IsError: true}, nil, ri, "tu-5")
		if !ok || te.Status != db.TestStatusFailed {
			t.Fatalf("want failed, got ok=%v status=%q", ok, te.Status)
		}
	})
}
