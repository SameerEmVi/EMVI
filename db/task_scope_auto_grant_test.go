package db

import "testing"

// TestScopeAutoGrantLiftsApproval verifies EMVI_SCOPE_AUTO_GRANT semantics: with
// ScopeAutoGrant on, an agent-added (approved_by_operator=false) scope row grants
// egress through TaskEgressGrants, while an expanded row still grants nothing; and
// with it off, the agent row grants nothing (the default deny-by-default gate).
func TestScopeAutoGrantLiftsApproval(t *testing.T) {
	dsn := scratchDSN(t, "scope_auto_grant")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('auto grant fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('ag', 'ag', 'ag', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	seeds := []string{
		`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'subdomain', 'agent.test', 'agent', false)`,
		`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '203.0.113.9/32', 'agent', false)`,
		`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator, expanded) VALUES ($1, 'subdomain', 'expanded.test', 'agent', false, true)`,
	}
	for _, s := range seeds {
		if _, err := d.Exec(s, taskID); err != nil {
			t.Fatalf("seed (%s): %v", s, err)
		}
	}

	has := func(grants []ScopeEgress, kind, value string) bool {
		for _, g := range grants {
			if g.Kind == kind && g.Value == value {
				return true
			}
		}
		return false
	}

	// Default (gate on): the unapproved agent rows grant nothing.
	ScopeAutoGrant = false
	off, err := d.TaskEgressGrants(taskID)
	if err != nil {
		t.Fatalf("TaskEgressGrants (gate on): %v", err)
	}
	if len(off) != 0 {
		t.Fatalf("gate on: unapproved rows must grant nothing, got %+v", off)
	}

	// Auto-grant on: the unexpanded agent rows grant egress; expanded still does not.
	ScopeAutoGrant = true
	defer func() { ScopeAutoGrant = false }()
	on, err := d.TaskEgressGrants(taskID)
	if err != nil {
		t.Fatalf("TaskEgressGrants (auto-grant): %v", err)
	}
	if !has(on, "domain", "agent.test") {
		t.Errorf("auto-grant: want domain agent.test, got %+v", on)
	}
	if !has(on, "cidr", "203.0.113.9/32") {
		t.Errorf("auto-grant: want cidr 203.0.113.9/32, got %+v", on)
	}
	for _, g := range on {
		if g.Kind == "domain" && g.Value == "expanded.test" {
			t.Errorf("auto-grant: expanded row must still grant nothing, got %+v", on)
		}
	}
}
