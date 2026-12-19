package db

import (
	"testing"
)

// netRows returns this task's ip/cidr scope rows for a given net text.
func netRows(t *testing.T, as *AssetStore, taskID int64, net string) []TaskScope {
	t.Helper()
	all, err := as.ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	var out []TaskScope
	for _, r := range all {
		if (r.Kind == "ip" || r.Kind == "cidr") && r.Net == net {
			out = append(out, r)
		}
	}
	return out
}

// TestApproveSingleHostIPPromotesInPlace pins the bug fix: approving a single-host
// IP that was auto-added as kind 'ip' promotes THAT row to approved in place,
// instead of inserting a duplicate kind 'cidr' row that left the original pending
// (which stuck the approval banner). It holds whether the operator value carries
// an explicit /32 or not, and whether the request names kind 'ip' or 'cidr'.
func TestApproveSingleHostIPPromotesInPlace(t *testing.T) {
	dsn := scratchDSN(t, "ts_approve_inplace")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()
	as := d.Assets()

	cases := []struct {
		name        string
		net         string
		approveKind string
		approveVal  string
	}{
		{"ip kind with /32", "203.0.113.5/32", "ip", "203.0.113.5/32"},
		{"ip kind bare", "203.0.113.6/32", "ip", "203.0.113.6"},
		{"cidr kind /32 converges on ip", "203.0.113.7/32", "cidr", "203.0.113.7/32"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTaskWithOptions("approve-"+tc.net, "goal", TaskCreateOptions{})
			if err != nil {
				t.Fatalf("CreateTaskWithOptions: %v", err)
			}
			// Auto-discovered, unapproved single-host row, exactly as resolve writes it.
			if _, err := d.Exec(
				`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1,'ip',$2::cidr,'auto',FALSE)`,
				task.ID, tc.net); err != nil {
				t.Fatalf("seed auto ip row: %v", err)
			}

			if _, err := as.AddOperatorScope(task.ID, tc.approveKind, tc.approveVal, "operator approve"); err != nil {
				t.Fatalf("AddOperatorScope: %v", err)
			}

			rows := netRows(t, as, task.ID, tc.net)
			if len(rows) != 1 {
				t.Fatalf("want exactly 1 scope row for %s after approve (no duplicate), got %d: %+v", tc.net, len(rows), rows)
			}
			r := rows[0]
			if r.Kind != "ip" {
				t.Errorf("row kind = %q, want ip (single-host net)", r.Kind)
			}
			if !r.ApprovedByOperator {
				t.Errorf("row not approved after operator approve: %+v", r)
			}
		})
	}
}

// TestDismissTaskScope pins the exclude/dismiss behavior: it hides a pending row
// (dismissed=true) while leaving it unapproved (no egress), is a no-op against an
// already-approved row, and is cleared when the operator later approves the entry.
func TestDismissTaskScope(t *testing.T) {
	dsn := scratchDSN(t, "ts_dismiss")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()
	as := d.Assets()

	task, err := d.CreateTaskWithOptions("dismiss-task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	const net = "198.51.100.9/32"
	if _, err := d.Exec(
		`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1,'ip',$2::cidr,'auto',FALSE)`,
		task.ID, net); err != nil {
		t.Fatalf("seed auto ip row: %v", err)
	}

	// Dismiss hides the row but leaves it unapproved.
	n, err := as.DismissTaskScope(task.ID, "ip", net)
	if err != nil {
		t.Fatalf("DismissTaskScope: %v", err)
	}
	if n != 1 {
		t.Fatalf("DismissTaskScope affected %d rows, want 1", n)
	}
	rows := netRows(t, as, task.ID, net)
	if len(rows) != 1 || !rows[0].Dismissed || rows[0].ApprovedByOperator {
		t.Fatalf("after dismiss want 1 row dismissed+unapproved, got %+v", rows)
	}

	// Re-dismissing an already-dismissed row is harmless (still matches, stays true).
	if _, err := as.DismissTaskScope(task.ID, "ip", net); err != nil {
		t.Fatalf("second DismissTaskScope: %v", err)
	}

	// Approving the entry clears the dismissal and grants approval, with no duplicate.
	if _, err := as.AddOperatorScope(task.ID, "ip", net, "operator approve"); err != nil {
		t.Fatalf("AddOperatorScope after dismiss: %v", err)
	}
	rows = netRows(t, as, task.ID, net)
	if len(rows) != 1 {
		t.Fatalf("want 1 row after approve, got %d: %+v", len(rows), rows)
	}
	if rows[0].Dismissed || !rows[0].ApprovedByOperator {
		t.Fatalf("approve must clear dismissal and approve: %+v", rows[0])
	}

	// Dismiss never downgrades an approved row.
	if _, err := as.DismissTaskScope(task.ID, "ip", net); err != nil {
		t.Fatalf("DismissTaskScope on approved row: %v", err)
	}
	rows = netRows(t, as, task.ID, net)
	if rows[0].Dismissed || !rows[0].ApprovedByOperator {
		t.Fatalf("dismiss must not touch an approved row: %+v", rows[0])
	}
}
