package db

import "testing"

// TestFindingLinksIntentExecutions covers Phase-1c: recording a finding under an
// intent flips that intent's real test executions to vuln_found and links the
// finding — but leaves reconnaissance executions under the same intent alone, so
// a recon probe is never mislabeled as the vulnerability.
func TestFindingLinksIntentExecutions(t *testing.T) {
	d, err := Open(scratchDSN(t, "exec_finding_link"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("exec link", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	var intentID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'intent','{"text":"test /x for sqli"}',5,'open','test') RETURNING id`, task.ExplorationID).Scan(&intentID); err != nil {
		t.Fatalf("insert intent: %v", err)
	}

	mk := func(phase, dedupe string) int64 {
		id, err := d.RecordTestExecution(TestExecution{
			TaskID: task.ID, IntentNodeID: &intentID, ToolKey: "t", Phase: phase,
			Status: TestStatusCompleted, DedupeKey: dedupe,
		})
		if err != nil {
			t.Fatalf("record (%s): %v", phase, err)
		}
		return id
	}
	secID := mk(PhaseSecurityTest, "sec")
	reconID := mk(PhaseReconnaissance, "recon")

	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID,
		Summary: "sqli on x", Severity: "high",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	status := func(id int64) (string, *int64) {
		var st string
		var fid *int64
		if err := d.QueryRow(`SELECT status, finding_id FROM test_executions WHERE id=$1`, id).Scan(&st, &fid); err != nil {
			t.Fatalf("read %d: %v", id, err)
		}
		return st, fid
	}

	if st, fid := status(secID); st != TestStatusVulnFound || fid == nil || *fid != f.FindingID {
		t.Fatalf("security test exec: status=%q finding=%v, want vuln_found + finding %d", st, fid, f.FindingID)
	}
	if st, fid := status(reconID); st != TestStatusCompleted || fid != nil {
		t.Fatalf("recon exec must be untouched: status=%q finding=%v", st, fid)
	}
}
