package db

import (
	"encoding/json"
	"strconv"
	"testing"
)

// TestRecordTestExecution covers the recorder's core contract: idempotency on
// (task_id, dedupe_key), no status regression on replay, evidence linkage, the
// per-endpoint view and the coverage aggregate — all computed from records.
func TestRecordTestExecution(t *testing.T) {
	dsn := scratchDSN(t, "test_execution")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	var expID, taskID, assetID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('exec fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('exec', 'exec', 'exec', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type) VALUES ('endpoint') RETURNING id`).Scan(&assetID); err != nil {
		t.Fatalf("insert asset: %v", err)
	}

	// "Ran ghauri against GET /api/v1/users/1" — recorded as a tool run on a request.
	base := TestExecution{
		TaskID:          taskID,
		EndpointAssetID: &assetID,
		AgentKey:        "worker",
		AgentName:       "work#1",
		ToolKey:         "ghauri",
		TargetHost:      "example.com",
		EndpointURL:     "https://example.com/api/v1/users/1",
		HTTPMethod:      "GET",
		Params:          json.RawMessage(`["id"]`),
		Phase:           PhaseSecurityTest,
		OWASPCategory:   "A03:2021-Injection",
		TestCaseName:    "SQL injection (ghauri)",
		Technique:       "error-based SQLi",
		PayloadRef:      "ghauri -u .../users/1 -p id",
		Status:          TestStatusRunning,
		DedupeKey:       "intent:42|endpoint:" + strconv.FormatInt(assetID, 10) + "|tool:ghauri",
	}
	id, err := d.RecordTestExecution(base)
	if err != nil || id == 0 {
		t.Fatalf("record (insert): id=%d err=%v", id, err)
	}

	// Replay the SAME event with an earlier status: must not insert a duplicate and
	// must not regress the status from running back to planned.
	base.Status = TestStatusPlanned
	id2, err := d.RecordTestExecution(base)
	if err != nil {
		t.Fatalf("record (replay): %v", err)
	}
	if id2 != id {
		t.Fatalf("replay created a new row: id=%d id2=%d (dedupe failed)", id, id2)
	}
	list, err := d.TestExecutionsForTask(taskID)
	if err != nil || len(list) != 1 {
		t.Fatalf("TestExecutionsForTask: len=%d err=%v (want exactly 1, idempotent)", len(list), err)
	}
	if list[0].Status != TestStatusRunning {
		t.Fatalf("status regressed to %q, want still running", list[0].Status)
	}

	// Terminal outcome: vuln found, with a finding link.
	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, name, severity) VALUES ($1,'SQLi','high') RETURNING id`, taskID).Scan(&findingID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	if err := d.SetTestExecutionStatus(id, TestStatusVulnFound, "confirmed error-based SQLi on id", &findingID); err != nil {
		t.Fatalf("SetTestExecutionStatus vuln: %v", err)
	}
	// Regression guard: a late "running" must not undo vuln_found.
	if err := d.SetTestExecutionStatus(id, TestStatusRunning, "", nil); err != nil {
		t.Fatalf("SetTestExecutionStatus late running: %v", err)
	}
	ep, err := d.TestExecutionsForEndpoint(assetID)
	if err != nil || len(ep) != 1 {
		t.Fatalf("TestExecutionsForEndpoint: len=%d err=%v", len(ep), err)
	}
	got := ep[0]
	if got.Status != TestStatusVulnFound {
		t.Fatalf("status=%q, want vuln_found (no regression)", got.Status)
	}
	if got.FindingID == nil || *got.FindingID != findingID {
		t.Fatalf("finding_id=%v, want %d", got.FindingID, findingID)
	}
	if got.CompletedAt == nil {
		t.Fatalf("completed_at not stamped for terminal status")
	}
	if got.ResultSummary != "confirmed error-based SQLi on id" {
		t.Fatalf("result_summary=%q", got.ResultSummary)
	}

	// Evidence.
	evID, err := d.AddExecutionEvidence(ExecutionEvidence{ExecutionID: id, RequestReference: "snap:req1", ResponseReference: "snap:resp1", EvidenceSummary: "500 on quote payload"})
	if err != nil || evID == 0 {
		t.Fatalf("AddExecutionEvidence: id=%d err=%v", evID, err)
	}
	evs, err := d.ExecutionEvidenceFor(id)
	if err != nil || len(evs) != 1 || evs[0].EvidenceSummary != "500 on quote payload" {
		t.Fatalf("ExecutionEvidenceFor: %+v err=%v", evs, err)
	}

	// Coverage, from records.
	cov, err := d.TestCoverageForTask(taskID)
	if err != nil {
		t.Fatalf("TestCoverageForTask: %v", err)
	}
	if cov.TotalExecutions != 1 || cov.VulnFound != 1 || cov.EndpointsTested != 1 {
		t.Fatalf("coverage=%+v, want total=1 vuln=1 endpoints=1", cov)
	}
	if cov.ByStatus[TestStatusVulnFound] != 1 {
		t.Fatalf("by_status=%v", cov.ByStatus)
	}

	// Validation errors.
	if _, err := d.RecordTestExecution(TestExecution{TaskID: taskID, DedupeKey: "x", Status: "bogus"}); err == nil {
		t.Fatalf("invalid status accepted")
	}
	if _, err := d.RecordTestExecution(TestExecution{TaskID: taskID, Status: TestStatusPlanned}); err == nil {
		t.Fatalf("missing dedupe_key accepted")
	}
}
