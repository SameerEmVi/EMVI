package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Test execution lifecycle statuses. A 200 response never implies success or a
// vulnerability: status is set from the real outcome of the tool run, not the
// HTTP code. These are the only values the test_executions CHECK accepts.
const (
	TestStatusPlanned   = "planned"
	TestStatusQueued    = "queued"
	TestStatusRunning   = "running"
	TestStatusCompleted = "completed"
	TestStatusVulnFound = "vuln_found"
	TestStatusFailed    = "failed"
	TestStatusSkipped   = "skipped"
	TestStatusBlocked   = "blocked"
	TestStatusCancelled = "cancelled"
)

// Testing phases (test_executions.phase). Illustrative, not a fixed sequence:
// only phases that correspond to real activity are ever recorded.
const (
	PhaseReconnaissance = "reconnaissance"
	PhaseAttackSurface  = "attack_surface"
	PhaseSecurityTest   = "security_testing"
	PhaseValidation     = "validation"
	PhaseReporting      = "reporting"
)

// testStatusRank orders lifecycle progression so a replayed or late event never
// regresses a row: a terminal outcome is never overwritten by an earlier stage,
// and vuln_found outranks a plain completed when both arrive for the same run.
var testStatusRank = map[string]int{
	TestStatusPlanned:   1,
	TestStatusQueued:    2,
	TestStatusRunning:   3,
	TestStatusCompleted: 4,
	TestStatusFailed:    4,
	TestStatusSkipped:   4,
	TestStatusBlocked:   4,
	TestStatusCancelled: 4,
	TestStatusVulnFound: 5,
}

// ValidTestStatus reports whether s is an accepted execution status.
func ValidTestStatus(s string) bool { _, ok := testStatusRank[s]; return ok }

// TestExecution is one security test ARTEX/EMVI actually executed — at the
// granularity of "a tool was run against a request". A row reads as: agent X ran
// ToolKey (e.g. ghauri) against HTTPMethod EndpointURL with these Params, and got
// ResultSummary (Status). It is DERIVED from a real intent plus the real tool/HTTP
// calls it produced; it is never written from an LLM's plan or final report.
type TestExecution struct {
	ID                int64           `json:"id"`
	TaskID            int64           `json:"task_id"`
	EndpointAssetID   *int64          `json:"endpoint_asset_id,omitempty"`
	IntentNodeID      *int64          `json:"intent_node_id,omitempty"`
	ParentExecutionID *int64          `json:"parent_execution_id,omitempty"`
	FindingID         *int64          `json:"finding_id,omitempty"`
	AgentKey          string          `json:"agent_key,omitempty"`
	AgentName         string          `json:"agent_name,omitempty"`
	ToolKey           string          `json:"tool_key,omitempty"`
	TargetHost        string          `json:"target_host,omitempty"`
	EndpointURL       string          `json:"endpoint_url,omitempty"`
	HTTPMethod        string          `json:"http_method,omitempty"`
	Params            json.RawMessage `json:"params,omitempty"`
	Phase             string          `json:"phase,omitempty"`
	OWASPCategory     string          `json:"owasp_category,omitempty"`
	TestCaseName      string          `json:"test_case_name,omitempty"`
	TestCaseID        string          `json:"test_case_id,omitempty"`
	Methodology       string          `json:"methodology,omitempty"`
	Technique         string          `json:"technique,omitempty"`
	PayloadRef        string          `json:"payload_ref,omitempty"`
	Status            string          `json:"status"`
	ResultSummary     string          `json:"result_summary,omitempty"`
	DedupeKey         string          `json:"dedupe_key,omitempty"`
	StartedAt         *time.Time      `json:"started_at,omitempty"`
	CompletedAt       *time.Time      `json:"completed_at,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

// ExecutionEvidence is one sanitised request/response reference for a test
// execution. The raw request/response live in the existing evidence stores; these
// are references to them (never secrets — redaction happens upstream).
type ExecutionEvidence struct {
	ID                int64     `json:"id"`
	ExecutionID       int64     `json:"execution_id"`
	RequestReference  string    `json:"request_reference,omitempty"`
	ResponseReference string    `json:"response_reference,omitempty"`
	EvidenceSummary   string    `json:"evidence_summary,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// RecordTestExecution idempotently upserts one execution, keyed on
// (task_id, dedupe_key). A first call inserts; a replay of the same real event
// updates the one row (never a duplicate — the spec's hard requirement). Metadata
// fields are refreshed to the latest known values; status only advances, never
// regresses (testStatusRank), so a late "running" event cannot undo a recorded
// "completed"/"vuln_found". Returns the row id.
//
// The caller derives DedupeKey from the real event (e.g. intent+endpoint+tool, or
// a tool_use id) so the same tool run maps to the same row across its lifecycle.
func (d *DB) RecordTestExecution(te TestExecution) (int64, error) {
	if te.TaskID <= 0 {
		return 0, fmt.Errorf("RecordTestExecution: task_id required")
	}
	if te.DedupeKey == "" {
		return 0, fmt.Errorf("RecordTestExecution: dedupe_key required")
	}
	if te.Status == "" {
		te.Status = TestStatusPlanned
	}
	if !ValidTestStatus(te.Status) {
		return 0, fmt.Errorf("RecordTestExecution: invalid status %q", te.Status)
	}
	params := te.Params
	if len(params) == 0 {
		params = json.RawMessage("[]")
	}

	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	// Resolve the endpoint asset from the request's URL/host when the caller did
	// not supply one, so the per-endpoint view and coverage attach to a real asset.
	// Best-effort: an unresolved URL (asset not discovered yet) simply stays null,
	// and a later read can still match it by URL.
	if te.EndpointAssetID == nil && (te.EndpointURL != "" || te.TargetHost != "") {
		te.EndpointAssetID = resolveEndpointAssetTx(tx, te.TaskID, te.EndpointURL, te.TargetHost)
	}

	// Insert the row; on an existing (task_id, dedupe_key) take no action here and
	// reconcile below, so status progression stays under Go's rank control.
	var id int64
	var curStatus string
	err = tx.QueryRow(`
INSERT INTO test_executions(
    task_id, endpoint_asset_id, intent_node_id, parent_execution_id, finding_id,
    agent_key, agent_name, tool_key, target_host, endpoint_url, http_method, params,
    phase, owasp_category, test_case_name, test_case_id, methodology, technique,
    payload_ref, status, result_summary, dedupe_key, started_at, completed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)
ON CONFLICT (task_id, dedupe_key) DO NOTHING
RETURNING id`,
		te.TaskID, te.EndpointAssetID, te.IntentNodeID, te.ParentExecutionID, te.FindingID,
		te.AgentKey, te.AgentName, te.ToolKey, te.TargetHost, te.EndpointURL, te.HTTPMethod, string(params),
		te.Phase, te.OWASPCategory, te.TestCaseName, te.TestCaseID, te.Methodology, te.Technique,
		te.PayloadRef, te.Status, te.ResultSummary, te.DedupeKey, te.StartedAt, te.CompletedAt).Scan(&id)
	if err == nil {
		return id, tx.Commit() // fresh insert
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}

	// Conflict: reconcile the existing row. Refresh metadata to the latest known
	// non-empty values; advance status only when the new one ranks at least as high.
	if err := tx.QueryRow(`SELECT id, status FROM test_executions WHERE task_id=$1 AND dedupe_key=$2`,
		te.TaskID, te.DedupeKey).Scan(&id, &curStatus); err != nil {
		return 0, err
	}
	newStatus := curStatus
	if testStatusRank[te.Status] >= testStatusRank[curStatus] {
		newStatus = te.Status
	}
	_, err = tx.Exec(`
UPDATE test_executions SET
    endpoint_asset_id   = COALESCE($2, endpoint_asset_id),
    intent_node_id      = COALESCE($3, intent_node_id),
    parent_execution_id = COALESCE($4, parent_execution_id),
    finding_id          = COALESCE($5, finding_id),
    agent_key      = CASE WHEN $6  <> '' THEN $6  ELSE agent_key      END,
    agent_name     = CASE WHEN $7  <> '' THEN $7  ELSE agent_name     END,
    tool_key       = CASE WHEN $8  <> '' THEN $8  ELSE tool_key       END,
    target_host    = CASE WHEN $9  <> '' THEN $9  ELSE target_host    END,
    endpoint_url   = CASE WHEN $10 <> '' THEN $10 ELSE endpoint_url   END,
    http_method    = CASE WHEN $11 <> '' THEN $11 ELSE http_method    END,
    params         = CASE WHEN $12::jsonb <> '[]'::jsonb THEN $12::jsonb ELSE params END,
    phase          = CASE WHEN $13 <> '' THEN $13 ELSE phase          END,
    owasp_category = CASE WHEN $14 <> '' THEN $14 ELSE owasp_category END,
    test_case_name = CASE WHEN $15 <> '' THEN $15 ELSE test_case_name END,
    test_case_id   = CASE WHEN $16 <> '' THEN $16 ELSE test_case_id   END,
    methodology    = CASE WHEN $17 <> '' THEN $17 ELSE methodology    END,
    technique      = CASE WHEN $18 <> '' THEN $18 ELSE technique      END,
    payload_ref    = CASE WHEN $19 <> '' THEN $19 ELSE payload_ref    END,
    status         = $20,
    result_summary = CASE WHEN $21 <> '' THEN $21 ELSE result_summary END,
    started_at     = COALESCE(started_at, $22),
    completed_at   = COALESCE($23, completed_at),
    updated_at     = now()
WHERE id = $1`,
		id, te.EndpointAssetID, te.IntentNodeID, te.ParentExecutionID, te.FindingID,
		te.AgentKey, te.AgentName, te.ToolKey, te.TargetHost, te.EndpointURL, te.HTTPMethod, string(params),
		te.Phase, te.OWASPCategory, te.TestCaseName, te.TestCaseID, te.Methodology, te.Technique,
		te.PayloadRef, newStatus, te.ResultSummary, te.StartedAt, te.CompletedAt)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// SetTestExecutionStatus advances an execution's status by id, with the same
// no-regression rule as RecordTestExecution. A terminal result_summary and
// finding link are set when provided. completed_at is stamped for terminal states.
func (d *DB) SetTestExecutionStatus(id int64, status, resultSummary string, findingID *int64) error {
	if !ValidTestStatus(status) {
		return fmt.Errorf("SetTestExecutionStatus: invalid status %q", status)
	}
	var cur string
	if err := d.QueryRow(`SELECT status FROM test_executions WHERE id=$1`, id).Scan(&cur); err != nil {
		return err
	}
	if testStatusRank[status] < testStatusRank[cur] {
		status = cur // never regress
	}
	terminal := testStatusRank[status] >= testStatusRank[TestStatusCompleted]
	_, err := d.Exec(`
UPDATE test_executions SET
    status = $2,
    result_summary = CASE WHEN $3 <> '' THEN $3 ELSE result_summary END,
    finding_id = COALESCE($4, finding_id),
    completed_at = CASE WHEN $5 AND completed_at IS NULL THEN now() ELSE completed_at END,
    updated_at = now()
WHERE id = $1`, id, status, resultSummary, findingID, terminal)
	return err
}

// AddExecutionEvidence appends one sanitised request/response reference to an
// execution. References point at the existing evidence stores; they must not
// carry secrets (headers/tokens/cookies are redacted upstream).
func (d *DB) AddExecutionEvidence(ev ExecutionEvidence) (int64, error) {
	if ev.ExecutionID <= 0 {
		return 0, fmt.Errorf("AddExecutionEvidence: execution_id required")
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO test_execution_evidence(execution_id, request_reference, response_reference, evidence_summary)
VALUES ($1,$2,$3,$4) RETURNING id`,
		ev.ExecutionID, ev.RequestReference, ev.ResponseReference, ev.EvidenceSummary).Scan(&id)
	return id, err
}

const testExecutionCols = `id, task_id, endpoint_asset_id, intent_node_id, parent_execution_id, finding_id,
    agent_key, agent_name, tool_key, target_host, endpoint_url, http_method, params,
    phase, owasp_category, test_case_name, test_case_id, methodology, technique,
    payload_ref, status, result_summary, dedupe_key, started_at, completed_at, created_at, updated_at`

func scanTestExecutions(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]TestExecution, error) {
	var out []TestExecution
	for rows.Next() {
		var te TestExecution
		var params []byte
		if err := rows.Scan(&te.ID, &te.TaskID, &te.EndpointAssetID, &te.IntentNodeID, &te.ParentExecutionID, &te.FindingID,
			&te.AgentKey, &te.AgentName, &te.ToolKey, &te.TargetHost, &te.EndpointURL, &te.HTTPMethod, &params,
			&te.Phase, &te.OWASPCategory, &te.TestCaseName, &te.TestCaseID, &te.Methodology, &te.Technique,
			&te.PayloadRef, &te.Status, &te.ResultSummary, &te.DedupeKey, &te.StartedAt, &te.CompletedAt,
			&te.CreatedAt, &te.UpdatedAt); err != nil {
			return nil, err
		}
		te.Params = json.RawMessage(params)
		out = append(out, te)
	}
	return out, rows.Err()
}

// TestExecutionsForTask returns an assessment's executions, newest first.
func (d *DB) TestExecutionsForTask(taskID int64) ([]TestExecution, error) {
	rows, err := d.Query(`SELECT `+testExecutionCols+` FROM test_executions WHERE task_id=$1 ORDER BY created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTestExecutions(rows)
}

// TestExecutionsForEndpoint returns the executions run against one endpoint asset,
// oldest first (chronological, as the endpoint explorer shows them).
func (d *DB) TestExecutionsForEndpoint(assetID int64) ([]TestExecution, error) {
	rows, err := d.Query(`SELECT `+testExecutionCols+` FROM test_executions WHERE endpoint_asset_id=$1 ORDER BY created_at ASC, id ASC`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTestExecutions(rows)
}

// TestExecutionByID returns one execution, or (nil, nil) when absent.
func (d *DB) TestExecutionByID(id int64) (*TestExecution, error) {
	rows, err := d.Query(`SELECT `+testExecutionCols+` FROM test_executions WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanTestExecutions(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// ExecutionEvidenceFor returns the evidence rows of one execution, oldest first.
func (d *DB) ExecutionEvidenceFor(execID int64) ([]ExecutionEvidence, error) {
	rows, err := d.Query(`SELECT id, execution_id, request_reference, response_reference, evidence_summary, created_at
FROM test_execution_evidence WHERE execution_id=$1 ORDER BY id ASC`, execID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExecutionEvidence
	for rows.Next() {
		var e ExecutionEvidence
		if err := rows.Scan(&e.ID, &e.ExecutionID, &e.RequestReference, &e.ResponseReference, &e.EvidenceSummary, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// TestCoverage is the execution-centric coverage of one assessment, computed from
// real execution records (never from the agent's final report).
type TestCoverage struct {
	TotalExecutions     int            `json:"total_executions"`
	ByStatus            map[string]int `json:"by_status"`
	ByPhase             map[string]int `json:"by_phase"`
	EndpointsDiscovered int            `json:"endpoints_discovered"` // endpoint/service assets of the task
	EndpointsTested     int            `json:"endpoints_tested"`     // distinct endpoints with >=1 execution
	VulnFound           int            `json:"vuln_found"`
}

// DiscoveredEndpointCount counts the endpoint/service assets of a task — the
// denominator for "how many discovered endpoints have been tested".
func (d *DB) DiscoveredEndpointCount(taskID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM assets WHERE type IN ('endpoint','service') AND task_ids @> ARRAY[$1]::bigint[]`, taskID).Scan(&n)
	return n, err
}

// TestCoverageForTask aggregates an assessment's executions by status and counts
// the distinct endpoints exercised. Endpoint discovery totals come from assets;
// this view is the execution side of coverage.
func (d *DB) TestCoverageForTask(taskID int64) (TestCoverage, error) {
	cov := TestCoverage{ByStatus: map[string]int{}, ByPhase: map[string]int{}}
	rows, err := d.Query(`SELECT status, COALESCE(NULLIF(phase,''),'unclassified'), count(*) FROM test_executions WHERE task_id=$1 GROUP BY status, phase`, taskID)
	if err != nil {
		return cov, err
	}
	defer rows.Close()
	for rows.Next() {
		var st, phase string
		var n int
		if err := rows.Scan(&st, &phase, &n); err != nil {
			return cov, err
		}
		cov.ByStatus[st] += n
		cov.ByPhase[phase] += n
		cov.TotalExecutions += n
		if st == TestStatusVulnFound {
			cov.VulnFound += n
		}
	}
	if err := rows.Err(); err != nil {
		return cov, err
	}
	if err := d.QueryRow(`SELECT count(DISTINCT endpoint_asset_id) FROM test_executions WHERE task_id=$1 AND endpoint_asset_id IS NOT NULL`, taskID).Scan(&cov.EndpointsTested); err != nil {
		return cov, err
	}
	if cov.EndpointsDiscovered, err = d.DiscoveredEndpointCount(taskID); err != nil {
		return cov, err
	}
	return cov, nil
}

// rowQuerier is satisfied by *DB and *sql.Tx.
type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// resolveEndpointAssetTx best-effort matches a request's URL/host to an existing
// endpoint/service asset of the task, so executions attach to a real endpoint.
// It tries the exact URL, then the URL without its query, then the host; a miss
// returns nil (the asset may simply not be discovered yet). Never errors: a
// resolution failure must not block recording a real execution.
func resolveEndpointAssetTx(q rowQuerier, taskID int64, rawURL, host string) *int64 {
	try := func(query string, args ...any) *int64 {
		var id int64
		if err := q.QueryRow(query, args...).Scan(&id); err == nil && id > 0 {
			return &id
		}
		return nil
	}
	if rawURL != "" {
		if id := try(`SELECT id FROM assets WHERE type IN ('endpoint','service') AND url=$2 AND task_ids @> ARRAY[$1]::bigint[] ORDER BY id LIMIT 1`, taskID, rawURL); id != nil {
			return id
		}
		if i := strings.IndexByte(rawURL, '?'); i >= 0 {
			if id := try(`SELECT id FROM assets WHERE type IN ('endpoint','service') AND url=$2 AND task_ids @> ARRAY[$1]::bigint[] ORDER BY id LIMIT 1`, taskID, rawURL[:i]); id != nil {
				return id
			}
		}
	}
	if host != "" {
		if id := try(`SELECT id FROM assets WHERE type IN ('service','subdomain','root_domain') AND domain=$2 AND task_ids @> ARRAY[$1]::bigint[] ORDER BY id LIMIT 1`, taskID, host); id != nil {
			return id
		}
	}
	return nil
}

// LinkFindingToIntentExecutionsTx is Phase-1c vulnerability-discovery mapping:
// when a finding is recorded under an intent, the executions that intent drove
// are the tests that led to it. It links the finding and advances those to
// vuln_found — but only the actual tests (phase <> reconnaissance) that are still
// in a non-adverse state (planned/queued/running/completed), so a recon probe or
// a failed/blocked attempt under the same intent is never mislabeled as the
// vulnerability. finding_id IS NULL guards against clobbering an earlier link.
// Called inside the finding's own transaction (RecordFindingTx) so the link and
// the finding commit atomically.
func LinkFindingToIntentExecutionsTx(tx *sql.Tx, taskID, intentID, findingID int64) error {
	if taskID <= 0 || intentID <= 0 || findingID <= 0 {
		return nil
	}
	_, err := tx.Exec(`
UPDATE test_executions SET
    finding_id   = $3,
    status       = 'vuln_found',
    completed_at = COALESCE(completed_at, now()),
    updated_at   = now()
WHERE task_id=$1 AND intent_node_id=$2
  AND finding_id IS NULL
  AND phase <> 'reconnaissance'
  AND status IN ('planned','queued','running','completed')`, taskID, intentID, findingID)
	return err
}
