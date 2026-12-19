package server

import (
	"context"
	"encoding/json"
	"log"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/SameerEmVi/emvi/agent"
	"github.com/SameerEmVi/emvi/db"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

// execRecorder records Pentest Execution Flow entries. *db.DB satisfies it, so
// the metered recorder is checked for it at call time; a fake that implements
// only InsertToolUsage (tests) simply skips execution recording.
type execRecorder interface {
	RecordTestExecution(db.TestExecution) (int64, error)
}

// meteredTool records one row immediately before a catalog tool is invoked. It
// embeds the resolved tool so schema overrides, defaults and permission behavior
// remain unchanged.
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

// isExecRecordedBuiltin reports whether a built-in tool that has no tools-table
// row should still be wrapped by meterTool so the Pentest Execution Flow
// recorder captures the real security-test runs it performs. These are Norma's
// own execution tools: Bash (runs curl/ffuf/ghauri/nuclei/… commands) and
// WebFetch (issues HTTP requests). deriveTestExecution parses both. Every other
// no-row tool (MCP, skill, host) stays untouched.
func isExecRecordedBuiltin(name string) bool {
	return name == "Bash" || name == "WebFetch"
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput forwards the resolved tool's opt-out of the harness schema
// check; the embedded interface alone would hide it from the harness's type
// assertion.
func (m *meteredTool) AcceptsRawInput() bool {
	r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := m.recorder.InsertToolUsage(&db.ToolUsage{
		ToolKey:       m.toolKey,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
	}); err != nil {
		log.Printf("[toolusage] insert %s: %v", m.toolKey, err)
	}
	res, callErr := m.CoreTool.Call(ctx, input, tc)
	m.recordExecution(input, res, callErr, tc)
	return res, callErr
}

// recordExecution derives a Pentest Execution Flow record from a REAL tool
// invocation (the tool just ran) and persists it. Best-effort: a recording
// failure never affects the tool's own result. Only recognized security/recon
// tools, raw HTTP (curl/wget/httpie) and WebFetch yield a record; plain shell
// and non-HTTP tools are skipped by deriveTestExecution.
func (m *meteredTool) recordExecution(input json.RawMessage, res actool.Result, callErr error, tc *actool.ToolContext) {
	rec, ok := m.recorder.(execRecorder)
	if !ok {
		return
	}
	toolUseID := ""
	if tc != nil {
		toolUseID = tc.ToolUseID
	}
	te, ok := deriveTestExecution(m.toolKey, input, res, callErr, m.ri, toolUseID)
	if !ok {
		return
	}
	te.AgentKey = m.agentKey
	if _, err := rec.RecordTestExecution(te); err != nil {
		log.Printf("[testexec] record %s (task %d): %v", m.toolKey, m.ri.TaskID, err)
	}
}
