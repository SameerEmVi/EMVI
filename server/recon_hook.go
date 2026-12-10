package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SameerEmVi/emvi/agent"
	"github.com/SameerEmVi/emvi/db"
)

// Deterministic recon seed hook (Recon-AI port, phase 1: subdomain discovery).
//
// When a task is created under the "recon" category, the engine runs the passive
// enumeration pipeline in code at task start — before and independently of the LLM
// planner — so the attack surface lands in the asset graph (and on the dashboard)
// regardless of any model behaviour. This is the trigger the user chose: a
// dedicated recon category whose behaviour is attached here (categories are
// otherwise cosmetic labels, so the engine supplies the behaviour).

// reconCategoryName is the task-category name that turns on the deterministic seed.
const reconCategoryName = "recon"

// reconSeedTimeout bounds one deterministic seed pass so a slow third-party OSINT
// source cannot stall the task's planner loop indefinitely.
const reconSeedTimeout = 2 * time.Minute

// maybeRunDeterministicRecon runs the subdomain-discovery seed once per task per
// process, but only for recon-category tasks. It is best-effort: any failure is
// logged and surfaced as activity, and never blocks planning.
func (e *Engine) maybeRunDeterministicRecon(ctx context.Context, t *Task) {
	if !strings.EqualFold(strings.TrimSpace(t.CategoryName), reconCategoryName) {
		return
	}
	if _, loaded := e.reconSeeded.LoadOrStore(t.ID, true); loaded {
		return // already seeded this task in this process
	}

	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	as := e.m.assets
	if as == nil || t.Store == nil {
		return
	}

	roots := e.reconRoots(taskID)
	if len(roots) == 0 {
		e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
			Summary: "Deterministic recon seed skipped: no root_domain in the task scope. Add a root domain to scope to enumerate the subdomain attack surface."})
		return
	}

	ts := agent.NewToolSet(t.Store, "recon")
	ts.SetTaskID(taskID)
	ts.SetAssetStore(as, as.Companies())

	e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
		Summary: "Deterministic recon seed: enumerating subdomains of " + strings.Join(roots, ", ")})

	cctx, cancel := context.WithTimeout(ctx, reconSeedTimeout)
	defer cancel()
	sum, err := ts.RunSubdomainRecon(cctx, roots, reconHTTPClient())
	if err != nil {
		log.Printf("[recon] task %s subdomain seed failed: %v", t.ID, err)
		e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
			Summary: "Deterministic recon seed failed: " + err.Error()})
		return
	}
	log.Printf("[recon] task %s subdomain seed: %d hosts found, %d assets written (%d rejected)",
		t.ID, sum.HostsFound, sum.AssetsWritten, sum.AssetErrors)
	e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
		Summary: reconSummaryLine(sum)})
}

// reconRoots reads the task's declared root domains from its scope rows. Only
// root_domain rows are used; auto/coverage rows and other kinds are ignored, so
// enumeration targets exactly what the operator declared.
func (e *Engine) reconRoots(taskID int64) []string {
	rows, err := e.m.assets.ListTaskScope(taskID)
	if err != nil {
		log.Printf("[recon] task %d: list scope failed: %v", taskID, err)
		return nil
	}
	var roots []string
	seen := map[string]bool{}
	for _, r := range rows {
		if r.Kind != "root_domain" {
			continue
		}
		d := strings.ToLower(strings.TrimSpace(r.Domain))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		roots = append(roots, d)
	}
	return roots
}

// reconHTTPClient is the outbound client for the passive OSINT sources. They query
// third-party services (crt.sh, HackerTarget, Cert Spotter, Wayback), not the
// target, so it is an ordinary client — not the scoped target-probe path.
func reconHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

// reconSummaryLine renders a one-line human summary of a seed pass for the activity feed.
func reconSummaryLine(s agent.ReconSummary) string {
	line := "Deterministic recon seed complete: " +
		strconv.Itoa(s.HostsFound) + " subdomains found, " +
		strconv.Itoa(s.AssetsWritten) + " registered"
	if s.AssetErrors > 0 {
		line += " (" + strconv.Itoa(s.AssetErrors) + " rejected by scope/intercept)"
	}
	if s.Capped {
		line += "; result capped"
	}
	return line
}
