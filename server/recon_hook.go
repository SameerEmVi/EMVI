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
	"github.com/SameerEmVi/emvi/intercept"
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
	// Wire the enrich engine so each discovered subdomain is DNS-resolved and
	// HTTP-probed (phase 2). Without it discovery still runs; the names just are
	// not auto-completed.
	if enr := e.m.enrich; enr != nil {
		ts.SetEnrich(enr)
	}

	e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
		Summary: "Deterministic recon seed: enumerating subdomains of " + strings.Join(roots, ", ")})

	// RunSubdomainRecon bounds its own enumeration phase; the enrichment jobs it
	// queues run asynchronously after it returns, so the context must be task-lived
	// (not short-lived) and must carry the task's target scope — the enrich engine
	// reads that scope to decide whether it may resolve or probe each name.
	sum, err := ts.RunSubdomainRecon(e.reconSeedContext(ctx, t), roots, reconHTTPClient())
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

	// Phase 3: passive URL/JS discovery. Runs after the subdomain seed, over the
	// same root domains (the sources' wildcard queries cover discovered subdomains).
	// Results land as endpoint assets AND a planner hint, so the LLM also reviews
	// them. Best-effort: a failure is logged and surfaced, never blocks planning.
	e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
		Summary: "Deterministic recon seed: discovering URLs/JS of " + strings.Join(roots, ", ") + " from web archives / OSINT"})
	usum, uerr := ts.RunURLRecon(e.reconSeedContext(ctx, t), roots, reconHTTPClient())
	if uerr != nil {
		log.Printf("[recon] task %s URL seed failed: %v", t.ID, uerr)
		e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
			Summary: "Deterministic URL recon failed: " + uerr.Error()})
		return
	}
	log.Printf("[recon] task %s URL seed: %d urls found (%d js), %d endpoints written (%d rejected)",
		t.ID, usum.URLsFound, usum.JSFound, usum.AssetsWritten, usum.AssetErrors)
	e.emitActivity(t, db.Activity{Worker: "recon", Kind: "text",
		Summary: reconURLSummaryLine(usum)})
}

// reconSeedContext builds the context the deterministic seed (and the async
// enrichment it queues) runs under: the task context on the "recon" activity lane,
// the task's stateful target guard, and the task's target scope. The enrich engine
// reads that scope when a queued DNS/HTTP job runs, so the context must be the
// task-lived one, not a short-lived wrapper. wait is 0: a background seed must
// never block on — or raise — a human approval prompt; a gated name that is not
// yet approved is simply not resolved or probed, and the operator can approve it
// or run recon with the target gate off.
func (e *Engine) reconSeedContext(ctx context.Context, t *Task) context.Context {
	emit := func(a db.Activity) {
		a.Worker = "recon"
		e.emitActivity(t, a)
	}
	ctx = intercept.WithTaskContext(ctx, t.ID, "recon", emit)
	if sg := e.statefulGuardForTask(); sg != nil {
		ctx = intercept.WithStatefulGuard(ctx, sg)
	}
	return intercept.WithTargetScope(ctx, t.targetScope(0))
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
	if s.DNSQueued > 0 || s.ProbesQueued > 0 {
		line += "; enrichment queued: " +
			strconv.Itoa(s.DNSQueued) + " DNS, " +
			strconv.Itoa(s.ProbesQueued) + " HTTP probes"
	}
	if s.Capped {
		line += "; result capped"
	}
	return line
}

// reconURLSummaryLine renders a one-line human summary of a passive URL-recon pass.
func reconURLSummaryLine(s agent.URLReconSummary) string {
	line := "Deterministic URL recon complete: " +
		strconv.Itoa(s.URLsFound) + " URLs found"
	if s.JSFound > 0 {
		line += " (" + strconv.Itoa(s.JSFound) + " JavaScript)"
	}
	line += ", " + strconv.Itoa(s.AssetsWritten) + " endpoints registered"
	if s.AssetErrors > 0 {
		line += " (" + strconv.Itoa(s.AssetErrors) + " rejected by scope/intercept)"
	}
	if s.HintAdded {
		line += "; planner hint added for review"
	}
	if s.Capped {
		line += "; result capped"
	}
	return line
}
