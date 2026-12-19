"use client";

import * as React from "react";

import {
  ActivityIcon,
  CrosshairIcon,
  FlaskConicalIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  TargetIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { setVisibleInterval } from "@/lib/polling";
import type {
  ExecTimelineEvent,
  ExecutionEvidence,
  TestCoverage,
  TestExecution,
  TestExecutionStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { ExecutionFlowGraph } from "../_components/execution-flow-graph";

// Lifecycle-status visual tone. vuln_found is the only "success is bad" state.
const STATUS_TONE: Record<TestExecutionStatus, string> = {
  planned: "text-muted-foreground",
  queued: "text-muted-foreground",
  running: "text-sky-500",
  completed: "text-emerald-500",
  vuln_found: "text-rose-500",
  failed: "text-amber-500",
  skipped: "text-muted-foreground",
  blocked: "text-orange-500",
  cancelled: "text-muted-foreground",
};

const STATUS_LABEL: Record<TestExecutionStatus, string> = {
  planned: t("Planned"),
  queued: t("Queued"),
  running: t("Running"),
  completed: t("Completed"),
  vuln_found: t("Vuln found"),
  failed: t("Failed"),
  skipped: t("Skipped"),
  blocked: t("Blocked"),
  cancelled: t("Cancelled"),
};

const PHASE_LABEL: Record<string, string> = {
  reconnaissance: t("Reconnaissance"),
  attack_surface: t("Attack surface"),
  security_testing: t("Security testing"),
  validation: t("Validation"),
  reporting: t("Reporting"),
};

function phaseLabel(p?: string): string {
  if (!p) return t("Unclassified");
  return PHASE_LABEL[p] ?? p;
}

function StatusBadge({ status }: { status: TestExecutionStatus }) {
  return (
    <span className={cn("inline-flex items-center gap-1 font-medium text-xs", STATUS_TONE[status])}>
      <span className="size-1.5 rounded-full bg-current" />
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}

function requestLabel(e: TestExecution): string {
  const mu = [e.http_method, e.endpoint_url].filter(Boolean).join(" ");
  return mu || e.target_host || e.test_case_name || e.tool_key || "—";
}

// ---------------------------------------------------------------------------
// Coverage tiles
// ---------------------------------------------------------------------------
function StatTile({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: typeof TargetIcon;
  label: string;
  value: React.ReactNode;
  tone?: string;
}) {
  return (
    <Card>
      <CardContent className="flex items-center gap-3 p-3">
        <span className={cn("flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted", tone)}>
          <Icon className="size-4" />
        </span>
        <div className="min-w-0">
          <div className="font-semibold text-lg tabular-nums leading-tight">{value}</div>
          <div className="truncate text-muted-foreground text-xs">{label}</div>
        </div>
      </CardContent>
    </Card>
  );
}

function CoverageTiles({ cov }: { cov: TestCoverage | null }) {
  if (!cov) return null;
  const testedPct =
    cov.endpoints_discovered > 0 ? Math.round((cov.endpoints_tested / cov.endpoints_discovered) * 100) : 0;
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      <StatTile
        icon={TargetIcon}
        label={t("Endpoints tested")}
        value={`${cov.endpoints_tested} / ${cov.endpoints_discovered}`}
        tone="text-indigo-500"
      />
      <StatTile icon={ActivityIcon} label={t("Coverage")} value={`${testedPct}%`} tone="text-indigo-500" />
      <StatTile
        icon={FlaskConicalIcon}
        label={t("Total executions")}
        value={cov.total_executions}
        tone="text-sky-500"
      />
      <StatTile
        icon={ShieldAlertIcon}
        label={t("Vulnerabilities")}
        value={cov.vuln_found}
        tone={cov.vuln_found > 0 ? "text-rose-500" : "text-muted-foreground"}
      />
      <StatTile
        icon={CrosshairIcon}
        label={t("Completed")}
        value={cov.by_status.completed ?? 0}
        tone="text-emerald-500"
      />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Execution detail sheet
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="w-28 shrink-0 text-muted-foreground">{label}</span>
      <span className="min-w-0 flex-1 break-words text-foreground">{children}</span>
    </div>
  );
}

function ExecutionSheet({ execId, onOpenChange }: { execId: number | null; onOpenChange: (open: boolean) => void }) {
  const [exec, setExec] = React.useState<TestExecution | null>(null);
  const [evidence, setEvidence] = React.useState<ExecutionEvidence[]>([]);

  React.useEffect(() => {
    setExec(null);
    setEvidence([]);
    if (execId == null) return;
    let live = true;
    api
      .executionDetail(execId)
      .then((r) => {
        if (!live) return;
        setExec(r.execution);
        setEvidence(Array.isArray(r.evidence) ? r.evidence : []);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [execId]);

  return (
    <Sheet open={execId !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        {exec && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn(
                    "flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted",
                    STATUS_TONE[exec.status],
                  )}
                >
                  <FlaskConicalIcon className="size-4" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">
                    {exec.test_case_name || exec.tool_key || t("Execution")}
                  </SheetTitle>
                  <span className="truncate font-mono text-muted-foreground text-xs">{requestLabel(exec)}</span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <DetailRow label={t("Status")}>
                    <StatusBadge status={exec.status} />
                  </DetailRow>
                  <DetailRow label={t("Tool")}>{exec.tool_key}</DetailRow>
                  <DetailRow label={t("Phase")}>{phaseLabel(exec.phase)}</DetailRow>
                  <DetailRow label={t("OWASP")}>{exec.owasp_category}</DetailRow>
                  <DetailRow label={t("Technique")}>{exec.technique}</DetailRow>
                  <DetailRow label={t("Methodology")}>{exec.methodology}</DetailRow>
                  <DetailRow label={t("Agent")}>{exec.agent_name || exec.agent_key}</DetailRow>
                  <DetailRow label={t("Target")}>{exec.target_host}</DetailRow>
                  <DetailRow label={t("Method")}>{exec.http_method}</DetailRow>
                  <DetailRow label="URL">
                    {exec.endpoint_url ? (
                      <span className="break-all font-mono text-xs">{exec.endpoint_url}</span>
                    ) : undefined}
                  </DetailRow>
                  <DetailRow label={t("Parameters")}>
                    {exec.params && exec.params.length > 0 ? exec.params.join(", ") : undefined}
                  </DetailRow>
                  <DetailRow label={t("Finding")}>
                    {exec.finding_id ? <span className="font-mono text-xs">#{exec.finding_id}</span> : undefined}
                  </DetailRow>
                  <DetailRow label={t("Started")}>{formatShortDateTime(exec.started_at || exec.created_at)}</DetailRow>
                  <DetailRow label={t("Completed")}>{formatShortDateTime(exec.completed_at, { empty: "—" })}</DetailRow>
                </section>
                {exec.payload_ref && (
                  <section className="border-t pt-3">
                    <h4 className="mb-1.5 text-muted-foreground text-xs">{t("Invocation (sanitised)")}</h4>
                    <pre className="max-w-full overflow-hidden whitespace-pre-wrap break-all rounded-md border bg-muted/50 p-3 font-mono text-xs leading-relaxed">
                      {exec.payload_ref}
                    </pre>
                  </section>
                )}
                {exec.result_summary && (
                  <section className="border-t pt-3">
                    <h4 className="mb-1.5 text-muted-foreground text-xs">{t("Result")}</h4>
                    <pre className="max-w-full overflow-hidden whitespace-pre-wrap break-all rounded-md border bg-muted/50 p-3 font-mono text-xs leading-relaxed">
                      {exec.result_summary}
                    </pre>
                  </section>
                )}
                {evidence.length > 0 && (
                  <section className="border-t pt-3">
                    <h4 className="mb-1.5 text-muted-foreground text-xs">
                      {t("Evidence")} ({evidence.length})
                    </h4>
                    <div className="flex flex-col gap-1.5">
                      {evidence.map((ev) => (
                        <div key={ev.id} className="rounded-md bg-muted/50 px-2 py-1.5 text-xs">
                          <div className="break-words text-foreground">{ev.evidence_summary || "—"}</div>
                          {(ev.request_reference || ev.response_reference) && (
                            <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                              {[ev.request_reference, ev.response_reference].filter(Boolean).join(" → ")}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </section>
                )}
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------
// Executions table (with filters)
// ---------------------------------------------------------------------------
function ExecutionsTable({ execs, onPick }: { execs: TestExecution[]; onPick: (id: number) => void }) {
  const [status, setStatus] = React.useState("");
  const [phase, setPhase] = React.useState("");
  const [tool, setTool] = React.useState("");
  const [owasp, setOwasp] = React.useState("");

  const tools = React.useMemo(() => [...new Set(execs.map((e) => e.tool_key).filter(Boolean))].sort(), [execs]);
  const phases = React.useMemo(() => [...new Set(execs.map((e) => e.phase).filter(Boolean))].sort(), [execs]);
  const statuses = React.useMemo(() => [...new Set(execs.map((e) => e.status))].sort(), [execs]);

  const filtered = execs.filter(
    (e) =>
      (!status || e.status === status) &&
      (!phase || e.phase === phase) &&
      (!tool || e.tool_key === tool) &&
      (!owasp || (e.owasp_category ?? "").toLowerCase().includes(owasp.toLowerCase())),
  );

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <NativeSelect size="sm" value={status} onChange={(e) => setStatus(e.target.value)} aria-label={t("Status")}>
          <NativeSelectOption value="">{t("All statuses")}</NativeSelectOption>
          {statuses.map((s) => (
            <NativeSelectOption key={s} value={s}>
              {STATUS_LABEL[s] ?? s}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <NativeSelect size="sm" value={phase} onChange={(e) => setPhase(e.target.value)} aria-label={t("Phase")}>
          <NativeSelectOption value="">{t("All phases")}</NativeSelectOption>
          {phases.map((p) => (
            <NativeSelectOption key={p} value={p}>
              {phaseLabel(p)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <NativeSelect size="sm" value={tool} onChange={(e) => setTool(e.target.value)} aria-label={t("Tool")}>
          <NativeSelectOption value="">{t("All tools")}</NativeSelectOption>
          {tools.map((tk) => (
            <NativeSelectOption key={tk} value={tk}>
              {tk}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <Input
          value={owasp}
          onChange={(e) => setOwasp(e.target.value)}
          placeholder={t("OWASP…")}
          className="h-8 w-32"
        />
        <span className="ml-auto text-muted-foreground text-xs tabular-nums">
          {t("{n} of {total}", { n: filtered.length, total: execs.length })}
        </span>
      </div>

      <div className="overflow-hidden rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Tool")}</TableHead>
              <TableHead>{t("Request")}</TableHead>
              <TableHead>{t("Phase")}</TableHead>
              <TableHead>{t("OWASP")}</TableHead>
              <TableHead>{t("Agent")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
              <TableHead className="text-right">{t("Time")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="py-10 text-center text-muted-foreground text-sm">
                  {t("No executions recorded yet. They appear as agents run security tools.")}
                </TableCell>
              </TableRow>
            ) : (
              filtered.map((e) => (
                <TableRow key={e.id} className="cursor-pointer" onClick={() => onPick(e.id)}>
                  <TableCell className="font-medium">{e.tool_key || "—"}</TableCell>
                  <TableCell className="max-w-[320px] truncate font-mono text-xs" title={requestLabel(e)}>
                    {requestLabel(e)}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs">{phaseLabel(e.phase)}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{e.owasp_category || "—"}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{e.agent_name || e.agent_key || "—"}</TableCell>
                  <TableCell>
                    <StatusBadge status={e.status} />
                  </TableCell>
                  <TableCell className="text-right text-muted-foreground text-xs tabular-nums">
                    {formatShortDateTime(e.created_at, { seconds: false })}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Timeline
// ---------------------------------------------------------------------------
const EVENT_TONE: Record<string, string> = {
  "vuln.found": "bg-rose-500",
  "test.failed": "bg-amber-500",
  "test.blocked": "bg-orange-500",
  "test.completed": "bg-emerald-500",
  "test.started": "bg-sky-500",
};

function Timeline({ events, onPick }: { events: ExecTimelineEvent[]; onPick: (id: number) => void }) {
  if (events.length === 0) {
    return <p className="py-10 text-center text-muted-foreground text-sm">{t("No activity yet.")}</p>;
  }
  return (
    <ScrollArea className="h-[60vh]">
      <ol className="relative ml-3 flex flex-col gap-3 border-l pl-5">
        {events.map((ev) => (
          <li key={`${ev.execution_id}-${ev.type}-${ev.at}`} className="relative">
            <span
              className={cn(
                "absolute top-1 left-[-1.4rem] size-2.5 rounded-full ring-2 ring-background",
                EVENT_TONE[ev.type] ?? "bg-muted-foreground",
              )}
            />
            <button
              type="button"
              onClick={() => onPick(ev.execution_id)}
              className="flex w-full flex-col items-start gap-0.5 rounded-md px-2 py-1 text-left hover:bg-accent"
            >
              <span className="flex w-full items-center gap-2">
                <span className="font-medium text-sm">{ev.type}</span>
                <span className="ml-auto text-muted-foreground text-xs tabular-nums">{formatShortDateTime(ev.at)}</span>
              </span>
              <span className="truncate font-mono text-muted-foreground text-xs" title={ev.label}>
                {ev.label}
              </span>
            </button>
          </li>
        ))}
      </ol>
    </ScrollArea>
  );
}

// ---------------------------------------------------------------------------
export function ExecutionFlowTab({ taskId }: { taskId: string }) {
  const [execs, setExecs] = React.useState<TestExecution[]>([]);
  const [cov, setCov] = React.useState<TestCoverage | null>(null);
  const [events, setEvents] = React.useState<ExecTimelineEvent[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [picked, setPicked] = React.useState<number | null>(null);

  const load = React.useCallback(() => {
    void Promise.allSettled([
      api.taskExecutions(taskId),
      api.taskExecutionCoverage(taskId),
      api.taskExecutionTimeline(taskId),
    ]).then(([e, c, tl]) => {
      if (e.status === "fulfilled") setExecs(Array.isArray(e.value.executions) ? e.value.executions : []);
      if (c.status === "fulfilled") setCov(c.value);
      if (tl.status === "fulfilled") setEvents(Array.isArray(tl.value.events) ? tl.value.events : []);
      setLoading(false);
    });
  }, [taskId]);

  React.useEffect(() => {
    setLoading(true);
    load();
    return setVisibleInterval(load, 15_000);
  }, [load]);

  return (
    <div className="flex flex-col gap-4">
      <CoverageTiles cov={cov} />
      <Tabs defaultValue="executions" className="flex flex-col gap-3">
        <div className="flex items-center gap-2">
          <TabsList>
            <TabsTrigger value="graph">{t("Graph")}</TabsTrigger>
            <TabsTrigger value="executions">{t("Executions")}</TabsTrigger>
            <TabsTrigger value="timeline">{t("Timeline")}</TabsTrigger>
          </TabsList>
          <Button variant="ghost" size="icon" className="ml-auto size-7" onClick={load} title={t("Refresh")}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
        <TabsContent value="graph" className="mt-0">
          <ExecutionFlowGraph taskId={taskId} onPickExecution={setPicked} />
        </TabsContent>
        <TabsContent value="executions" className="mt-0">
          <ExecutionsTable execs={execs} onPick={setPicked} />
        </TabsContent>
        <TabsContent value="timeline" className="mt-0">
          <Timeline events={events} onPick={setPicked} />
        </TabsContent>
      </Tabs>
      <ExecutionSheet execId={picked} onOpenChange={(o) => !o && setPicked(null)} />
    </div>
  );
}
