"use client";

import * as React from "react";

import type { Graph as G6Graph } from "@antv/g6";
import { RefreshCwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ExecGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

// Interactive Assessment → Phase → Endpoint → Execution mind-map, projected from
// the real test_executions records. Mirrors the coverage graph's G6 setup
// (dynamic import to dodge SSR, teardown race handling) but uses a left-to-right
// dagre layout for the fixed hierarchy. Clicking an execution node opens its
// detail sheet via onPickExecution.

type Kind = ExecGraphNode["kind"];

type GNode = {
  id: string;
  kind: Kind;
  status: string;
  lbl: string;
  size: number;
  execId: number;
};

const KIND_HEX: Record<Kind, string> = {
  assessment: "#6366f1",
  phase: "#64748b",
  endpoint: "#0ea5e9",
  execution: "#94a3b8",
};
const KIND_SIZE: Record<Kind, number> = { assessment: 46, phase: 34, endpoint: 26, execution: 18 };

// Execution nodes are coloured by status (vuln_found stands out). Other kinds use
// their kind colour.
const STATUS_HEX: Record<string, string> = {
  vuln_found: "#f43f5e",
  failed: "#f59e0b",
  blocked: "#fb923c",
  completed: "#10b981",
  running: "#0ea5e9",
  skipped: "#94a3b8",
  cancelled: "#94a3b8",
  planned: "#cbd5e1",
  queued: "#cbd5e1",
};

function nodeFill(d: GNode): string {
  if (d.kind === "execution") return STATUS_HEX[d.status] ?? "#94a3b8";
  return KIND_HEX[d.kind];
}

function trunc(s: string, n = 28): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

const nd = (d: unknown) => d as GNode;

export function ExecutionFlowGraph({
  taskId,
  onPickExecution,
}: {
  taskId: string;
  onPickExecution: (execId: number) => void;
}) {
  const containerRef = React.useRef<HTMLDivElement>(null);
  const graphRef = React.useRef<G6Graph | null>(null);
  const dataRef = React.useRef<{ nodes: GNode[]; edges: { source: string; target: string }[] }>({
    nodes: [],
    edges: [],
  });
  const pickRef = React.useRef(onPickExecution);
  pickRef.current = onPickExecution;

  const [loading, setLoading] = React.useState(true);
  const [count, setCount] = React.useState(0);

  const applyData = React.useCallback(() => {
    const graph = graphRef.current;
    if (!graph || graph.destroyed) return;
    graph.setData(dataRef.current);
    void graph.render().catch((err) => {
      if (!graph.destroyed) console.error("[execflow-graph] render:", err);
    });
  }, []);

  const fetchGraph = React.useCallback(() => {
    setLoading(true);
    api
      .taskExecutionGraph(taskId)
      .then((g) => {
        const nodes = (g.nodes ?? []).map<GNode>((n) => ({
          id: n.id,
          kind: n.kind,
          status: n.status ?? "",
          lbl: trunc(n.label || n.kind),
          size: KIND_SIZE[n.kind] ?? 18,
          execId: n.execution_id ?? 0,
        }));
        dataRef.current = {
          nodes,
          edges: (g.edges ?? []).map((e) => ({ source: e.source, target: e.target })),
        };
        setCount(nodes.filter((n) => n.kind === "execution").length);
        applyData();
      })
      .catch(() => undefined)
      .finally(() => setLoading(false));
  }, [taskId, applyData]);

  // Build the graph once (dynamic import avoids the window dependency in SSR).
  React.useEffect(() => {
    let destroyed = false;
    let graph: G6Graph | null = null;
    void (async () => {
      const { Graph } = await import("@antv/g6");
      if (destroyed || !containerRef.current) return;
      graph = new Graph({
        container: containerRef.current,
        autoResize: true,
        autoFit: "view",
        node: {
          style: {
            size: (d: unknown) => nd(d).size,
            fill: (d: unknown) => nodeFill(nd(d)),
            stroke: "#ffffff",
            lineWidth: 1,
            labelText: (d: unknown) => nd(d).lbl,
            labelFontSize: 10,
            labelPlacement: "right",
            labelFill: "#94a3b8",
            labelBackground: true,
            labelBackgroundFill: "rgba(15,23,42,0.6)",
            labelBackgroundRadius: 3,
            labelPadding: [1, 3],
          },
        },
        edge: { style: { stroke: "#475569", lineWidth: 1, endArrow: true } },
        layout: { type: "antv-dagre", rankdir: "LR", nodesep: 14, ranksep: 70 },
        behaviors: ["drag-canvas", "zoom-canvas", "drag-element"],
      });
      graph.on("node:click", (evt: unknown) => {
        const id = (evt as { target?: { id?: string } }).target?.id;
        if (!id) return;
        const n = dataRef.current.nodes.find((x) => x.id === id);
        if (n && n.kind === "execution" && n.execId > 0) pickRef.current(n.execId);
      });
      graphRef.current = graph;
      applyData();
    })();
    return () => {
      destroyed = true;
      try {
        graph?.stopLayout();
      } catch {
        /* layout context may not exist yet */
      }
      graph?.destroy();
      graphRef.current = null;
    };
  }, [applyData]);

  React.useEffect(() => {
    fetchGraph();
  }, [fetchGraph]);

  return (
    <div className="relative h-[60vh] w-full overflow-hidden rounded-lg border bg-[#0b1220]">
      <div ref={containerRef} className="h-full w-full" />
      <div className="pointer-events-auto absolute top-3 left-3 flex max-w-[320px] flex-col gap-2 rounded-lg border bg-card/95 p-3 text-xs shadow-sm backdrop-blur">
        <div className="flex items-center justify-between gap-3">
          <span className="text-muted-foreground">
            {count > 0 ? t("{n} executions", { n: count }) : loading ? t("Loading…") : t("No executions to graph yet.")}
          </span>
          <Button variant="ghost" size="icon" className="size-6" onClick={fetchGraph} title={t("Refresh")}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
        <div className="flex flex-wrap gap-x-3 gap-y-1">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-3 rounded-full" style={{ background: STATUS_HEX.vuln_found }} /> {t("Vuln found")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-3 rounded-full" style={{ background: STATUS_HEX.completed }} /> {t("Completed")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-3 rounded-full" style={{ background: STATUS_HEX.failed }} /> {t("Failed")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-3 rounded-full" style={{ background: KIND_HEX.endpoint }} /> {t("Endpoint")}
          </span>
        </div>
        <p className="border-border/60 border-t pt-2 text-muted-foreground/80 leading-relaxed">
          {t("Assessment → phase → endpoint → execution. Drag to pan, scroll to zoom, click a test to inspect it.")}
        </p>
      </div>
    </div>
  );
}
