"use client";

import * as React from "react";

import {
  ChevronRightIcon,
  ExternalLinkIcon,
  GlobeIcon,
  LayoutTemplateIcon,
  LinkIcon,
  NetworkIcon,
  RefreshCwIcon,
  SearchIcon,
  Waypoints as WaypointsIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { httpHref } from "@/lib/http-href";
import { httpStatusTone } from "@/lib/status";
import type { Company, MapEndpoint, MapHost, MapRoot, MapService, TargetMap } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useActiveCompanyID } from "@/stores/company/company-store";
import { t } from "@/i18n";

const METHOD_COLOR: Record<string, string> = {
  GET: "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-400",
  POST: "bg-blue-100 text-blue-700 dark:bg-blue-500/15 dark:text-blue-400",
  PUT: "bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-400",
  PATCH: "bg-orange-100 text-orange-700 dark:bg-orange-500/15 dark:text-orange-400",
  DELETE: "bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-400",
  HEAD: "bg-purple-100 text-purple-700 dark:bg-purple-500/15 dark:text-purple-400",
  OPTIONS: "bg-slate-100 text-slate-600 dark:bg-slate-500/15 dark:text-slate-400",
};

function MethodBadge({ method }: { method?: string }) {
  const m = (method ?? "").toUpperCase();
  return (
    <span
      className={cn(
        "inline-block shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none",
        METHOD_COLOR[m] ?? "bg-muted text-muted-foreground",
      )}
    >
      {m || "—"}
    </span>
  );
}

function StatusText({ code }: { code?: number }) {
  if (code == null) return null;
  return <span className={cn("font-mono text-xs tabular-nums", httpStatusTone(code))}>{code}</span>;
}

function StatTile({ label, value, icon: Icon }: { label: string; value: number; icon?: React.ElementType }) {
  return (
    <Card className="flex flex-row items-center gap-3 px-4 py-3">
      {Icon && <Icon className="size-4 shrink-0 text-muted-foreground" />}
      <div className="flex flex-col">
        <span className="text-lg font-semibold leading-none tabular-nums">{value.toLocaleString()}</span>
        <span className="mt-1 text-xs text-muted-foreground">{label}</span>
      </div>
    </Card>
  );
}

// Open-link helper: a tiny external-link anchor next to a URL.
function UrlLink({ url, className }: { url: string; className?: string }) {
  const href = httpHref(url);
  return (
    <span className={cn("inline-flex min-w-0 items-center gap-1", className)}>
      <span className="truncate font-mono text-xs">{url}</span>
      {href && (
        <a
          href={href}
          target="_blank"
          rel="noreferrer noopener"
          className="shrink-0 text-muted-foreground hover:text-foreground"
          onClick={(e) => e.stopPropagation()}
        >
          <ExternalLinkIcon className="size-3" />
        </a>
      )}
    </span>
  );
}

// ---- text filtering ----------------------------------------------------
function endpointMatches(ep: MapEndpoint, q: string): boolean {
  if (ep.url.toLowerCase().includes(q)) return true;
  return (ep.params ?? []).some((p) => p.name.toLowerCase().includes(q));
}
function serviceMatches(svc: MapService, q: string): boolean {
  if (svc.url.toLowerCase().includes(q)) return true;
  if ((svc.technologies ?? []).some((tech) => tech.toLowerCase().includes(q))) return true;
  return (svc.endpoints ?? []).some((ep) => endpointMatches(ep, q));
}
function hostMatches(h: MapHost, q: string): boolean {
  if (h.host.toLowerCase().includes(q)) return true;
  if ((h.ips ?? []).some((ip) => ip.includes(q))) return true;
  if ((h.services ?? []).some((svc) => serviceMatches(svc, q))) return true;
  return (h.endpoints ?? []).some((ep) => endpointMatches(ep, q));
}

function filterRoots(roots: MapRoot[], query: string): MapRoot[] {
  const q = query.trim().toLowerCase();
  if (!q) return roots;
  const out: MapRoot[] = [];
  for (const root of roots) {
    const rootHit = root.domain.toLowerCase().includes(q);
    const hosts = rootHit ? root.hosts : root.hosts.filter((h) => hostMatches(h, q));
    if (rootHit || hosts.length > 0) out.push({ ...root, hosts });
  }
  return out;
}

export default function TargetMapPage() {
  const companyId = useActiveCompanyID();
  const [data, setData] = React.useState<TargetMap | null>(null);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [refreshKey, setRefreshKey] = React.useState(0);
  const [expandedRoots, setExpandedRoots] = React.useState<Set<string>>(new Set());
  const [expandedHosts, setExpandedHosts] = React.useState<Set<string>>(new Set());
  const [expandedSvcs, setExpandedSvcs] = React.useState<Set<number>>(new Set());
  const reqRef = React.useRef(0);

  React.useEffect(() => {
    api
      .companies()
      .then(setCompanies)
      .catch(() => {
        /* keep last snapshot */
      });
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is an explicit manual-reload trigger.
  React.useEffect(() => {
    if (!companyId) {
      setData(null);
      return;
    }
    const request = ++reqRef.current;
    setLoading(true);
    setErr("");
    api
      .companyMap(companyId)
      .then((d) => {
        if (reqRef.current !== request) return;
        setData(d);
        // Expand roots by default; leave hosts/services collapsed for a scannable overview.
        setExpandedRoots(new Set((d?.roots ?? []).map((r) => r.domain)));
        setExpandedHosts(new Set());
        setExpandedSvcs(new Set());
      })
      .catch((e) => {
        if (reqRef.current !== request) return;
        setErr(String((e as Error)?.message ?? e));
        setData(null);
      })
      .finally(() => {
        if (reqRef.current === request) setLoading(false);
      });
  }, [companyId, refreshKey]);

  const companyName = React.useMemo(
    () => companies.find((c) => c.id === companyId)?.name ?? "",
    [companies, companyId],
  );

  const roots = React.useMemo(() => filterRoots(data?.roots ?? [], query), [data, query]);
  const filtering = query.trim() !== "";

  const toggle = <T,>(setter: React.Dispatch<React.SetStateAction<Set<T>>>, key: T) =>
    setter((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  const expandAll = () => {
    const rs = new Set<string>();
    const hs = new Set<string>();
    const ss = new Set<number>();
    for (const r of roots) {
      rs.add(r.domain);
      for (const h of r.hosts) {
        hs.add(h.host);
        for (const svc of h.services ?? []) ss.add(svc.id);
      }
    }
    setExpandedRoots(rs);
    setExpandedHosts(hs);
    setExpandedSvcs(ss);
  };
  const collapseAll = () => {
    setExpandedRoots(new Set());
    setExpandedHosts(new Set());
    setExpandedSvcs(new Set());
  };

  const stats = data?.stats;

  return (
    <div className="flex h-[calc(100vh-6rem)] min-h-0 flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <WaypointsIcon className="size-5 text-muted-foreground" />
            {t("Target Map")}
          </h1>
          {companyName && <p className="mt-0.5 text-sm text-muted-foreground">{companyName}</p>}
        </div>
        <div className="flex items-center gap-3">
          <Button variant="outline" size="sm" onClick={() => setRefreshKey((k) => k + 1)} disabled={loading || !companyId}>
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} /> {t("Refresh")}
          </Button>
        </div>
      </div>

      {!companyId ? (
        <Card className="flex flex-1 flex-col items-center justify-center gap-2 text-center text-muted-foreground">
          <WaypointsIcon className="size-8" />
          <p className="text-sm">{t("Select a company in the sidebar to view its target map.")}</p>
        </Card>
      ) : err ? (
        <Card className="flex flex-1 flex-col items-center justify-center gap-2 text-center">
          <p className="text-sm text-red-500">{err}</p>
          <Button variant="outline" size="sm" onClick={() => setRefreshKey((k) => k + 1)}>
            {t("Retry")}
          </Button>
        </Card>
      ) : (
        <>
          {/* Summary tiles */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
            <StatTile label={t("Root domains")} value={stats?.root_domains ?? 0} icon={GlobeIcon} />
            <StatTile label={t("Subdomains")} value={stats?.subdomains ?? 0} icon={GlobeIcon} />
            <StatTile label="IPs" value={stats?.ips ?? 0} icon={NetworkIcon} />
            <StatTile label={t("Services")} value={stats?.services ?? 0} icon={LayoutTemplateIcon} />
            <StatTile label={t("URLs")} value={stats?.urls ?? 0} icon={LinkIcon} />
            <StatTile label={t("Endpoints")} value={stats?.endpoints ?? 0} icon={LinkIcon} />
            <StatTile label={t("Parameters")} value={stats?.params ?? 0} icon={SearchIcon} />
          </div>

          {/* Controls */}
          <div className="flex items-center gap-2">
            <div className="relative flex-1">
              <SearchIcon className="absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("Filter by host, URL, IP, tech or parameter…")}
                className="pl-8"
              />
            </div>
            <Button variant="outline" size="sm" onClick={expandAll}>
              {t("Expand all")}
            </Button>
            <Button variant="outline" size="sm" onClick={collapseAll}>
              {t("Collapse all")}
            </Button>
          </div>

          {/* Tree */}
          <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
            <div className="min-h-0 flex-1 overflow-auto p-2">
              {loading ? (
                <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
                  {t("Loading…")}
                </div>
              ) : roots.length === 0 ? (
                <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
                  {filtering ? t("No matches.") : t("No assets yet. Run recon on this target to populate the map.")}
                </div>
              ) : (
                <div className="flex flex-col gap-1">
                  {roots.map((root) => (
                    <RootRow
                      key={root.domain}
                      root={root}
                      open={filtering || expandedRoots.has(root.domain)}
                      forceOpen={filtering}
                      onToggle={() => toggle(setExpandedRoots, root.domain)}
                      expandedHosts={expandedHosts}
                      expandedSvcs={expandedSvcs}
                      onToggleHost={(h) => toggle(setExpandedHosts, h)}
                      onToggleSvc={(id) => toggle(setExpandedSvcs, id)}
                    />
                  ))}
                </div>
              )}
            </div>
          </Card>
        </>
      )}
    </div>
  );
}

function Caret({ open }: { open: boolean }) {
  return <ChevronRightIcon className={cn("size-3.5 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />;
}

function RootRow({
  root,
  open,
  forceOpen,
  onToggle,
  expandedHosts,
  expandedSvcs,
  onToggleHost,
  onToggleSvc,
}: {
  root: MapRoot;
  open: boolean;
  forceOpen: boolean;
  onToggle: () => void;
  expandedHosts: Set<string>;
  expandedSvcs: Set<number>;
  onToggleHost: (h: string) => void;
  onToggleSvc: (id: number) => void;
}) {
  return (
    <div>
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-muted/60"
      >
        <Caret open={open} />
        <GlobeIcon className="size-4 shrink-0 text-blue-500" />
        <span className="font-mono text-sm font-semibold">{root.domain}</span>
        <span className="ml-1 text-xs text-muted-foreground tabular-nums">
          {t("{count} hosts", { count: root.hosts.length })}
        </span>
      </button>
      {open && (
        <div className="ml-4 flex flex-col gap-0.5 border-l border-border/60 pl-2">
          {root.hosts.map((h) => (
            <HostRow
              key={h.host}
              host={h}
              open={forceOpen || expandedHosts.has(h.host)}
              forceOpen={forceOpen}
              onToggle={() => onToggleHost(h.host)}
              expandedSvcs={expandedSvcs}
              onToggleSvc={onToggleSvc}
            />
          ))}
        </div>
      )}
    </div>
  );
}

function HostRow({
  host,
  open,
  forceOpen,
  onToggle,
  expandedSvcs,
  onToggleSvc,
}: {
  host: MapHost;
  open: boolean;
  forceOpen: boolean;
  onToggle: () => void;
  expandedSvcs: Set<number>;
  onToggleSvc: (id: number) => void;
}) {
  const services = host.services ?? [];
  const endpoints = host.endpoints ?? [];
  const hasChildren = services.length > 0 || endpoints.length > 0 || (host.ips?.length ?? 0) > 0;
  return (
    <div>
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-2 rounded px-2 py-1 text-left hover:bg-muted/60"
      >
        {hasChildren ? <Caret open={open} /> : <span className="w-3.5 shrink-0" />}
        <GlobeIcon className="size-3.5 shrink-0 text-muted-foreground" />
        <span className="font-mono text-sm">{host.host}</span>
        {host.is_apex && (
          <Badge variant="outline" className="h-4 px-1 text-[10px]">
            {t("apex")}
          </Badge>
        )}
        {host.record_type && <span className="text-[10px] text-muted-foreground">{host.record_type}</span>}
        {(host.ips?.length ?? 0) > 0 && (
          <span className="text-xs text-muted-foreground tabular-nums">· {host.ips?.length} IP</span>
        )}
        {services.length > 0 && (
          <span className="text-xs text-muted-foreground tabular-nums">· {services.length} svc</span>
        )}
      </button>
      {open && hasChildren && (
        <div className="ml-4 flex flex-col gap-1 border-l border-border/60 py-1 pl-2">
          {(host.ips?.length ?? 0) > 0 && (
            <div className="flex flex-wrap items-center gap-1 px-2">
              <NetworkIcon className="size-3.5 text-muted-foreground" />
              {host.ips?.map((ip) => (
                <Badge key={ip} variant="secondary" className="h-5 font-mono text-[11px]">
                  {ip}
                </Badge>
              ))}
            </div>
          )}
          {services.map((svc) => (
            <ServiceRow
              key={svc.id}
              svc={svc}
              open={forceOpen || expandedSvcs.has(svc.id)}
              onToggle={() => onToggleSvc(svc.id)}
            />
          ))}
          {endpoints.map((ep) => (
            <EndpointRow key={ep.id} ep={ep} className="px-2" />
          ))}
        </div>
      )}
    </div>
  );
}

function ServiceRow({ svc, open, onToggle }: { svc: MapService; open: boolean; onToggle: () => void }) {
  const endpoints = svc.endpoints ?? [];
  return (
    <div>
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-2 rounded px-2 py-1 text-left hover:bg-muted/60"
      >
        {endpoints.length > 0 ? <Caret open={open} /> : <span className="w-3.5 shrink-0" />}
        <LayoutTemplateIcon className="size-3.5 shrink-0 text-violet-500" />
        <UrlLink url={svc.url} className="min-w-0 flex-1" />
        <StatusText code={svc.status_code} />
        {(svc.technologies ?? []).slice(0, 4).map((tech) => (
          <Badge key={tech} variant="outline" className="h-4 px-1 text-[10px]">
            {tech}
          </Badge>
        ))}
        {endpoints.length > 0 && (
          <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{endpoints.length}</span>
        )}
      </button>
      {open && endpoints.length > 0 && (
        <div className="ml-4 flex flex-col gap-0.5 border-l border-border/60 pl-2">
          {endpoints.map((ep) => (
            <EndpointRow key={ep.id} ep={ep} className="px-2" />
          ))}
        </div>
      )}
    </div>
  );
}

function EndpointRow({ ep, className }: { ep: MapEndpoint; className?: string }) {
  const params = ep.params ?? [];
  return (
    <div className={cn("flex flex-col gap-0.5 py-0.5", className)}>
      <div className="flex items-center gap-2">
        <MethodBadge method={ep.method} />
        <LinkIcon className="size-3 shrink-0 text-muted-foreground" />
        <UrlLink url={ep.url} className="min-w-0 flex-1" />
        <StatusText code={ep.status_code} />
      </div>
      {params.length > 0 && (
        <div className="ml-6 flex flex-wrap items-center gap-1">
          {params.map((p, i) => (
            <Badge
              key={`${p.name}-${p.location ?? ""}-${i}`}
              variant="secondary"
              className="h-5 font-mono text-[10px]"
              title={p.location ? `${p.location}${p.type ? ` · ${p.type}` : ""}` : p.type}
            >
              {p.name}
            </Badge>
          ))}
        </div>
      )}
    </div>
  );
}
